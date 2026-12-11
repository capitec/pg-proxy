package proxy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgproto3"

	"pgproxy/internal/agent"
	"pgproxy/internal/config"
	"pgproxy/internal/masking"
)

type testSession struct {
	user, email string
	claims      map[string]interface{}
	exp         time.Time
}

func (s testSession) GetUser() string               { return s.user }
func (s testSession) GetEmail() string              { return s.email }
func (s testSession) GetRoles() []string            { return nil }
func (s testSession) GetClaim(n string) interface{} { return s.claims[n] }
func (s testSession) GetExpiresAt() time.Time       { return s.exp }

type testAuthenticator struct{ s AuthSession }

func (a testAuthenticator) ValidateToken(context.Context, string) (AuthSession, error) {
	return a.s, nil
}

func TestClassifySessionRisks(t *testing.T) {
	tests := []struct {
		query string
		want  sessionRisks
	}{
		{"SELECT * FROM pg_stat_activity", sessionRisks{serverActivity: true}},
		{"SELECT * FROM pg_catalog.pg_stat_activity", sessionRisks{serverActivity: true}},
		{`SELECT * FROM "pg_catalog"."pg_stat_activity"`, sessionRisks{serverActivity: true}},
		{"SELECT query FROM public.pg_stat_statements", sessionRisks{serverActivity: true}},
		{"SELECT * FROM pg_stat_get_activity(NULL)", sessionRisks{serverActivity: true}},
		{"SELECT pg_stat_get_backend_pid(1)", sessionRisks{serverActivity: true}},
		{"SELECT pg_catalog.pg_terminate_backend(42)", sessionRisks{serverActivity: true}},
		{`SELECT "pg_cancel_backend"(42)`, sessionRisks{serverActivity: true}},
		{"SELECT 1; SELECT pg_signal_backend(1, 15)", sessionRisks{serverActivity: true}},
		{"SELECT x FROM t WHERE y IN (SELECT pid FROM pg_stat_activity)", sessionRisks{serverActivity: true}},
		{"SELECT 'pg_stat_activity' -- pg_terminate_backend", sessionRisks{}},
		{"SET ROLE admin", sessionRisks{changesRole: true}},
		{"RESET ROLE", sessionRisks{changesRole: true}},
		{"SET LOCAL ROLE admin", sessionRisks{changesRole: true}},
		{"SET SESSION AUTHORIZATION admin", sessionRisks{changesRole: true}},
		{"SELECT set_config('role', 'admin', false)", sessionRisks{changesRole: true}},
		{"SELECT pg_catalog.set_config('ROLE'::text, 'admin', false)", sessionRisks{changesRole: true}},
		{"DISCARD ALL", sessionRisks{changesRole: true}},
		{"DO $$ BEGIN PERFORM 1; END $$", sessionRisks{opaqueCode: true}},
		{"SET application_name = 'x'", sessionRisks{changesAppName: true}},
		{"RESET application_name", sessionRisks{changesAppName: true}},
		{"SELECT set_config('application_name', 'x', false)", sessionRisks{changesAppName: true}},
		{"SET search_path = other", sessionRisks{changesSearchPath: true}},
		{"SET SCHEMA 'other'", sessionRisks{changesSearchPath: true}},
		{"SELECT set_config('search_path', 'other', false)", sessionRisks{changesSearchPath: true}},
		{"SELECT set_config($1, 'x', false)", sessionRisks{changesRole: true, changesAppName: true, changesSearchPath: true}},
		{"SET statement_timeout = 1000", sessionRisks{}},
		{"SELECT * FROM orders", sessionRisks{}},
	}
	for _, tt := range tests {
		got, ok := classifySessionRisks(tt.query)
		if !ok {
			t.Errorf("%q: did not parse", tt.query)
			continue
		}
		if got != tt.want {
			t.Errorf("%q: got %+v, want %+v", tt.query, got, tt.want)
		}
	}
}

func TestSessionPolicyRefusal(t *testing.T) {
	jwt := testAuthenticator{}
	shared := &Proxy{authenticator: jwt}
	perUser := &Proxy{authenticator: jwt, session: SessionPolicy{RoleClaim: "grp", AllowedPGRoles: []string{"r"}}}
	masked := &Proxy{authenticator: jwt, masker: stubMasker{}}
	noJWT := &Proxy{}
	q := func(s string) pgproto3.FrontendMessage { return &pgproto3.Query{String: s} }
	parse := func(s string) pgproto3.FrontendMessage { return &pgproto3.Parse{Query: s} }

	tests := []struct {
		name    string
		p       *Proxy
		msg     pgproto3.FrontendMessage
		refused bool
	}{
		{"stats refused in shared-role JWT mode", shared, q("SELECT * FROM pg_stat_activity"), true},
		{"stats refused via Parse", shared, parse("SELECT pg_terminate_backend($1)"), true},
		{"stats allowed with per-user roles", perUser, q("SELECT * FROM pg_stat_activity"), false},
		{"stats allowed without JWT", noJWT, q("SELECT * FROM pg_stat_activity"), false},
		{"SET ROLE refused with per-user roles", perUser, q("RESET ROLE"), true},
		{"set_config role refused with per-user roles", perUser, q("SELECT set_config('role','x',false)"), true},
		{"DISCARD ALL refused with per-user roles", perUser, q("DISCARD ALL"), true},
		{"application_name refused in JWT mode", shared, q("SET application_name TO 'someone'"), true},
		{"application_name allowed without JWT", noJWT, q("SET application_name TO 'x'"), false},
		{"search_path allowed in JWT mode without masking", shared, q("SET search_path = a"), false},
		{"search_path refused in JWT mode with masking", masked, q("SET search_path = a"), true},
		{"DO refused in JWT mode", shared, q("DO $$ BEGIN END $$"), true},
		{"ordinary query allowed", shared, q("SELECT * FROM orders"), false},
		{"FunctionCall refused in JWT mode", shared, &pgproto3.FunctionCall{Function: 1}, true},
		{"FunctionCall refused with masking", &Proxy{masker: stubMasker{}}, &pgproto3.FunctionCall{Function: 1}, true},
		{"FunctionCall refused with analysis", &Proxy{analyzer: rejectAgent{}}, &pgproto3.FunctionCall{Function: 1}, true},
		{"FunctionCall refused in shunt mode", &Proxy{mode: config.ModeShunt}, &pgproto3.FunctionCall{Function: 1}, true},
		{"FunctionCall allowed in passthrough", noJWT, &pgproto3.FunctionCall{Function: 1}, false},
	}
	for _, tt := range tests {
		got := tt.p.sessionPolicyRefusal(tt.msg) != nil
		if got != tt.refused {
			t.Errorf("%s: refused=%v, want %v", tt.name, got, tt.refused)
		}
	}
}

func TestResolvePGRole(t *testing.T) {
	p := &Proxy{authenticator: testAuthenticator{}, session: SessionPolicy{
		RoleClaim:      "groups",
		RoleMap:        map[string]string{"analysts": "pg_analyst"},
		AllowedPGRoles: []string{"pg_analyst", "reporting"},
	}}
	tests := []struct {
		claim   interface{}
		want    string
		wantErr bool
	}{
		{"analysts", "pg_analyst", false},
		{"reporting", "reporting", false},
		{[]interface{}{"nobody", "reporting", "analysts"}, "reporting", false},
		{[]interface{}{"admin"}, "", true},
		{"pg_analyst_not_mapped_admin", "", true},
		{nil, "", true},
		{42.0, "", true},
	}
	for _, tt := range tests {
		got, err := p.resolvePGRole(testSession{claims: map[string]interface{}{"groups": tt.claim}})
		if (err != nil) != tt.wantErr || got != tt.want {
			t.Errorf("claim %v: got %q, %v; want %q, err=%v", tt.claim, got, err, tt.want, tt.wantErr)
		}
	}
	// Off when no claim is configured.
	off := &Proxy{authenticator: testAuthenticator{}}
	if r, err := off.resolvePGRole(testSession{}); r != "" || err != nil {
		t.Fatalf("per-user roles off: got %q, %v", r, err)
	}
}

// readMsgType reads one backend message from conn and returns its type and body.
func readMsg(t *testing.T, conn net.Conn) (byte, []byte) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		t.Fatalf("read header: %v", err)
	}
	body := make([]byte, binary.BigEndian.Uint32(hdr[1:])-4)
	if _, err := io.ReadFull(conn, body); err != nil {
		t.Fatalf("read body: %v", err)
	}
	return hdr[0], body
}

func startupBytes(params map[string]string) []byte {
	var body []byte
	body = binary.BigEndian.AppendUint32(body, 196608)
	for k, v := range params {
		body = append(body, k...)
		body = append(body, 0)
		body = append(body, v...)
		body = append(body, 0)
	}
	body = append(body, 0)
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(body)+4)), body...)
}

func TestJWTRefusedOverPlaintext(t *testing.T) {
	p := New(Config{Authenticator: testAuthenticator{s: testSession{user: "u", email: "u@x"}}})
	server, client := net.Pipe()
	defer func() { _ = client.Close() }()
	errCh := make(chan error, 1)
	go func() {
		_, _, _, err := p.authenticateClient(server)
		_ = server.Close()
		errCh <- err
	}()
	_, _ = client.Write(startupBytes(map[string]string{"user": "u", "database": "db"}))
	typ, body := readMsg(t, client)
	if typ != 'E' || !strings.Contains(parseErrorFields(body), "TLS is required") {
		t.Fatalf("got %c %q, want a FATAL TLS error before the password request", typ, parseErrorFields(body))
	}
	if err := <-errCh; err == nil {
		t.Fatal("authenticateClient must fail over plaintext")
	}
}

func TestJWTOverPlaintextWithOptOut(t *testing.T) {
	p := New(Config{
		Authenticator: testAuthenticator{s: testSession{user: "u", email: "u@x"}},
		Session:       SessionPolicy{AllowJWTWithoutTLS: true},
	})
	server, client := net.Pipe()
	defer func() { _ = client.Close() }()
	go func() {
		_, _, _, _ = p.authenticateClient(server)
		_ = server.Close()
	}()
	_, _ = client.Write(startupBytes(map[string]string{"user": "u", "database": "db"}))
	typ, body := readMsg(t, client)
	if typ != 'R' || binary.BigEndian.Uint32(body) != 3 {
		t.Fatalf("got %c %v, want AuthenticationCleartextPassword", typ, body)
	}
}

func TestJWTLoginRefusedWithoutAllowedRole(t *testing.T) {
	p := New(Config{
		Authenticator: testAuthenticator{s: testSession{user: "u", email: "u@x", claims: map[string]interface{}{"grp": "admin"}}},
		Session:       SessionPolicy{AllowJWTWithoutTLS: true, RoleClaim: "grp", AllowedPGRoles: []string{"reader"}},
	})
	server, client := net.Pipe()
	defer func() { _ = client.Close() }()
	errCh := make(chan error, 1)
	go func() {
		_, _, _, err := p.authenticateClient(server)
		_ = server.Close()
		errCh <- err
	}()
	_, _ = client.Write(startupBytes(map[string]string{"user": "u"}))
	readMsg(t, client) // password request
	pw, _ := (&pgproto3.PasswordMessage{Password: "token"}).Encode(nil)
	_, _ = client.Write(pw)
	typ, body := readMsg(t, client)
	if typ != 'E' || !strings.Contains(parseErrorFields(body), "allowed database role") {
		t.Fatalf("got %c %q, want a refusal for no allowed role", typ, parseErrorFields(body))
	}
	if err := <-errCh; !errors.Is(err, errNoAllowedRole) {
		t.Fatalf("err = %v, want errNoAllowedRole", err)
	}
}

func TestApplySessionRole(t *testing.T) {
	p := New(Config{})
	t.Run("success", func(t *testing.T) {
		proxySide, backend := net.Pipe()
		defer func() { _ = backend.Close() }()
		got := make(chan string, 1)
		go func() {
			fe := pgproto3.NewBackend(backend, backend)
			m, err := fe.Receive()
			if err == nil {
				got <- m.(*pgproto3.Query).String
			}
			_, _ = backend.Write(regMsg(&pgproto3.CommandComplete{CommandTag: []byte("SET")}))
			_, _ = backend.Write(regMsg(&pgproto3.ReadyForQuery{TxStatus: 'I'}))
		}()
		if err := p.applySessionRole(proxySide, `we"ird`, nil); err != nil {
			t.Fatal(err)
		}
		if q := <-got; q != `SET ROLE "we""ird"` {
			t.Fatalf("sent %q", q)
		}
	})
	t.Run("backend refuses", func(t *testing.T) {
		proxySide, backend := net.Pipe()
		defer func() { _ = backend.Close() }()
		go func() {
			fe := pgproto3.NewBackend(backend, backend)
			_, _ = fe.Receive()
			_, _ = backend.Write(regMsg(&pgproto3.ErrorResponse{Severity: "ERROR", Code: "42501", Message: "permission denied to set role"}))
			_, _ = backend.Write(regMsg(&pgproto3.ReadyForQuery{TxStatus: 'I'}))
		}()
		if err := p.applySessionRole(proxySide, "r", nil); err == nil {
			t.Fatal("a backend error must fail the login")
		}
	})
}

func TestSessionDeadline(t *testing.T) {
	exp := time.Now().Add(time.Hour)
	p := &Proxy{}
	if d := p.sessionDeadline(testSession{exp: exp}); !d.Equal(exp) {
		t.Fatalf("deadline = %v, want token exp %v", d, exp)
	}
	p.session.MaxSessionLifetime = time.Minute
	if d := p.sessionDeadline(testSession{exp: exp}); d.After(time.Now().Add(time.Minute + time.Second)) {
		t.Fatalf("MAX_SESSION_LIFETIME not applied: %v", d)
	}
	p.session.MaxSessionLifetime = 2 * time.Hour
	if d := p.sessionDeadline(testSession{exp: exp}); !d.Equal(exp) {
		t.Fatalf("a longer MAX_SESSION_LIFETIME must not extend past exp: %v", d)
	}
}

func TestSessionClosedWhenTokenExpires(t *testing.T) {
	p := New(Config{Mode: config.ModeBlocking})
	proxyClient, peerClient := regTCPPair(t)
	proxyServer, peerServer := regTCPPair(t)
	defer func() { _ = peerClient.Close() }()
	defer func() { _ = peerServer.Close() }()
	go answerSyncs(peerServer)
	p.connContexts.Store(proxyClient, &connContext{expiresAt: time.Now().Add(100 * time.Millisecond)})

	reasonCh := make(chan string, 1)
	go func() { reasonCh <- p.proxyQueryPhase(proxyClient, proxyServer, "db") }()

	typ, body := readMsg(t, peerClient)
	if typ != 'E' || !strings.Contains(parseErrorFields(body), "57P01") {
		t.Fatalf("got %c %q, want FATAL 57P01", typ, parseErrorFields(body))
	}
	select {
	case r := <-reasonCh:
		if r != "access token expired" {
			t.Fatalf("close reason %q", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("session not closed after token expiry")
	}
}

func TestFunctionCallRefusedInQueryPhase(t *testing.T) {
	p := New(Config{Mode: config.ModeBlocking, Masker: stubMasker{}})
	proxyClient, peerClient := regTCPPair(t)
	proxyServer, peerServer := regTCPPair(t)
	defer func() { _ = peerClient.Close() }()
	defer func() { _ = peerServer.Close() }()
	forwarded := make(chan byte, 4)
	go func() {
		be := pgproto3.NewBackend(peerServer, peerServer)
		for {
			m, err := be.Receive()
			if err != nil {
				return
			}
			switch m.(type) {
			case *pgproto3.FunctionCall:
				forwarded <- 'F'
			case *pgproto3.Sync:
				_, _ = peerServer.Write(regMsg(&pgproto3.ReadyForQuery{TxStatus: 'I'}))
			}
		}
	}()
	go p.proxyQueryPhase(proxyClient, proxyServer, "db")

	_, _ = peerClient.Write(regMsg(&pgproto3.FunctionCall{Function: 1234, ResultFormatCode: 0}))
	typ, _ := readMsg(t, peerClient)
	if typ != 'E' {
		t.Fatalf("got %c, want ErrorResponse", typ)
	}
	if typ, _ = readMsg(t, peerClient); typ != 'Z' {
		t.Fatalf("got %c, want ReadyForQuery", typ)
	}
	_, _ = peerClient.Write(regTerminate)
	select {
	case b := <-forwarded:
		if b == 'F' {
			t.Fatal("FunctionCall was forwarded to the backend")
		}
	case <-time.After(500 * time.Millisecond):
	}
}

func TestMaskingErrorResponse(t *testing.T) {
	unverified := fmt.Errorf("reason=x: %w", masking.ErrUnverifiedQuery)
	if msg := parseErrorFields(maskingErrorResponse(unverified)[5:]); !strings.Contains(msg, "masking could not verify this query") {
		t.Fatalf("unverified: %q", msg)
	}
	if msg := parseErrorFields(maskingErrorResponse(errors.New("syntax error"))[5:]); !strings.Contains(msg, "masking failed") {
		t.Fatalf("parse error: %q", msg)
	}
}

type failingAgent struct{}

func (failingAgent) AnalyzeQuery(context.Context, string, string) (*agent.QueryDecision, error) {
	return nil, errors.New("llm timeout")
}
func (failingAgent) WarmupDatabase(context.Context, string) error { return nil }
func (failingAgent) Close() error                                 { return nil }

func TestAnalysisFailureMode(t *testing.T) {
	open := New(Config{Mode: config.ModeBlocking, Analyzer: failingAgent{}})
	if ok, _, _, _, _ := open.analyzeQueryUsing(open.cache, "db", "SELECT * FROM orders", "", "", ""); !ok {
		t.Fatal("open mode must allow a query when analysis fails")
	}
	closed := New(Config{Mode: config.ModeBlocking, Analyzer: failingAgent{}, AnalysisFailClosed: true})
	if ok, reason, _, _, _ := closed.analyzeQueryUsing(closed.cache, "db", "SELECT * FROM orders", "", "", ""); ok || reason != analysisUnavailableReason {
		t.Fatalf("closed mode: ok=%v reason=%q", ok, reason)
	}
	shunt := New(Config{Mode: config.ModeShunt, Analyzer: failingAgent{}, AnalysisFailClosed: true})
	if ok, shunted, _ := shunt.analyzeQueryShuntUsing(shunt.cache, "db", "SELECT * FROM orders", "", "", ""); ok || shunted {
		t.Fatalf("closed mode (shunt): approved=%v shunted=%v", ok, shunted)
	}
}

func TestSanitizeAppNameValueFitsNamedatalen(t *testing.T) {
	long := strings.Repeat("a", 58) + "é" + "bbbb" // é straddles byte 59
	got := sanitizeAppNameValue(long)
	if len("jwt:"+got) > 63 {
		t.Fatalf("jwt:+value is %d bytes", len("jwt:"+got))
	}
	if !utf8.ValidString(got) {
		t.Fatalf("cut inside a UTF-8 sequence: %q", got)
	}
	if got != strings.Repeat("a", 58) {
		t.Fatalf("got %q", got)
	}
	if got := sanitizeAppNameValue(strings.Repeat("x", 59)); len(got) != 59 {
		t.Fatalf("59-byte value should fit whole, got %d bytes", len(got))
	}
}

func TestReplaceStartupCredentialsDropsSearchPathWithMasking(t *testing.T) {
	body := startupBytes(map[string]string{"user": "u", "database": "db", "search_path": "evil"})[4:]
	if got := parseStartupParams(replaceStartupCredentials(body, "svc", "db", "a@x", true)); got.Options["search_path"] != "" {
		t.Fatalf("search_path forwarded with masking on: %q", got.Options["search_path"])
	}
	if got := parseStartupParams(replaceStartupCredentials(body, "svc", "db", "a@x", false)); got.Options["search_path"] != "evil" {
		t.Fatalf("search_path dropped with masking off: %q", got.Options["search_path"])
	}
}
