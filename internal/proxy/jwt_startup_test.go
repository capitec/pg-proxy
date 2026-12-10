package proxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"

	"pgproxy/internal/config"
)

// selfSignedServerTLS returns a server TLS config with a throwaway certificate.
func selfSignedServerTLS(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "pgproxy-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS12,
	}
}

// jwtBackend is a fake Postgres for the JWT path: it asks for a cleartext
// password, then answers SET ROLE and one query, and records what it saw.
type jwtBackend struct {
	mu       sync.Mutex
	params   map[string]string
	password string
	queries  []string
}

func (b *jwtBackend) snapshot() (map[string]string, string, []string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.params, b.password, append([]string(nil), b.queries...)
}

func startJWTBackend(t *testing.T) (string, *jwtBackend) {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	b := &jwtBackend{}
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		be := pgproto3.NewBackend(c, c)
		sm, err := be.ReceiveStartupMessage()
		if err != nil {
			return
		}
		b.mu.Lock()
		b.params = sm.(*pgproto3.StartupMessage).Parameters
		b.mu.Unlock()
		_, _ = c.Write(regMsg(&pgproto3.AuthenticationCleartextPassword{}))
		if err := be.SetAuthType(pgproto3.AuthTypeCleartextPassword); err != nil {
			return
		}
		m, err := be.Receive()
		if err != nil {
			return
		}
		b.mu.Lock()
		b.password = m.(*pgproto3.PasswordMessage).Password
		b.mu.Unlock()
		var out []byte
		out = append(out, regMsg(&pgproto3.AuthenticationOk{})...)
		out = append(out, regMsg(&pgproto3.ParameterStatus{Name: "server_version", Value: "16.0"})...)
		out = append(out, regMsg(&pgproto3.ReadyForQuery{TxStatus: 'I'})...)
		_, _ = c.Write(out)
		for {
			m, err := be.Receive()
			if err != nil {
				return
			}
			q, ok := m.(*pgproto3.Query)
			if !ok {
				continue
			}
			b.mu.Lock()
			b.queries = append(b.queries, q.String)
			b.mu.Unlock()
			out = nil
			if strings.HasPrefix(q.String, "SET ROLE") {
				out = append(out, regMsg(&pgproto3.CommandComplete{CommandTag: []byte("SET")})...)
				out = append(out, regMsg(&pgproto3.ParameterStatus{Name: "is_superuser", Value: "off"})...)
			} else {
				out = append(out, regMsg(&pgproto3.CommandComplete{CommandTag: []byte("SELECT 1")})...)
			}
			out = append(out, regMsg(&pgproto3.ReadyForQuery{TxStatus: 'I'})...)
			_, _ = c.Write(out)
		}
	}()
	return ln.Addr().String(), b
}

// A JWT client over TLS: the proxy asks for the token only after TLS, logs in
// to the backend with the service account (cleartext password allowed by
// opt-in), assumes the per-user role before the client's first
// ReadyForQuery, forwards queries, and ends the session when the token
// expires.
func TestJWTSessionEndToEnd(t *testing.T) {
	backendAddr, backend := startJWTBackend(t)
	p := New(Config{
		Mode:                         config.ModeBlocking,
		BackendAddr:                  backendAddr,
		BackendSSLMode:               "disable",
		BackendUser:                  "svc_pgproxy",
		BackendPassword:              "svc-secret",
		AllowInsecureBackendPassword: true,
		TLSConfig:                    selfSignedServerTLS(t),
		Authenticator: testAuthenticator{s: testSession{
			user:   "alice", // no email: the audit identity falls back to the user
			claims: map[string]interface{}{"groups": "analysts"},
			exp:    time.Now().Add(1500 * time.Millisecond),
		}},
		Session: SessionPolicy{
			RoleClaim:      "groups",
			RoleMap:        map[string]string{"analysts": "pg_analyst"},
			AllowedPGRoles: []string{"pg_analyst"},
		},
	})

	proxySide, clientSide := regTCPPair(t)
	defer func() { _ = clientSide.Close() }()
	done := make(chan struct{})
	go func() { p.handleConnection(proxySide); close(done) }()

	_ = clientSide.SetDeadline(time.Now().Add(10 * time.Second))
	sslReq := make([]byte, 8)
	binary.BigEndian.PutUint32(sslReq[0:4], 8)
	binary.BigEndian.PutUint32(sslReq[4:8], sslRequestCode)
	_, _ = clientSide.Write(sslReq)
	resp := make([]byte, 1)
	if _, err := io.ReadFull(clientSide, resp); err != nil || resp[0] != 'S' {
		t.Fatalf("SSL response %q, %v", resp, err)
	}
	tc := tls.Client(clientSide, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}) //nolint:gosec // test peer
	if err := tc.HandshakeContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	_, _ = tc.Write(testStartupMessage("alice", "app"))
	if typ, body := readMsg(t, tc); typ != 'R' || binary.BigEndian.Uint32(body) != 3 {
		t.Fatalf("got %c %v, want a cleartext password request", typ, body)
	}
	pw, _ := (&pgproto3.PasswordMessage{Password: "the.jwt"}).Encode(nil)
	_, _ = tc.Write(pw)

	// AuthenticationOk from the proxy, then the backend's startup messages
	// (its own AuthenticationOk is not forwarded) up to ReadyForQuery.
	var types []byte
	var gotRoleStatus bool
	for {
		typ, body := readMsg(t, tc)
		types = append(types, typ)
		if typ == 'S' && strings.HasPrefix(string(body), "is_superuser") {
			gotRoleStatus = true
		}
		if typ == 'Z' {
			break
		}
	}
	if string(types[:1]) != "R" || strings.Count(string(types), "R") != 1 {
		t.Fatalf("message types %q: want exactly one AuthenticationOk, first", types)
	}
	if !gotRoleStatus {
		t.Error("ParameterStatus caused by SET ROLE not forwarded to the client")
	}

	params, password, queries := backend.snapshot()
	if params["user"] != "svc_pgproxy" || params["database"] != "app" {
		t.Errorf("backend startup user=%q database=%q, want the service account on app", params["user"], params["database"])
	}
	if params["application_name"] != "jwt:alice" {
		t.Errorf("application_name = %q, want jwt:alice", params["application_name"])
	}
	if password != "svc-secret" {
		t.Errorf("backend password = %q", password)
	}
	if len(queries) != 1 || queries[0] != `SET ROLE "pg_analyst"` {
		t.Fatalf("backend queries before the client's first = %q, want the SET ROLE", queries)
	}
	// The context is stored after ReadyForQuery is forwarded, on the
	// proxy's goroutine, so wait for it rather than racing it.
	var contexts []*connContext
	for deadline := time.Now().Add(5 * time.Second); ; {
		contexts = contexts[:0]
		p.connContexts.Range(func(_, v any) bool {
			contexts = append(contexts, v.(*connContext))
			return true
		})
		if len(contexts) > 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if len(contexts) != 1 {
		t.Fatalf("%d connection contexts stored, want 1", len(contexts))
	}
	if cc := contexts[0]; cc.username != "alice" || cc.pgRole != "pg_analyst" || cc.analysisRole != "pg_analyst" || cc.database != "app" || cc.expiresAt.IsZero() {
		t.Errorf("connection context = %+v", cc)
	}

	q, _ := (&pgproto3.Query{String: "SELECT 1"}).Encode(nil)
	_, _ = tc.Write(q)
	if typ, _ := readMsg(t, tc); typ != 'C' {
		t.Fatalf("got %c, want CommandComplete", typ)
	}
	if typ, _ := readMsg(t, tc); typ != 'Z' {
		t.Fatalf("got %c, want ReadyForQuery", typ)
	}

	// The token expires about 1.5s after login.
	typ, body := readMsg(t, tc)
	if typ != 'E' || !strings.Contains(parseErrorFields(body), "57P01") {
		t.Fatalf("got %c %q, want FATAL 57P01 on token expiry", typ, parseErrorFields(body))
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("connection not closed after token expiry")
	}
}

// startupBackend plays a backend that reads the startup and then writes msgs.
// It returns everything else the proxy sends it.
func startupBackend(t *testing.T, conn net.Conn, msgs ...[]byte) <-chan []byte {
	t.Helper()
	rest := make(chan []byte, 1)
	go func() {
		be := pgproto3.NewBackend(conn, conn)
		if _, err := be.ReceiveStartupMessage(); err != nil {
			rest <- nil
			return
		}
		for _, m := range msgs {
			_, _ = conn.Write(m)
		}
		_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		b, _ := io.ReadAll(conn)
		rest <- b
	}()
	return rest
}

func TestJWTStartupBackendAuthBranches(t *testing.T) {
	jwtSession := testSession{user: "alice", email: "alice@example.com"}
	tests := []struct {
		name      string
		p         *Proxy
		session   AuthSession
		backend   [][]byte
		wantErr   string
		clientErr string // substring of the client-facing error, if one is sent
		notSent   string // must not reach the backend
	}{
		{
			name:    "cleartext password refused without TLS",
			p:       New(Config{BackendUser: "svc", BackendPassword: "svc-secret"}),
			session: jwtSession,
			backend: [][]byte{regMsg(&pgproto3.AuthenticationCleartextPassword{})},
			wantErr: "non-TLS",
			notSent: "svc-secret",
		},
		{
			name:    "malformed authentication message",
			p:       New(Config{BackendUser: "svc"}),
			session: jwtSession,
			backend: [][]byte{{'R', 0, 0, 0, 6, 0, 0}},
			wantErr: "malformed authentication message",
		},
		{
			name: "role claim resolves to no allowed role",
			p: New(Config{Authenticator: testAuthenticator{}, Session: SessionPolicy{
				RoleClaim: "groups", AllowedPGRoles: []string{"pg_analyst"},
			}}),
			session: testSession{user: "alice", claims: map[string]interface{}{"groups": "admins"}},
			wantErr: errNoAllowedRole.Error(),
		},
		{
			name: "backend refuses SET ROLE",
			p: New(Config{Authenticator: testAuthenticator{}, Session: SessionPolicy{
				RoleClaim: "groups", AllowedPGRoles: []string{"pg_analyst"},
			}}),
			session: testSession{user: "alice", claims: map[string]interface{}{"groups": "pg_analyst"}},
			backend: [][]byte{
				regMsg(&pgproto3.AuthenticationOk{}),
				regMsg(&pgproto3.ReadyForQuery{TxStatus: 'I'}),
				regMsg(&pgproto3.ErrorResponse{Severity: "ERROR", Code: "42501", Message: "permission denied to set role"}),
				regMsg(&pgproto3.ReadyForQuery{TxStatus: 'I'}),
			},
			wantErr:   "SET ROLE",
			clientErr: "Could not assume the database role",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			proxyClient, peerClient := regTCPPair(t)
			proxyServer, peerServer := regTCPPair(t)
			defer func() { _ = peerClient.Close(); _ = peerServer.Close(); _ = proxyServer.Close() }()
			sent := startupBackend(t, peerServer, tt.backend...)
			startup := testStartupMessage("alice", "app")
			_, err := tt.p.proxyStartupPhaseWithAuth(proxyClient, proxyServer, startup[4:], tt.session)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v, want one containing %q", err, tt.wantErr)
			}
			_ = proxyServer.Close()
			if tt.clientErr != "" {
				e := readErrorResponse(t, peerClient)
				if !strings.Contains(e.Detail, tt.clientErr) {
					t.Fatalf("client error %+v, want %q", e, tt.clientErr)
				}
			}
			if tt.notSent != "" {
				if b := <-sent; strings.Contains(string(b), tt.notSent) {
					t.Fatalf("%q reached the backend", tt.notSent)
				}
			}
		})
	}
}

// A failed backend dial gives the client a generic error with a reference,
// never the backend address or the dial error.
func TestHandleConnection_BackendDialFailureIsGeneric(t *testing.T) {
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	backendAddr := ln.Addr().String()
	_ = ln.Close()

	p := New(Config{BackendAddr: backendAddr, BackendSSLMode: "disable"})
	proxySide, clientSide := regTCPPair(t)
	defer func() { _ = clientSide.Close() }()
	done := make(chan struct{})
	go func() { p.handleConnection(proxySide); close(done) }()
	_, _ = clientSide.Write(testStartupMessage("u", "db"))
	e := readErrorResponse(t, clientSide)
	host, port, _ := net.SplitHostPort(backendAddr)
	assertGenericError(t, e, backendAddr, port, host, "refused")
	if e.Code != "08006" {
		t.Errorf("SQLSTATE %q, want 08006 (connection_failure)", e.Code)
	}
	<-done
}

func TestAuthenticateClient_SecondSSLRequestThenBadLength(t *testing.T) {
	p := New(Config{Authenticator: testAuthenticator{}})
	proxySide, clientSide := regTCPPair(t)
	defer func() { _ = clientSide.Close() }()
	errc := make(chan error, 1)
	go func() {
		_, _, _, err := p.authenticateClient(proxySide)
		errc <- err
	}()
	sslReq := make([]byte, 8)
	binary.BigEndian.PutUint32(sslReq[0:4], 8)
	binary.BigEndian.PutUint32(sslReq[4:8], sslRequestCode)
	bad := []byte{0, 0, 0, 3}
	_, _ = clientSide.Write(append(sslReq, bad...))
	resp := make([]byte, 1)
	if _, err := io.ReadFull(clientSide, resp); err != nil || resp[0] != 'N' {
		t.Fatalf("SSL response %q, %v; want N", resp, err)
	}
	if err := <-errc; err == nil || !strings.Contains(err.Error(), "invalid startup message size") {
		t.Fatalf("err = %v", err)
	}
}

func TestReadClientStartup_Errors(t *testing.T) {
	sslReq := make([]byte, 8)
	binary.BigEndian.PutUint32(sslReq[0:4], 8)
	binary.BigEndian.PutUint32(sslReq[4:8], sslRequestCode)
	versionZero := []byte{0, 0, 0, 8, 0, 0, 0, 0}

	tests := []struct {
		name    string
		send    []byte
		wantN   bool
		wantErr string
	}{
		{"EOF before length", nil, false, "EOF"},
		{"EOF in body", []byte{0, 0, 0, 20, 0, 3}, false, "EOF"},
		{"malformed parameters", versionZero, false, "failed to parse startup parameters"},
		{"EOF after SSL request", sslReq, true, "EOF"},
		{"bad length after SSL request", append(append([]byte{}, sslReq...), 0, 0, 0, 2), true, "invalid startup message size"},
		{"EOF in body after SSL request", append(append([]byte{}, sslReq...), 0, 0, 0, 20, 0), true, "EOF"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			proxySide, clientSide := regTCPPair(t)
			defer func() { _ = proxySide.Close() }()
			errc := make(chan error, 1)
			go func() {
				_, _, err := readClientStartup(proxySide)
				errc <- err
			}()
			_, _ = clientSide.Write(tt.send)
			if tt.wantN {
				resp := make([]byte, 1)
				if _, err := io.ReadFull(clientSide, resp); err != nil || resp[0] != 'N' {
					t.Fatalf("SSL response %q, %v; want N", resp, err)
				}
			}
			_ = clientSide.(*net.TCPConn).CloseWrite()
			err := <-errc
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v, want %q", err, tt.wantErr)
			}
			_ = clientSide.Close()
		})
	}
}

// proxyStartupPhase reads the client's startup (declining a second SSL
// request) and relays the backend's authentication to ReadyForQuery.
func TestProxyStartupPhase(t *testing.T) {
	p := New(Config{})
	proxyClient, peerClient := regTCPPair(t)
	proxyServer, peerServer := regTCPPair(t)
	defer func() { _ = peerClient.Close(); _ = peerServer.Close() }()
	startupBackend(t, peerServer,
		regMsg(&pgproto3.AuthenticationOk{}),
		regMsg(&pgproto3.ReadyForQuery{TxStatus: 'I'}))
	go drain(peerClient)
	_, _ = peerClient.Write(testStartupMessage("u", "orders"))
	db, err := p.proxyStartupPhase(proxyClient, proxyServer)
	if err != nil || db != "orders" {
		t.Fatalf("proxyStartupPhase = %q, %v", db, err)
	}
}
