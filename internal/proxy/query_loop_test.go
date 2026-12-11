package proxy

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"

	"pgproxy/internal/config"
	"pgproxy/internal/reporter"
)

// recordingBackend is a fake Postgres for the query phase. It answers each
// Query with CommandComplete and ReadyForQuery(status), each Sync with
// ReadyForQuery(status), and records what it received.
type recordingBackend struct {
	mu   sync.Mutex
	msgs []string // "Q:<sql>", "P:<sql>", "B", "E", "S", "X", "F"
}

func (b *recordingBackend) seen() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.msgs...)
}

func (b *recordingBackend) add(s string) {
	b.mu.Lock()
	b.msgs = append(b.msgs, s)
	b.mu.Unlock()
}

func serveRecordingBackend(conn net.Conn, status byte, tag string) *recordingBackend {
	b := &recordingBackend{}
	go func() {
		be := pgproto3.NewBackend(conn, conn)
		for {
			m, err := be.Receive()
			if err != nil {
				return
			}
			switch v := m.(type) {
			case *pgproto3.Query:
				b.add("Q:" + v.String)
				_, _ = conn.Write(append(regMsg(&pgproto3.CommandComplete{CommandTag: []byte(tag)}),
					regMsg(&pgproto3.ReadyForQuery{TxStatus: status})...))
			case *pgproto3.Parse:
				b.add("P:" + v.Query)
			case *pgproto3.Bind:
				b.add("B")
			case *pgproto3.Execute:
				b.add("E")
			case *pgproto3.FunctionCall:
				b.add("F")
			case *pgproto3.Describe:
				// A sentinel (see replyOrder) is answered, not recorded.
				if r := sentinelReply(v); r != nil {
					_, _ = conn.Write(r)
				}
			case *pgproto3.Sync:
				b.add("S")
				_, _ = conn.Write(regMsg(&pgproto3.ReadyForQuery{TxStatus: status}))
			case *pgproto3.Terminate:
				b.add("X")
			}
		}
	}()
	return b
}

// pgClient reads backend messages on the client side of a session.
type pgClient struct {
	t    testing.TB
	conn net.Conn
	fe   *pgproto3.Frontend
}

func newPGClient(t testing.TB, conn net.Conn) *pgClient {
	return &pgClient{t: t, conn: conn, fe: pgproto3.NewFrontend(conn, conn)}
}

func (c *pgClient) send(msgs ...pgproto3.FrontendMessage) {
	var b []byte
	for _, m := range msgs {
		b = append(b, regMsg(m)...)
	}
	if _, err := c.conn.Write(b); err != nil {
		c.t.Fatalf("client write: %v", err)
	}
}

// until reads messages up to and including the next ReadyForQuery and
// returns a compact description of them.
func (c *pgClient) until() []string {
	c.t.Helper()
	_ = c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var out []string
	for {
		m, err := c.fe.Receive()
		if err != nil {
			c.t.Fatalf("client read after %q: %v", out, err)
		}
		switch v := m.(type) {
		case *pgproto3.ErrorResponse:
			out = append(out, "Error:"+v.Message)
		case *pgproto3.CommandComplete:
			out = append(out, "C:"+string(v.CommandTag))
		case *pgproto3.ReadyForQuery:
			out = append(out, "Z:"+string(v.TxStatus))
			return out
		default:
			out = append(out, fmt.Sprintf("%T", m))
		}
	}
}

type identityMasker struct{}

func (identityMasker) RewriteQuery(_ context.Context, q string) (string, error) { return q, nil }
func (identityMasker) IsEnabled() bool                                          { return true }

type session struct {
	client  *pgClient
	backend *recordingBackend
	reason  chan string
}

// startQueryPhase runs the query phase (blocking or shunt, per p.mode)
// between a test client and a recording fast backend.
func startQueryPhase(t testing.TB, p *Proxy, status byte) *session {
	t.Helper()
	proxyClient, peerClient := regTCPPair(t)
	proxyServer, peerServer := regTCPPair(t)
	t.Cleanup(func() { _ = peerClient.Close(); _ = peerServer.Close() })
	s := &session{
		client:  newPGClient(t, peerClient),
		backend: serveRecordingBackend(peerServer, status, "FAST"),
		reason:  make(chan string, 1),
	}
	go func() {
		if p.mode == config.ModeShunt {
			s.reason <- p.proxyQueryPhaseShunt(proxyClient, proxyServer, "db")
		} else {
			s.reason <- p.proxyQueryPhase(proxyClient, proxyServer, "db")
		}
	}()
	return s
}

func (s *session) terminate(t testing.TB) {
	t.Helper()
	s.client.send(&pgproto3.Terminate{})
	select {
	case r := <-s.reason:
		if r != "client sent Terminate" {
			t.Fatalf("session ended with %q", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("session did not end after Terminate")
	}
}

func equalStrings(a, b []string) bool {
	return strings.Join(a, "\x00") == strings.Join(b, "\x00")
}

// waitSeen waits until the backend has received n messages.
func waitSeen(t *testing.T, b *recordingBackend, n int) []string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if s := b.seen(); len(s) >= n || time.Now().After(deadline) {
			return s
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// An approved query is masked before it reaches the backend, and its metrics
// carry the fingerprint, not the text with its literals.
func TestQueryPhase_MasksForwardedQueryAndReportsMetrics(t *testing.T) {
	metrics := &recordingMetrics{}
	p := New(Config{Mode: config.ModeBlocking, Masker: stubMasker{out: "SELECT '***' AS ssn FROM people"}, MetricsReporter: metrics})
	s := startQueryPhase(t, p, 'I')

	s.client.send(&pgproto3.Query{String: "SELECT ssn FROM people WHERE id = 4111"})
	if got := s.client.until(); !equalStrings(got, []string{"C:FAST", "Z:I"}) {
		t.Fatalf("client got %q", got)
	}
	if got := s.backend.seen(); len(got) != 1 || got[0] != "Q:SELECT '***' AS ssn FROM people" {
		t.Fatalf("backend got %q, want only the masked query", got)
	}
	s.terminate(t)

	var m []*reporter.QueryMetrics
	for deadline := time.Now().Add(5 * time.Second); len(m) == 0 && time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		m = metrics.snapshot()
	}
	if len(m) != 1 {
		t.Fatalf("%d metrics reported, want 1", len(m))
	}
	if m[0].QueryStatus != reporter.QueryStatusSuccess || m[0].Database != "db" || m[0].BackendLatency == nil {
		t.Errorf("metrics = %+v", m[0])
	}
	if strings.Contains(m[0].QueryText, "4111") || m[0].QueryText != m[0].Fingerprint {
		t.Errorf("metrics query text %q: want the fingerprint only", m[0].QueryText)
	}
}

type panickingMetrics struct{ recordingMetrics }

func (*panickingMetrics) ReportMetrics(context.Context, *reporter.QueryMetrics) error {
	panic("metrics bug")
}

// A panic while reporting metrics is contained to that goroutine: the session
// carries on.
func TestQueryPhase_MetricsPanicDoesNotEndSession(t *testing.T) {
	p := New(Config{Mode: config.ModeBlocking, MetricsReporter: &panickingMetrics{}})
	s := startQueryPhase(t, p, 'I')
	for i := 0; i < 2; i++ {
		s.client.send(&pgproto3.Query{String: "SELECT 1"})
		if got := s.client.until(); !equalStrings(got, []string{"C:FAST", "Z:I"}) {
			t.Fatalf("query %d: client got %q", i, got)
		}
	}
	time.Sleep(50 * time.Millisecond) // let the reporting goroutines run
	s.terminate(t)
}

// ANALYSIS_FAILURE_MODE: open forwards a query whose analysis failed; closed
// refuses it with the backend's transaction status and forwards nothing.
func TestQueryPhase_AnalysisFailureMode(t *testing.T) {
	open := startQueryPhase(t, New(Config{Mode: config.ModeBlocking, Analyzer: failingAgent{}}), 'I')
	open.client.send(&pgproto3.Query{String: "SELECT * FROM orders"})
	if got := open.client.until(); !equalStrings(got, []string{"C:FAST", "Z:I"}) {
		t.Fatalf("open: client got %q", got)
	}
	if got := open.backend.seen(); len(got) != 1 {
		t.Fatalf("open: backend got %q", got)
	}
	open.terminate(t)

	closed := startQueryPhase(t, New(Config{Mode: config.ModeBlocking, Analyzer: failingAgent{}, AnalysisFailClosed: true}), 'I')
	closed.client.send(&pgproto3.Query{String: "SELECT * FROM orders"})
	if got := closed.client.until(); len(got) != 2 || !strings.Contains(got[0], analysisUnavailableReason) || got[1] != "Z:I" {
		t.Fatalf("closed: client got %q", got)
	}
	closed.terminate(t)
	// The refusal rides on a Sync the proxy sends; the query itself is never forwarded.
	if got := waitSeen(t, closed.backend, 2); !equalStrings(got, []string{"S", "X"}) {
		t.Fatalf("closed: backend got %q, want the proxy's Sync and Terminate only", got)
	}
}

// In shunt mode, writes and transactions are refused with the fast node's
// current transaction status; a refused Parse discards the client's
// following messages until Sync; the session policy (FunctionCall with
// masking on) is enforced; and a Terminate during the skip ends the session.
func TestShuntQueryPhase_RefusalsAndSkipUntilSync(t *testing.T) {
	p := New(Config{Mode: config.ModeShunt, Masker: identityMasker{}})
	s := startQueryPhase(t, p, 'T')

	s.client.send(&pgproto3.Query{String: "SELECT 1"})
	if got := s.client.until(); !equalStrings(got, []string{"C:FAST", "Z:T"}) {
		t.Fatalf("approved query: client got %q", got)
	}
	s.client.send(&pgproto3.Query{String: "INSERT INTO t VALUES (1)"})
	if got := s.client.until(); len(got) != 2 || !strings.Contains(got[0], "write operations not allowed") || got[1] != "Z:T" {
		t.Fatalf("write: client got %q, want a refusal reporting status T", got)
	}
	s.client.send(&pgproto3.Query{String: "COMMIT"})
	if got := s.client.until(); len(got) != 2 || !strings.Contains(got[0], "transactions not allowed") || got[1] != "Z:T" {
		t.Fatalf("transaction: client got %q", got)
	}
	s.client.send(&pgproto3.FunctionCall{Function: 1234})
	if got := s.client.until(); len(got) != 2 || !strings.Contains(got[0], "function call messages are not allowed") {
		t.Fatalf("FunctionCall: client got %q", got)
	}
	s.client.send(
		&pgproto3.Parse{Query: "DELETE FROM t WHERE id = $1"},
		&pgproto3.Bind{Parameters: [][]byte{[]byte("1")}},
		&pgproto3.Execute{},
		&pgproto3.Sync{},
	)
	// The refusal, then the fast node's ReadyForQuery for the forwarded Sync.
	if got := s.client.until(); len(got) != 2 || !strings.Contains(got[0], "write operations not allowed") || got[1] != "Z:T" {
		t.Fatalf("refused Parse: client got %q", got)
	}
	// One Sync per refused Query or FunctionCall (sent by the proxy), then the client's own Sync.
	if got := waitSeen(t, s.backend, 5); !equalStrings(got, []string{"Q:SELECT 1", "S", "S", "S", "S"}) {
		t.Fatalf("fast node got %q, want the approved query and Syncs only", got)
	}

	// A Terminate while skipping after a refused Parse still ends the session.
	s.client.send(&pgproto3.Parse{Query: "UPDATE t SET x = 1"}, &pgproto3.Bind{})
	s.terminate(t)
	if got := waitSeen(t, s.backend, 6); !equalStrings(got, []string{"Q:SELECT 1", "S", "S", "S", "S", "X"}) {
		t.Fatalf("fast node got %q after the second refused Parse", got)
	}
}

// Masking failure and fail-closed analysis refuse the query in shunt mode
// without sending it to either node.
func TestShuntQueryPhase_MaskingFailureAndFailClosed(t *testing.T) {
	masked := startQueryPhase(t, New(Config{Mode: config.ModeShunt, Masker: regFailMasker{}}), 'I')
	masked.client.send(&pgproto3.Query{String: "SELECT ssn FROM people"})
	if got := masked.client.until(); len(got) != 2 || !strings.Contains(got[0], "masking failed") {
		t.Fatalf("masking failure: client got %q", got)
	}
	masked.terminate(t)
	if got := waitSeen(t, masked.backend, 2); !equalStrings(got, []string{"S", "X"}) {
		t.Fatalf("masking failure: fast node got %q", got)
	}

	closed := startQueryPhase(t, New(Config{Mode: config.ModeShunt, Analyzer: failingAgent{}, AnalysisFailClosed: true}), 'I')
	closed.client.send(&pgproto3.Query{String: "SELECT * FROM orders"})
	if got := closed.client.until(); len(got) != 2 || !strings.Contains(got[0], analysisUnavailableReason) || got[1] != "Z:I" {
		t.Fatalf("fail closed: client got %q", got)
	}
	closed.terminate(t)
	if got := waitSeen(t, closed.backend, 2); !equalStrings(got, []string{"S", "X"}) {
		t.Fatalf("fail closed: fast node got %q", got)
	}
}

// shuntNode is a fake shunt Postgres: it authenticates with auth, then
// answers SET ROLE and queries, recording them.
func startShuntNode(t testing.TB, auth []byte) (string, *recordingBackend) {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	rec := &recordingBackend{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				be := pgproto3.NewBackend(c, c)
				sm, err := be.ReceiveStartupMessage()
				if err != nil {
					return
				}
				rec.add("startup:" + sm.(*pgproto3.StartupMessage).Parameters["user"])
				if auth != nil {
					_, _ = c.Write(auth)
					_ = be.SetAuthType(pgproto3.AuthTypeCleartextPassword)
					m, err := be.Receive()
					if err != nil {
						return
					}
					rec.add("password:" + m.(*pgproto3.PasswordMessage).Password)
				}
				_, _ = c.Write(append(regMsg(&pgproto3.AuthenticationOk{}), regMsg(&pgproto3.ReadyForQuery{TxStatus: 'I'})...))
				for {
					m, err := be.Receive()
					if err != nil {
						return
					}
					if _, ok := m.(*pgproto3.Sync); ok {
						_, _ = c.Write(regMsg(&pgproto3.ReadyForQuery{TxStatus: 'I'}))
						continue
					}
					q, ok := m.(*pgproto3.Query)
					if !ok {
						continue
					}
					rec.add("Q:" + q.String)
					var out []byte
					switch {
					case strings.HasPrefix(q.String, "SET ROLE"):
						out = regMsg(&pgproto3.CommandComplete{CommandTag: []byte("SET")})
					case strings.Contains(q.String, "missing_table"):
						out = regMsg(&pgproto3.ErrorResponse{Severity: "ERROR", Code: "42P01", Message: "relation does not exist"})
					default:
						out = regMsg(&pgproto3.CommandComplete{CommandTag: []byte("SHUNT")})
					}
					_, _ = c.Write(append(out, regMsg(&pgproto3.ReadyForQuery{TxStatus: 'I'})...))
				}
			}(c)
		}
	}()
	return ln.Addr().String(), rec
}

// A rejected query is masked and routed to the shunt node, which the proxy
// logs in to with the shunt credentials and the session's per-user role.
// The shunt's replies (errors marked as shunted) reach the client, and the
// shunt connection is reused for the next shunted query.
func TestShuntQueryPhase_RoutesToShuntNode(t *testing.T) {
	shuntAddr, shunt := startShuntNode(t, nil)
	p := New(Config{
		Mode:          config.ModeShunt,
		Analyzer:      shuntAllAgent{},
		Masker:        stubMasker{out: "SELECT '***' FROM missing_table_or_big"},
		ShuntAddr:     shuntAddr,
		ShuntSSLMode:  "disable",
		ShuntUser:     "shunt_svc",
		ShuntDatabase: "db",
	})
	proxyClient, peerClient := regTCPPair(t)
	proxyServer, peerServer := regTCPPair(t)
	t.Cleanup(func() { _ = peerClient.Close(); _ = peerServer.Close() })
	p.connContexts.Store(proxyClient, &connContext{database: "db", username: "alice", pgRole: "pg_analyst"})
	fast := serveRecordingBackend(peerServer, 'I', "FAST")
	client := newPGClient(t, peerClient)
	reason := make(chan string, 1)
	go func() { reason <- p.proxyQueryPhaseShunt(proxyClient, proxyServer, "db") }()

	client.send(&pgproto3.Query{String: "SELECT ssn FROM big"})
	got := client.until()
	if len(got) != 2 || !strings.Contains(got[0], "relation does not exist") || got[1] != "Z:I" {
		t.Fatalf("client got %q, want the shunt node's error and ReadyForQuery", got)
	}
	client.send(&pgproto3.Query{String: "SELECT ssn FROM big2"})
	if got := client.until(); len(got) != 2 || got[1] != "Z:I" {
		t.Fatalf("second shunted query: client got %q", got)
	}

	want := []string{
		"startup:shunt_svc",
		`Q:SET ROLE "pg_analyst"`,
		"Q:SELECT '***' FROM missing_table_or_big",
		"Q:SELECT '***' FROM missing_table_or_big",
	}
	if s := waitSeen(t, shunt, len(want)); !equalStrings(s, want) {
		t.Fatalf("shunt node got %q, want %q", s, want)
	}
	if s := fast.seen(); len(s) != 0 {
		t.Fatalf("fast node got %q, want nothing", s)
	}
	client.send(&pgproto3.Terminate{})
	if r := <-reason; r != "client sent Terminate" {
		t.Fatalf("session ended with %q", r)
	}
}
