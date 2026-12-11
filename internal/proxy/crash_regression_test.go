package proxy

// Regression tests for process crashes, leaks and races in the query and
// startup phases.
// Before the fixes, several of these panicked and killed the test binary.

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"pgproxy/internal/agent"
	"pgproxy/internal/config"

	"github.com/jackc/pgx/v5/pgproto3"
)

func regTCPPair(t testing.TB) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	ch := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		ch <- c
	}()
	a, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return a, <-ch
}

func regMsg(m pgproto3.Message) []byte {
	b, _ := m.Encode(nil)
	return b
}

var regTerminate = []byte{'X', 0, 0, 0, 4}

// A startup length of 4..7 used to pass the size check and then panic on
// startupBody[:4], killing the whole process before any authentication.
func TestStartupMessageTooShortIsRejected(t *testing.T) {
	for _, n := range []uint32{4, 5, 7} {
		p := New(Config{})
		client, peer := net.Pipe()
		server, _ := net.Pipe()
		go func() {
			b := make([]byte, n)
			binary.BigEndian.PutUint32(b, n)
			_, _ = peer.Write(b)
		}()
		if _, err := p.proxyStartupPhase(client, server); err == nil {
			t.Errorf("len %d: expected error from proxyStartupPhase", n)
		}

		client2, peer2 := net.Pipe()
		go func() {
			b := make([]byte, n)
			binary.BigEndian.PutUint32(b, n)
			_, _ = peer2.Write(b)
		}()
		if _, _, _, err := p.authenticateClient(client2); err == nil {
			t.Errorf("len %d: expected error from authenticateClient", n)
		}
	}
}

type closeTrackConn struct {
	net.Conn
	closed *atomic.Bool
}

func (c *closeTrackConn) Close() error { c.closed.Store(true); return c.Conn.Close() }

// A failed TLS negotiation used to return a nil conn, so the deferred Close
// skipped the original socket (every NLB health check leaked one).
func TestSSLNegotiationFailureClosesSocket(t *testing.T) {
	p := New(Config{RequireClientTLS: true})
	srv, cli := net.Pipe()
	var closed atomic.Bool
	go func() {
		b := make([]byte, 8)
		binary.BigEndian.PutUint32(b, 16) // not an SSLRequest (nor a CancelRequest)
		binary.BigEndian.PutUint32(b[4:], 196608)
		_, _ = cli.Write(b)
	}()
	p.handleConnection(&closeTrackConn{Conn: srv, closed: &closed})
	if !closed.Load() {
		t.Fatal("client socket not closed after TLS negotiation failure")
	}
}

// After login there was no message size limit: a 5-byte header declaring 1 GiB
// made pgproto3 allocate 1 GiB up front.
func TestQueryPhaseRejectsOversizedMessage(t *testing.T) {
	p := New(Config{})
	cs, cc := net.Pipe()
	ss, sc := net.Pipe()
	go func() { _, _ = io.Copy(io.Discard, sc) }()

	var before runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)

	done := make(chan string, 1)
	go func() { done <- p.proxyQueryPhase(cs, ss, "db") }()
	go func() { _, _ = io.Copy(io.Discard, cc) }()

	hdr := make([]byte, 5)
	hdr[0] = 'Q'
	binary.BigEndian.PutUint32(hdr[1:], 1<<30)
	_, _ = cc.Write(hdr)

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("proxyQueryPhase did not reject the oversized message")
	}
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	if grown := int64(after.HeapAlloc) - int64(before.HeapAlloc); grown > 64<<20 {
		t.Fatalf("heap grew by %d MiB for a 5-byte message", grown>>20)
	}
	_ = cc.Close()
	_ = sc.Close()
}

// close(clientWrites) used to race senders still selecting on it, giving
// "panic: send on closed channel" in roughly half of runs.
func TestQueryPhaseTeardownDoesNotPanic(t *testing.T) {
	var blob []byte
	for i := 0; i < 5000; i++ {
		blob = append(blob, regMsg(&pgproto3.ParameterStatus{Name: "x", Value: "y"})...)
	}
	p := New(Config{Mode: config.ModeBlocking})
	for i := 0; i < 100; i++ {
		proxyClient, peerClient := regTCPPair(t)
		proxyServer, peerServer := regTCPPair(t)
		go func() { _, _ = peerServer.Write(blob) }()
		go func() { _, _ = io.Copy(io.Discard, peerClient) }()
		go func() {
			time.Sleep(time.Millisecond)
			_, _ = peerClient.Write(regTerminate)
		}()
		p.proxyQueryPhase(proxyClient, proxyServer, "db")
		_ = proxyClient.Close()
		_ = proxyServer.Close()
		_ = peerClient.Close()
		_ = peerServer.Close()
	}
}

type regSlowRejectAgent struct{ d time.Duration }

func (a regSlowRejectAgent) AnalyzeQuery(ctx context.Context, db, q string) (*agent.QueryDecision, error) {
	time.Sleep(a.d)
	return &agent.QueryDecision{Approved: false, Reason: "slow"}, nil
}
func (regSlowRejectAgent) WarmupDatabase(context.Context, string) error { return nil }
func (regSlowRejectAgent) Close() error                                 { return nil }

// The backend closing while LLM analysis is in flight used to let the blocked
// reply be sent on the closed channel.
func TestQueryPhaseBackendCloseDuringAnalysis(t *testing.T) {
	for i := 0; i < 10; i++ {
		p := New(Config{Mode: config.ModeBlocking, Analyzer: regSlowRejectAgent{d: 100 * time.Millisecond}})
		cs, cc := net.Pipe()
		ss, sc := net.Pipe()
		go func() { _, _ = io.Copy(io.Discard, cc) }()
		done := make(chan string, 1)
		go func() { done <- p.proxyQueryPhase(cs, ss, "db") }()
		_, _ = cc.Write(regMsg(&pgproto3.Query{String: "SELECT * FROM t"}))
		time.Sleep(20 * time.Millisecond)
		_ = sc.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("proxyQueryPhase did not return after backend close")
		}
		_ = cc.Close()
	}
}

type regFailMasker struct{}

func (regFailMasker) RewriteQuery(ctx context.Context, q string) (string, error) {
	return "", errors.New("parse error")
}
func (regFailMasker) IsEnabled() bool { return true }

// The masking-failure path wrote to clientConn directly with a 5s write
// deadline it never cleared, so the next write more than 5s later killed the
// session. It also sent no ReadyForQuery.
func TestMaskingFailureKeepsSessionUsable(t *testing.T) {
	if testing.Short() {
		t.Skip("takes ~7s")
	}
	p := New(Config{Mode: config.ModeBlocking, Masker: regFailMasker{}})
	proxyClient, peerClient := regTCPPair(t)
	proxyServer, peerServer := regTCPPair(t)
	defer func() { _ = peerClient.Close() }()
	defer func() { _ = peerServer.Close() }()
	go answerSyncs(peerServer)

	gotRFQ := make(chan struct{}, 1)
	go func() {
		fe := pgproto3.NewFrontend(peerClient, peerClient)
		for {
			m, err := fe.Receive()
			if err != nil {
				return
			}
			if _, ok := m.(*pgproto3.ReadyForQuery); ok {
				select {
				case gotRFQ <- struct{}{}:
				default:
				}
			}
		}
	}()

	_, _ = peerClient.Write(regMsg(&pgproto3.Query{String: "select ssn from users"}))
	go func() {
		time.Sleep(6 * time.Second)
		_, _ = peerServer.Write(regMsg(&pgproto3.ParameterStatus{Name: "TimeZone", Value: "UTC"}))
		time.Sleep(time.Second)
		_, _ = peerClient.Write(regTerminate)
	}()
	reason := p.proxyQueryPhase(proxyClient, proxyServer, "db")
	if reason != "client sent Terminate" {
		t.Fatalf("session ended with %q, want a clean Terminate", reason)
	}
	select {
	case <-gotRFQ:
	default:
		t.Fatal("no ReadyForQuery sent after masking failure")
	}
}

// fakeShunt accepts connections, completes a trivial startup, reads one query
// and optionally answers it.
func fakeShunt(t *testing.T, respond bool) string {
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				hdr := make([]byte, 4)
				if _, err := io.ReadFull(c, hdr); err != nil {
					return
				}
				body := make([]byte, binary.BigEndian.Uint32(hdr)-4)
				_, _ = io.ReadFull(c, body)
				_, _ = c.Write(regMsg(&pgproto3.AuthenticationOk{}))
				_, _ = c.Write(regMsg(&pgproto3.ReadyForQuery{TxStatus: 'I'}))
				h := make([]byte, 5)
				if _, err := io.ReadFull(c, h); err != nil {
					return
				}
				b := make([]byte, binary.BigEndian.Uint32(h[1:])-4)
				_, _ = io.ReadFull(c, b)
				if respond {
					var out []byte
					for i := 0; i < 50; i++ {
						out = append(out, regMsg(&pgproto3.CommandComplete{CommandTag: []byte("SELECT 1")})...)
					}
					out = append(out, regMsg(&pgproto3.ReadyForQuery{TxStatus: 'I'})...)
					_, _ = c.Write(out)
				}
				_, _ = io.Copy(io.Discard, c) // idle until closed
			}(c)
		}
	}()
	return ln.Addr().String()
}

func runShuntWithFastClose(t *testing.T, respond bool) chan string {
	p := New(Config{Mode: config.ModeShunt, Analyzer: regSlowRejectAgent{d: 300 * time.Millisecond}})
	p.shuntAddr = fakeShunt(t, respond)
	proxyClient, peerClient := regTCPPair(t)
	proxyServer, peerServer := regTCPPair(t)
	t.Cleanup(func() { _ = peerClient.Close(); _ = proxyClient.Close(); _ = proxyServer.Close() })
	go func() { _, _ = io.Copy(io.Discard, peerClient) }()
	_, _ = peerClient.Write(regMsg(&pgproto3.Query{String: "select * from big_table"}))
	go func() {
		time.Sleep(50 * time.Millisecond)
		_ = peerServer.Close() // fast backend goes away while analysis is in flight
	}()
	res := make(chan string, 1)
	go func() { res <- p.proxyQueryPhaseShunt(proxyClient, proxyServer, "db") }()
	return res
}

// A shunt connection opened after teardown used to leak (wg.Wait never returned)
// or panic when its reader sent on the closed channel.
func TestShuntConnNotOpenedAfterTeardown(t *testing.T) {
	for _, respond := range []bool{false, true} {
		for i := 0; i < 5; i++ {
			select {
			case <-runShuntWithFastClose(t, respond):
			case <-time.After(5 * time.Second):
				t.Fatalf("respond=%v: proxyQueryPhaseShunt still blocked after fast backend closed", respond)
			}
		}
	}
}

// activeConns used to be read without connMu (race detector).
func TestActiveConnsReadIsLocked(t *testing.T) {
	p := New(Config{Mode: config.ModeBlocking})
	p.maxConns = 0 // force the reject branch that logs the count
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			p.connMu.Lock()
			p.activeConns++
			p.connMu.Unlock()
			p.releaseConnection()
		}
	}()
	for i := 0; i < 50; i++ {
		a, b := net.Pipe()
		go func() { _, _ = io.Copy(io.Discard, b) }()
		p.handleConnection(a)
		_ = b.Close()
	}
	close(stop)
	wg.Wait()
}

func TestNextAcceptBackoff(t *testing.T) {
	d := time.Duration(0)
	want := []time.Duration{5 * time.Millisecond, 10 * time.Millisecond, 20 * time.Millisecond}
	for _, w := range want {
		d = nextAcceptBackoff(d)
		if d != w {
			t.Fatalf("got %v, want %v", d, w)
		}
	}
	for i := 0; i < 20; i++ {
		d = nextAcceptBackoff(d)
	}
	if d != time.Second {
		t.Fatalf("backoff not capped at 1s: %v", d)
	}
}

func TestApprovalCacheKeyIsScopedToDatabase(t *testing.T) {
	fp := fingerprintQuery("SELECT * FROM orders WHERE id = 1")
	if approvalCacheKey("dev", fp) == approvalCacheKey("prod", fp) {
		t.Fatal("approval cache key must differ between databases")
	}
	if first, again := approvalCacheKey("prod", fp), approvalCacheKey("prod", fp); first != again {
		t.Fatal("approval cache key must be stable")
	}
	if approvalCacheKey("prod", fp) == fp {
		t.Fatal("approval cache key must not be the bare fingerprint (old, unscoped entries)")
	}
}

func TestStorableQueryHonoursStoreRawQuery(t *testing.T) {
	p := New(Config{})
	if got := p.storableQuery("SELECT * FROM t WHERE ssn = '123'", "fp"); got != "fp" {
		t.Fatalf("raw SQL stored with STORE_RAW_QUERY off: %q", got)
	}
	p.storeRawQuery = true
	if got := p.storableQuery("q", "fp"); got != "q" {
		t.Fatalf("raw SQL not stored with STORE_RAW_QUERY on: %q", got)
	}
}

type rejectAgent struct{}

func (rejectAgent) AnalyzeQuery(ctx context.Context, db, q string) (*agent.QueryDecision, error) {
	return &agent.QueryDecision{Approved: false, Reason: "too slow"}, nil
}
func (rejectAgent) WarmupDatabase(context.Context, string) error { return nil }
func (rejectAgent) Close() error                                 { return nil }

// A refused Parse used to answer ErrorResponse+ReadyForQuery at once while the
// client's Bind/Execute still reached the backend, where they ran a previously
// prepared unnamed statement with the new parameters. They must be discarded
// until Sync, and only the backend's ReadyForQuery (for that Sync) is sent.
func TestRefusedParseSkipsUntilSync(t *testing.T) {
	p := New(Config{Mode: config.ModeBlocking, Analyzer: rejectAgent{}})
	proxyClient, peerClient := regTCPPair(t)
	proxyServer, peerServer := regTCPPair(t)
	defer func() { _ = peerClient.Close(); _ = peerServer.Close() }()

	// Fake backend: record message types; answer Sync with ReadyForQuery 'T'.
	got := make(chan byte, 32)
	go func() {
		be := pgproto3.NewBackend(peerServer, peerServer)
		for {
			m, err := be.Receive()
			if err != nil {
				close(got)
				return
			}
			switch v := m.(type) {
			case *pgproto3.Parse:
				got <- 'P'
			case *pgproto3.Bind:
				got <- 'B'
			case *pgproto3.Execute:
				got <- 'E'
			case *pgproto3.Describe:
				if b := sentinelReply(v); b != nil {
					_, _ = peerServer.Write(b)
				}
			case *pgproto3.Sync:
				got <- 'S'
				_, _ = peerServer.Write(regMsg(&pgproto3.ReadyForQuery{TxStatus: 'T'}))
			case *pgproto3.Terminate:
				got <- 'X'
			}
		}
	}()

	var rfqs []byte
	var errs int
	clientDone := make(chan struct{})
	go func() {
		defer close(clientDone)
		fe := pgproto3.NewFrontend(peerClient, peerClient)
		for {
			m, err := fe.Receive()
			if err != nil {
				return
			}
			switch v := m.(type) {
			case *pgproto3.ErrorResponse:
				errs++
			case *pgproto3.ReadyForQuery:
				rfqs = append(rfqs, v.TxStatus)
				_, _ = peerClient.Write(regTerminate)
			}
		}
	}()

	var batch []byte
	for _, m := range []pgproto3.FrontendMessage{
		&pgproto3.Parse{Query: "SELECT * FROM big a CROSS JOIN big b WHERE a.id = $1"},
		&pgproto3.Bind{Parameters: [][]byte{[]byte("1")}},
		&pgproto3.Execute{},
		&pgproto3.Sync{},
	} {
		batch = append(batch, regMsg(m)...)
	}
	_, _ = peerClient.Write(batch)

	reason := p.proxyQueryPhase(proxyClient, proxyServer, "db")
	_ = peerClient.Close()
	<-clientDone

	var seen []byte
	for {
		select {
		case b, ok := <-got:
			if !ok {
				goto checked
			}
			seen = append(seen, b)
		case <-time.After(2 * time.Second):
			goto checked
		}
	}
checked:
	for _, b := range seen {
		if b == 'P' || b == 'B' || b == 'E' {
			t.Fatalf("backend received %q from a refused batch (all: %q)", b, seen)
		}
	}
	if errs != 1 || len(rfqs) != 1 || rfqs[0] != 'T' {
		t.Fatalf("client got %d errors and ReadyForQuery %q, want 1 error and one RFQ 'T' (reason %q)", errs, rfqs, reason)
	}
}
