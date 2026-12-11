package proxy

import (
	"context"
	"crypto/md5"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"

	"pgproxy/internal/agent"
	"pgproxy/internal/cache"
	"pgproxy/internal/config"
	"pgproxy/internal/masking"
)

// sslDecliningBackend answers the first connection's SSL request with 'N'
// and counts connections. If closeAfterFirst, it stops listening after
// that, so the plain-text redial is refused.
func sslDecliningBackend(t *testing.T, closeAfterFirst bool) (string, *atomic.Int32) {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var n atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if n.Add(1) == 1 {
				req := make([]byte, 8)
				_, _ = io.ReadFull(c, req)
				_, _ = c.Write([]byte{'N'})
				if closeAfterFirst {
					_ = ln.Close()
				}
			}
			go func(c net.Conn) { _, _ = io.Copy(io.Discard, c); _ = c.Close() }(c)
		}
	}()
	return ln.Addr().String(), &n
}

// sslmode=prefer falls back to a new plain connection when the backend
// declines TLS; require does not.
func TestConnectBackend_PreferFallsBackToPlain(t *testing.T) {
	p := New(Config{BackendStartupTimeout: 2 * time.Second})

	addr, conns := sslDecliningBackend(t, false)
	c, err := p.connectBackend(addr, "prefer", nil)
	if err != nil {
		t.Fatalf("prefer: %v", err)
	}
	defer func() { _ = c.Close() }()
	if _, isTLS := c.(*tls.Conn); isTLS {
		t.Fatal("fallback connection is TLS")
	}
	for deadline := time.Now().Add(2 * time.Second); conns.Load() < 2 && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond) // the accept loop counts the redial asynchronously
	}
	if n := conns.Load(); n != 2 {
		t.Fatalf("%d connections, want the SSL probe plus one plain redial", n)
	}
	if dl, ok := deadlineOf(c); !ok || dl.IsZero() {
		t.Fatal("the plain fallback connection carries no startup deadline")
	}

	addr, _ = sslDecliningBackend(t, false)
	if _, err := p.connectBackend(addr, "require", nil); err == nil || !strings.Contains(err.Error(), "does not support SSL") {
		t.Fatalf("require: err = %v", err)
	}

	addr, _ = sslDecliningBackend(t, true)
	if _, err := p.connectBackend(addr, "prefer", nil); err == nil {
		t.Fatal("prefer: a refused plain redial must fail")
	}
}

// deadlineOf reports whether a read on c times out (a deadline is set),
// without consuming data: the fake backend never writes.
func deadlineOf(c net.Conn) (time.Time, bool) {
	errc := make(chan error, 1)
	go func() {
		_, err := c.Read(make([]byte, 1))
		errc <- err
	}()
	select {
	case err := <-errc:
		var ne net.Error
		return time.Now(), errors.As(err, &ne) && ne.Timeout()
	case <-time.After(5 * time.Second):
		return time.Time{}, false
	}
}

// scriptedSCRAMServer reads the SASLInitialResponse and writes reply.
func scriptedSCRAMServer(conn net.Conn, reply []byte) {
	defer func() { _ = conn.Close() }()
	h := make([]byte, 5)
	if _, err := io.ReadFull(conn, h); err != nil {
		return
	}
	if _, err := io.ReadFull(conn, make([]byte, binary.BigEndian.Uint32(h[1:5])-4)); err != nil {
		return
	}
	_, _ = conn.Write(reply)
}

func TestSCRAMRejectsMalformedBackendMessages(t *testing.T) {
	first := []struct {
		name, want string
		reply      []byte
	}{
		{"error with bad length", "error reading details", []byte{'E', 0, 0, 0, 2}},
		{"error truncated", "error reading details", []byte{'E', 0, 0, 0, 20, 'S'}},
		{"continue too short", "malformed SASL continue", []byte{'R', 0, 0, 0, 6, 0, 11}},
	}
	for _, tc := range first {
		t.Run(tc.name, func(t *testing.T) {
			client, server := net.Pipe()
			go scriptedSCRAMServer(server, tc.reply)
			err := (&Proxy{}).performSCRAMAuth(client, "svc", "secret")
			_ = client.Close()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
	final := []struct {
		name, want string
		reply      []byte
	}{
		{"final error with bad length", "error reading details", []byte{'E', 0, 0, 0, 2}},
		{"final too short", "malformed SASL final", []byte{'R', 0, 0, 0, 6, 0, 12}},
	}
	for _, tc := range final {
		t.Run(tc.name, func(t *testing.T) {
			client, server := net.Pipe()
			go fakeSCRAMServer(t, server, "secret", 4096, func([]byte) []byte { return tc.reply })
			err := (&Proxy{}).performSCRAMAuth(client, "svc", "secret")
			_ = client.Close()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestReadBackendBodyTruncated(t *testing.T) {
	client, server := net.Pipe()
	go func() { _, _ = server.Write([]byte{1, 2}); _ = server.Close() }()
	if _, err := (&Proxy{}).readBackendBody(client, []byte{'R', 0, 0, 0, 12}); err == nil {
		t.Fatal("a truncated body must be an error")
	}
}

// shuntAuthBackend reads the shunt startup, sends msgs and returns the next
// message the proxy sends (its password reply, if any).
func shuntAuthBackend(conn net.Conn, msgs ...[]byte) <-chan string {
	got := make(chan string, 1)
	go func() {
		be := pgproto3.NewBackend(conn, conn)
		if _, err := be.ReceiveStartupMessage(); err != nil {
			got <- ""
			return
		}
		for _, m := range msgs {
			_, _ = conn.Write(m)
		}
		_ = be.SetAuthType(pgproto3.AuthTypeCleartextPassword)
		m, err := be.Receive()
		if err != nil {
			got <- ""
			return
		}
		got <- m.(*pgproto3.PasswordMessage).Password
		_, _ = conn.Write(append(regMsg(&pgproto3.AuthenticationOk{}), regMsg(&pgproto3.ReadyForQuery{TxStatus: 'I'})...))
	}()
	return got
}

func TestProxyStartupPhaseForShunt_AuthBranches(t *testing.T) {
	salt := []byte{1, 2, 3, 4}
	inner := md5.Sum([]byte("shpw" + "shunt_svc"))
	outer := md5.Sum([]byte(hex.EncodeToString(inner[:]) + string(salt)))
	wantMD5 := "md5" + hex.EncodeToString(outer[:])

	tests := []struct {
		name     string
		insecure bool
		auth     []byte
		wantErr  string
		wantPW   string
	}{
		{name: "cleartext refused without TLS", auth: regMsg(&pgproto3.AuthenticationCleartextPassword{}), wantErr: "non-TLS"},
		{name: "cleartext with opt-in", insecure: true, auth: regMsg(&pgproto3.AuthenticationCleartextPassword{}), wantPW: "shpw"},
		{name: "MD5", auth: regMsg(&pgproto3.AuthenticationMD5Password{Salt: [4]byte(salt)}), wantPW: wantMD5},
		{name: "unsupported", auth: regMsg(&pgproto3.AuthenticationGSS{}), wantErr: "unsupported authentication type 7"},
		{name: "startup error", auth: regMsg(&pgproto3.ErrorResponse{Severity: "FATAL", Message: "no such role shunt_svc"}), wantErr: "shunt node error during startup"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := New(Config{ShuntUser: "shunt_svc", ShuntPassword: "shpw", ShuntDatabase: "db", AllowInsecureBackendPassword: tt.insecure})
			proxySide, peer := regTCPPair(t)
			defer func() { _ = proxySide.Close(); _ = peer.Close() }()
			got := shuntAuthBackend(peer, tt.auth)
			err := p.proxyStartupPhaseForShunt(nil, proxySide)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want %q", err, tt.wantErr)
				}
				if strings.Contains(err.Error(), "shunt_svc") {
					t.Errorf("error carries the backend's message: %v", err)
				}
				_ = proxySide.Close()
				if pw := <-got; pw != "" {
					t.Fatalf("password %q sent after a refusal", pw)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if pw := <-got; pw != tt.wantPW {
				t.Fatalf("password %q, want %q", pw, tt.wantPW)
			}
		})
	}
}

// A full limiter map first drops entries idle for over a minute.
func TestShrinkIPLimitersDropsStaleFirst(t *testing.T) {
	p := New(Config{MaxConnsPerIPPerMin: 60})
	old := time.Now().Add(-2 * time.Minute)
	for i := 0; i < maxIPLimiters; i++ {
		ip := fmt.Sprintf("10.%d.%d.%d", i>>16&0xff, i>>8&0xff, i&0xff)
		p.ipLimiters[ip] = &ipLimiterEntry{lastSeen: old}
	}
	p.ipLimiters["192.0.2.1"] = &ipLimiterEntry{lastSeen: time.Now()} // one recently used entry
	_ = p.getIPLimiter("192.0.2.2")
	if n := len(p.ipLimiters); n != 2 {
		t.Fatalf("%d limiters left, want only the recent and the new entry", n)
	}
	if _, ok := p.ipLimiters["192.0.2.1"]; !ok {
		t.Fatal("a recently used limiter was dropped while stale ones were available")
	}
	if _, ok := p.ipLimiters["192.0.2.2"]; !ok {
		t.Fatal("new limiter not added")
	}
}

type countingAgent struct {
	calls    atomic.Int32
	decision agent.QueryDecision
}

func (a *countingAgent) AnalyzeQuery(context.Context, string, string) (*agent.QueryDecision, error) {
	a.calls.Add(1)
	d := a.decision
	return &d, nil
}
func (*countingAgent) WarmupDatabase(context.Context, string) error { return nil }
func (*countingAgent) Close() error                                 { return nil }

type failingCache struct {
	cache.MemoryApprovalCache
	mu   sync.Mutex
	sets int
}

func (*failingCache) Get(context.Context, string) (*cache.ApprovedQuery, error) {
	return nil, errors.New("valkey down")
}
func (c *failingCache) Set(context.Context, string, *cache.ApprovedQuery, time.Duration) error {
	c.mu.Lock()
	c.sets++
	c.mu.Unlock()
	return errors.New("valkey down")
}

// Decisions are cached with the LLM's details stripped of the query's
// literals (STORE_RAW_QUERY off) and the fingerprint in place of the text;
// a cached rejection still blocks; a cache outage falls through to analysis.
func TestAnalyzeQuery_CacheAndFilter(t *testing.T) {
	const q = "SELECT * FROM people WHERE email = 'bob@example.com'"
	a := &countingAgent{decision: agent.QueryDecision{Approved: false, Reason: "full table scan", Details: "scans people for 'bob@example.com'"}}
	mem := cache.NewMemoryApprovalCache()
	p := New(Config{Mode: config.ModeBlocking, Analyzer: a, Cache: mem})

	if ok, reason, _, _, _ := p.analyzeQueryUsing(p.cache, "db", q, "", "", ""); ok || reason != "full table scan" {
		t.Fatalf("first: ok=%v reason=%q", ok, reason)
	}
	stored, err := mem.Get(context.Background(), approvalCacheKey("db", q))
	if err != nil || stored == nil {
		t.Fatalf("decision not cached: %v", err)
	}
	if strings.Contains(stored.Details, "bob@example.com") || strings.Contains(stored.Query, "bob@example.com") {
		t.Errorf("cached entry keeps the literal: %+v", stored)
	}
	if stored.Status != cache.StatusRejected {
		t.Errorf("cached status %v", stored.Status)
	}
	if ok, reason, _, _, _ := p.analyzeQueryUsing(p.cache, "db", q, "", "", ""); ok || !strings.HasSuffix(reason, "(cached)") || a.calls.Load() != 1 {
		t.Fatalf("second: ok=%v reason=%q calls=%d; want a cached rejection", ok, reason, a.calls.Load())
	}

	fc := &failingCache{}
	p = New(Config{Mode: config.ModeBlocking, Analyzer: a, Cache: fc})
	if ok, _, _, _, _ := p.analyzeQueryUsing(p.cache, "db", q, "", "", ""); ok || a.calls.Load() != 2 || fc.sets != 1 {
		t.Fatalf("cache outage: ok=%v calls=%d sets=%d; want analysis to run", ok, a.calls.Load(), fc.sets)
	}

	filter, err := NewQueryFilter([]string{`(?i)^SELECT \* FROM people`})
	if err != nil {
		t.Fatal(err)
	}
	p = New(Config{Mode: config.ModeBlocking, Analyzer: panicAgent{}, QueryFilter: filter})
	if ok, reason, _, _, _ := p.analyzeQueryUsing(p.cache, "db", q, "", "", ""); !ok || reason != "matched filter pattern" {
		t.Fatalf("filter: ok=%v reason=%q", ok, reason)
	}
}

func TestAnalyzeQueryShunt_CachesRoutingDecision(t *testing.T) {
	const q = "SELECT * FROM big b1 CROSS JOIN big b2"
	a := &countingAgent{decision: agent.QueryDecision{Approved: false, Reason: "cross join", Details: "joins big twice"}}
	mem := cache.NewMemoryApprovalCache()
	p := New(Config{Mode: config.ModeShunt, Analyzer: a, Cache: mem})

	if ok, shunted, _ := p.analyzeQueryShuntUsing(p.cache, "db", q, "", "", ""); ok || !shunted {
		t.Fatalf("first: approved=%v shunted=%v", ok, shunted)
	}
	stored, _ := mem.Get(context.Background(), approvalCacheKey("db", q))
	if stored == nil || !stored.Shunted || stored.Status != cache.StatusRejected {
		t.Fatalf("cached entry = %+v, want a shunted rejection", stored)
	}
	if ok, shunted, reason := p.analyzeQueryShuntUsing(p.cache, "db", q, "", "", ""); ok || !shunted || !strings.Contains(reason, "cached, shunted") || a.calls.Load() != 1 {
		t.Fatalf("second: approved=%v shunted=%v reason=%q calls=%d", ok, shunted, reason, a.calls.Load())
	}

	fc := &failingCache{}
	p = New(Config{Mode: config.ModeShunt, Analyzer: a, Cache: fc})
	if _, shunted, _ := p.analyzeQueryShuntUsing(p.cache, "db", q, "", "", ""); !shunted || fc.sets != 1 {
		t.Fatalf("cache outage: shunted=%v sets=%d", shunted, fc.sets)
	}

	// The query filter applies in shunt mode too: a match goes to the fast
	// node without analysis.
	filter, err := NewQueryFilter([]string{`(?i)CROSS JOIN big`})
	if err != nil {
		t.Fatal(err)
	}
	p = New(Config{Mode: config.ModeShunt, Analyzer: panicAgent{}, QueryFilter: filter})
	if ok, shunted, reason := p.analyzeQueryShuntUsing(p.cache, "db", q, "", "", ""); !ok || shunted || reason != "matched filter pattern" {
		t.Fatalf("filter: approved=%v shunted=%v reason=%q", ok, shunted, reason)
	}
}

func TestMaskMessage_QueryAndOtherMessages(t *testing.T) {
	p := &Proxy{masker: stubMasker{out: "SELECT '***' FROM t"}}
	got, err := p.maskMessage(&pgproto3.Query{String: "SELECT ssn FROM t"}, "SELECT ssn FROM t")
	if err != nil || got.(*pgproto3.Query).String != "SELECT '***' FROM t" {
		t.Fatalf("Query: %#v, %v", got, err)
	}
	sync := &pgproto3.Sync{}
	if got, err := p.maskMessage(sync, "SELECT ssn FROM t"); err != nil || got != sync {
		t.Fatalf("non-query message changed: %#v, %v", got, err)
	}
	same := &pgproto3.Query{String: "SELECT 1"}
	if got, _ := (&Proxy{masker: identityMasker{}}).maskMessage(same, "SELECT 1"); got != same {
		t.Fatal("an unchanged query must be forwarded as is")
	}
	unverified := &Proxy{masker: stubMasker{err: fmt.Errorf("x: %w", masking.ErrUnverifiedQuery)}}
	if _, err := unverified.maskMessage(same, "SELECT 1"); !errors.Is(err, masking.ErrUnverifiedQuery) {
		t.Fatalf("err = %v, want ErrUnverifiedQuery", err)
	}
}
