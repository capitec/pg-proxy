package proxy

import (
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"

	"pgproxy/internal/cache"
	"pgproxy/internal/config"
)

// startStatefulPhase runs p's query phase against a statefulNode fast node,
// which rejects a duplicate statement name and "SELECT error" as Postgres
// would. A shunt node, if p has one, is the caller's.
func startStatefulPhase(t *testing.T, p *Proxy) (*pgClient, *statefulNode, chan string) {
	t.Helper()
	proxyClient, peerClient := regTCPPair(t)
	proxyServer, peerServer := regTCPPair(t)
	t.Cleanup(func() { _ = peerClient.Close(); _ = peerServer.Close() })
	node := &statefulNode{name: "FAST"}
	go node.serve(peerServer, false)
	reason := make(chan string, 1)
	go func() {
		if p.mode == config.ModeShunt {
			reason <- p.proxyQueryPhaseShunt(proxyClient, proxyServer, "db")
		} else {
			reason <- p.proxyQueryPhase(proxyClient, proxyServer, "db")
		}
	}()
	return newPGClient(t, peerClient), node, reason
}

func endSession(t *testing.T, c *pgClient, reason chan string) {
	t.Helper()
	c.send(&pgproto3.Terminate{})
	select {
	case <-reason:
	case <-time.After(5 * time.Second):
		t.Fatal("session did not end")
	}
}

func hasPrefix(msgs []string, prefix string) bool {
	for _, m := range msgs {
		if strings.HasPrefix(m, prefix) {
			return true
		}
	}
	return false
}

// A Parse reusing a name the session holds is refused, as Postgres refuses
// it: forwarding it changed the proxy's record of the statement while the
// backend kept the old one, so a later Bind ran unanalysed.
func TestReParseOfHeldNameKeepsBindAnalysis(t *testing.T) {
	for _, mode := range []config.ProxyMode{config.ModeBlocking, config.ModeShunt} {
		t.Run(string(mode), func(t *testing.T) {
			a := &limitAgent{}
			p := New(Config{Mode: mode, Analyzer: a, Cache: cache.NewMemoryApprovalCache(), ShuntAddr: "127.0.0.1:1", ShuntSSLMode: "disable"})
			c, node, reason := startStatefulPhase(t, p)
			c.send(&pgproto3.Parse{Name: "s1", Query: "SELECT * FROM t LIMIT $1"}, &pgproto3.Sync{})
			wantReplies(t, "parse", c.until(), "*pgproto3.ParseComplete", "Z:I")
			c.send(&pgproto3.Parse{Name: "s1", Query: "SELECT 1"}, &pgproto3.Sync{})
			wantReplies(t, "re-parse", c.until(), `Error:prepared statement "s1" already exists`, "Z:I")
			c.send(textBind("s1", "100000000"), &pgproto3.Execute{}, &pgproto3.Sync{})
			if got := c.until(); len(got) != 2 || !strings.HasPrefix(got[0], "Error:") {
				t.Fatalf("bind with LIMIT 1e8: client got %q, want it refused", got)
			}
			if !hasPrefix(a.seen(), "SELECT * FROM t LIMIT 100000000") {
				t.Fatalf("the Bind was not analysed with its value: %q", a.seen())
			}
			if hasPrefix(node.seen(), "B:") || hasPrefix(node.seen(), "P:s1=SELECT 1") {
				t.Fatalf("backend got %q", node.seen())
			}
			endSession(t, c, reason)
		})
	}
}

// A statement change the backend skipped (its batch failed earlier) or
// rejected is undone in the proxy's records, even when the client pipelines
// the next batches before reading: the Bind is refused, not run as the
// statement the backend still holds.
func TestFailedStatementChangesAreUndone(t *testing.T) {
	for _, mode := range []config.ProxyMode{config.ModeBlocking, config.ModeShunt} {
		t.Run(string(mode), func(t *testing.T) {
			a := &limitAgent{}
			p := New(Config{Mode: mode, Analyzer: a, Cache: cache.NewMemoryApprovalCache(), ShuntAddr: "127.0.0.1:1", ShuntSSLMode: "disable"})
			c, node, reason := startStatefulPhase(t, p)
			c.send(&pgproto3.Parse{Name: "n", Query: "SELECT * FROM t LIMIT $1"}, &pgproto3.Sync{})
			wantReplies(t, "parse", c.until(), "*pgproto3.ParseComplete", "Z:I")
			// Batch 1 fails at its Parse, so the backend skips the Close.
			// Batch 2 re-prepares n, which the backend rejects as a duplicate.
			// Batch 3 binds n with a value the analysis refuses.
			c.send(&pgproto3.Parse{Query: "SELECT error"}, &pgproto3.Close{ObjectType: 'S', Name: "n"}, &pgproto3.Sync{},
				&pgproto3.Parse{Name: "n", Query: "SELECT * FROM t WHERE id = $1"}, &pgproto3.Sync{},
				textBind("n", "100000000"), &pgproto3.Execute{}, &pgproto3.Sync{})
			wantReplies(t, "failed batch", c.until(), "Error:syntax error", "Z:I")
			wantReplies(t, "duplicate", c.until(), "Error:prepared statement n already exists", "Z:I")
			if got := c.until(); len(got) != 2 || !strings.HasPrefix(got[0], "Error:") {
				t.Fatalf("bind: client got %q, want it refused", got)
			}
			if hasPrefix(node.seen(), "B:n") {
				t.Fatalf("backend ran the statement: %q", node.seen())
			}
			endSession(t, c, reason)
		})
	}
}

// A statement prepared with SQL PREPARE and run with a protocol Bind is
// analysed with the bound values, like one prepared with Parse.
func TestSQLPrepareThenProtocolBindIsAnalysed(t *testing.T) {
	a := &limitAgent{}
	p := New(Config{Mode: config.ModeBlocking, Analyzer: a, Cache: cache.NewMemoryApprovalCache()})
	s := startQueryPhase(t, p, 'I')
	s.client.send(&pgproto3.Query{String: "PREPARE s(bigint) AS SELECT * FROM t LIMIT $1"})
	wantReplies(t, "prepare", s.client.until(), "C:FAST", "Z:I")
	s.client.send(&pgproto3.Query{String: "PREPARE s(bigint) AS SELECT 1"})
	wantReplies(t, "duplicate prepare", s.client.until(), `Error:prepared statement "s" already exists`, "Z:I")
	s.client.send(textBind("s", "10"), &pgproto3.Execute{}, &pgproto3.Sync{})
	wantReplies(t, "small value", s.client.until(), "Z:I")
	s.client.send(textBind("s", "100000000"), &pgproto3.Execute{}, &pgproto3.Sync{})
	wantReplies(t, "large value", s.client.until(), "Error:Query blocked by SQL Engineer: returns too many rows", "Z:I")
	if got := waitSeen(t, s.backend, 5); strings.Count(strings.Join(got, ","), "B") != 1 {
		t.Fatalf("backend got %q, want only the small Bind", got)
	}
	s.terminate(t)
}

// A statement prepared by an SQL PREPARE inside a Parse message is not
// followed, so a protocol Bind of it is refused rather than run unanalysed.
func TestPrepareInsideParseIsNotBoundUnanalysed(t *testing.T) {
	p := New(Config{Mode: config.ModeBlocking, Analyzer: &limitAgent{}})
	s := startQueryPhase(t, p, 'I')
	s.client.send(&pgproto3.Parse{Query: "PREPARE x(int) AS SELECT * FROM t LIMIT $1"}, &pgproto3.Bind{}, &pgproto3.Execute{}, &pgproto3.Sync{})
	wantReplies(t, "prepare", s.client.until(), "Z:I")
	s.client.send(textBind("x", "100000000"), &pgproto3.Execute{}, &pgproto3.Sync{})
	wantReplies(t, "bind", s.client.until(), `Error:prepared statement "x" cannot be analysed`, "Z:I")
	s.terminate(t)
}

// A refused Parse is answered at once, as Postgres answers a failed one: a
// client that sends Flush rather than Sync (pg-cursor, libpq pipeline mode)
// reads the error instead of waiting for ever.
func TestRefusalDeliveredWithoutSync(t *testing.T) {
	for _, mode := range []config.ProxyMode{config.ModeBlocking, config.ModeShunt} {
		t.Run(string(mode), func(t *testing.T) {
			p := New(Config{Mode: mode, Analyzer: rejectAgent{}, ShuntAddr: "127.0.0.1:1", ShuntSSLMode: "disable"})
			c, _, reason := startStatefulPhase(t, p)
			c.send(&pgproto3.Parse{Name: "c", Query: "SELECT * FROM big"},
				&pgproto3.Bind{PreparedStatement: "c"}, &pgproto3.Describe{ObjectType: 'P'},
				&pgproto3.Execute{MaxRows: 100}, &pgproto3.Flush{})
			_ = c.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			m, err := c.fe.Receive()
			if err != nil {
				t.Fatalf("client received nothing after Flush: %v", err)
			}
			if _, ok := m.(*pgproto3.ErrorResponse); !ok {
				t.Fatalf("client got %T, want the refusal", m)
			}
			c.send(&pgproto3.Sync{})
			wantReplies(t, "sync", c.until(), "Z:I")
			endSession(t, c, reason)
		})
	}
}

// The records are bounded, by count and by bytes; a failed Parse leaves no
// record behind.
func TestPreparedSetLimits(t *testing.T) {
	s := newPreparedSet()
	for i := 0; i < maxTrackedPrepared; i++ {
		s.put(strings.Repeat("x", 1)+itoa(i), &preparedSQL{size: 1})
	}
	if s.fits("new", 1) {
		t.Fatal("a statement past the count limit fits")
	}
	if !s.fits("x0", 1) {
		t.Fatal("replacing a statement does not fit")
	}
	s.clear()
	if s.fits("big", maxTrackedPreparedBytes+1) {
		t.Fatal("a statement past the byte limit fits")
	}
	s.put("a", &preparedSQL{size: 100})
	s.forget("a")
	if s.bytes != 0 {
		t.Fatalf("bytes %d after forgetting everything", s.bytes)
	}

	p := &Proxy{mode: config.ModeBlocking}
	full := newPreparedSet()
	full.put("big", &preparedSQL{size: maxTrackedPreparedBytes})
	if p.statementRefusal(&pgproto3.Parse{Name: "n", Query: "SELECT 1"}, full, nil) == nil {
		t.Fatal("a Parse past the limit was not refused")
	}
}

func TestFailedParseLeavesNoRecord(t *testing.T) {
	p := New(Config{Mode: config.ModeBlocking, Analyzer: &limitAgent{}})
	c, node, reason := startStatefulPhase(t, p)
	c.send(&pgproto3.Parse{Name: "e", Query: "SELECT error"}, &pgproto3.Sync{})
	wantReplies(t, "parse", c.until(), "Error:syntax error", "Z:I")
	c.send(textBind("e", "1"), &pgproto3.Execute{}, &pgproto3.Sync{})
	wantReplies(t, "bind", c.until(), `Error:prepared statement "e" does not exist`, "Z:I")
	if hasPrefix(node.seen(), "B:") {
		t.Fatalf("backend got %q", node.seen())
	}
	endSession(t, c, reason)
}

// In shunt mode too, a Bind of an SQL-prepared statement is analysed with
// its values; one the analysis sends to the shunt node is refused when the
// statement is on the fast node, where it cannot be moved from.
func TestShuntSQLPrepareThenProtocolBindIsAnalysed(t *testing.T) {
	a := &limitAgent{}
	p := New(Config{Mode: config.ModeShunt, Analyzer: a, Cache: cache.NewMemoryApprovalCache(), ShuntAddr: "127.0.0.1:1", ShuntSSLMode: "disable"})
	c, node, reason := startStatefulPhase(t, p)
	c.send(&pgproto3.Query{String: "PREPARE s AS SELECT * FROM t LIMIT $1"})
	wantReplies(t, "prepare", c.until(), "C:FAST:PREPARE s AS SELECT * FROM t LIMIT $1", "Z:I")
	c.send(textBind("s", "10"), &pgproto3.Execute{}, &pgproto3.Sync{})
	wantReplies(t, "small value", c.until(), "*pgproto3.BindComplete", "C:FAST:SELECT * FROM t LIMIT $1", "Z:I")
	c.send(textBind("s", "100000000"), &pgproto3.Execute{}, &pgproto3.Sync{})
	if got := c.until(); len(got) != 2 || !strings.Contains(got[0], "query needs the shunt node") {
		t.Fatalf("large value: client got %q", got)
	}
	if n := strings.Count(strings.Join(node.seen(), ","), "B:s"); n != 1 {
		t.Fatalf("fast node got %q, want only the small Bind", node.seen())
	}
	endSession(t, c, reason)
}
