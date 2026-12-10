package proxy

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"

	"pgproxy/internal/agent"
	"pgproxy/internal/config"
)

// statefulNode is a fake Postgres that keeps prepared statements and portals
// the way a real one does, so a message that reaches the wrong node fails or
// runs the wrong statement visibly. Execute and Query answer with a command
// tag naming the node and the statement's text.
type statefulNode struct {
	name  string
	delay time.Duration // before answering a Query or Sync

	mu   sync.Mutex
	msgs []string
}

func (n *statefulNode) add(s string) {
	n.mu.Lock()
	n.msgs = append(n.msgs, s)
	n.mu.Unlock()
}

func (n *statefulNode) seen() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]string(nil), n.msgs...)
}

// serve answers on conn. With startup, it first accepts a startup message
// (the shunt node's login).
func (n *statefulNode) serve(conn net.Conn, startup bool) {
	be := pgproto3.NewBackend(conn, conn)
	if startup {
		if _, err := be.ReceiveStartupMessage(); err != nil {
			return
		}
		_, _ = conn.Write(append(regMsg(&pgproto3.AuthenticationOk{}), regMsg(&pgproto3.ReadyForQuery{TxStatus: 'I'})...))
	}
	stmts := map[string]string{}
	portals := map[string]string{}
	failed := false
	fail := func(msg string) {
		failed = true
		_, _ = conn.Write(regMsg(&pgproto3.ErrorResponse{Severity: "ERROR", Code: "26000", Message: msg}))
	}
	for {
		m, err := be.Receive()
		if err != nil {
			return
		}
		switch v := m.(type) {
		case *pgproto3.Query:
			n.add("Q:" + v.String)
			delete(stmts, "")
			time.Sleep(n.delay)
			tag := n.name + ":" + v.String
			// SQL-level prepared statements, in the simplest syntax.
			switch f := strings.Fields(v.String); {
			case len(f) >= 4 && f[0] == "PREPARE" && f[2] == "AS":
				if _, ok := stmts[f[1]]; ok {
					_, _ = conn.Write(append(regMsg(&pgproto3.ErrorResponse{Severity: "ERROR", Code: "42P05", Message: "prepared statement " + f[1] + " already exists"}),
						regMsg(&pgproto3.ReadyForQuery{TxStatus: 'I'})...))
					continue
				}
				stmts[f[1]] = strings.Join(f[3:], " ")
			case len(f) == 2 && f[0] == "EXECUTE":
				f[1], _, _ = strings.Cut(f[1], "(")
				q, ok := stmts[f[1]]
				if !ok {
					_, _ = conn.Write(append(regMsg(&pgproto3.ErrorResponse{Severity: "ERROR", Code: "26000", Message: "prepared statement " + f[1] + " does not exist"}),
						regMsg(&pgproto3.ReadyForQuery{TxStatus: 'I'})...))
					continue
				}
				tag = n.name + ":" + q
			case v.String == "DEALLOCATE ALL":
				stmts = map[string]string{"": stmts[""]}
			case len(f) == 2 && f[0] == "DEALLOCATE":
				delete(stmts, f[1])
			}
			_, _ = conn.Write(append(regMsg(&pgproto3.CommandComplete{CommandTag: []byte(tag)}),
				regMsg(&pgproto3.ReadyForQuery{TxStatus: 'I'})...))
			continue
		case *pgproto3.Sync:
			n.add("S")
			failed = false
			portals = map[string]string{}
			time.Sleep(n.delay)
			_, _ = conn.Write(regMsg(&pgproto3.ReadyForQuery{TxStatus: 'I'}))
			continue
		case *pgproto3.Terminate:
			return
		}
		if failed {
			continue
		}
		switch v := m.(type) {
		case *pgproto3.Parse:
			n.add("P:" + v.Name + "=" + v.Query)
			if _, ok := stmts[v.Name]; ok && v.Name != "" {
				fail("prepared statement " + v.Name + " already exists")
				continue
			}
			if v.Query == "SELECT error" { // a statement the backend rejects
				if v.Name == "" {
					delete(stmts, "")
				}
				fail("syntax error")
				continue
			}
			stmts[v.Name] = v.Query
			_, _ = conn.Write(regMsg(&pgproto3.ParseComplete{}))
		case *pgproto3.Bind:
			n.add("B:" + v.PreparedStatement)
			q, ok := stmts[v.PreparedStatement]
			if !ok {
				fail("prepared statement " + v.PreparedStatement + " does not exist")
				continue
			}
			portals[v.DestinationPortal] = q
			_, _ = conn.Write(regMsg(&pgproto3.BindComplete{}))
		case *pgproto3.Describe:
			if r := sentinelReply(v); r != nil {
				// A refusal's sentinel (see replyOrder): Postgres's answer.
				n.add("D:refusal")
				failed = true
				_, _ = conn.Write(r)
				continue
			}
			n.add("D:" + string(v.ObjectType) + v.Name)
			if v.ObjectType == 'S' {
				if _, ok := stmts[v.Name]; !ok {
					fail("prepared statement " + v.Name + " does not exist")
					continue
				}
			}
			_, _ = conn.Write(regMsg(&pgproto3.NoData{}))
		case *pgproto3.Execute:
			n.add("E")
			q, ok := portals[v.Portal]
			if !ok {
				fail("portal does not exist")
				continue
			}
			_, _ = conn.Write(regMsg(&pgproto3.CommandComplete{CommandTag: []byte(n.name + ":" + q)}))
		case *pgproto3.Close:
			n.add("C:" + string(v.ObjectType) + v.Name)
			if v.ObjectType == 'S' {
				delete(stmts, v.Name)
			} else {
				delete(portals, v.Name)
			}
			_, _ = conn.Write(regMsg(&pgproto3.CloseComplete{}))
		}
	}
}

// slowAgent sends a query to the shunt node when its text contains "big",
// or a LIMIT or OFFSET of a million or more.
type slowAgent struct{}

func (slowAgent) AnalyzeQuery(_ context.Context, _ string, q string) (*agent.QueryDecision, error) {
	if strings.Contains(q, "big") || strings.Contains(q, "LIMIT 1000000") || strings.Contains(q, "OFFSET 1000000") || strings.Contains(q, "ARRAY[1000000]") {
		return &agent.QueryDecision{Approved: false, Reason: "slow"}, nil
	}
	return &agent.QueryDecision{Approved: true, Reason: "fine"}, nil
}
func (slowAgent) WarmupDatabase(context.Context, string) error { return nil }
func (slowAgent) Close() error                                 { return nil }

type shuntTestSession struct {
	client      *pgClient
	fast, shunt *statefulNode
	reason      chan string
}

func startShuntSession(t *testing.T, shuntDelay time.Duration) *shuntTestSession {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	s := &shuntTestSession{
		fast:   &statefulNode{name: "FAST"},
		shunt:  &statefulNode{name: "SHUNT", delay: shuntDelay},
		reason: make(chan string, 1),
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer func() { _ = c.Close() }(); s.shunt.serve(c, true) }()
		}
	}()
	p := New(Config{
		Mode:          config.ModeShunt,
		Analyzer:      slowAgent{},
		ShuntAddr:     ln.Addr().String(),
		ShuntSSLMode:  "disable",
		ShuntUser:     "shunt_svc",
		ShuntDatabase: "db",
	})
	proxyClient, peerClient := regTCPPair(t)
	proxyServer, peerServer := regTCPPair(t)
	t.Cleanup(func() { _ = peerClient.Close(); _ = peerServer.Close() })
	go s.fast.serve(peerServer, false)
	s.client = newPGClient(t, peerClient)
	go func() { s.reason <- p.proxyQueryPhaseShunt(proxyClient, proxyServer, "db") }()
	return s
}

func (s *shuntTestSession) end(t *testing.T) {
	t.Helper()
	s.client.send(&pgproto3.Terminate{})
	select {
	case r := <-s.reason:
		if r != "client sent Terminate" {
			t.Fatalf("session ended with %q", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("session did not end")
	}
}

func execBatch(name string, params ...[]byte) []pgproto3.FrontendMessage {
	return []pgproto3.FrontendMessage{
		&pgproto3.Bind{PreparedStatement: name, Parameters: params},
		&pgproto3.Execute{},
		&pgproto3.Sync{},
	}
}

func prepareExec(name, query string) []pgproto3.FrontendMessage {
	return append([]pgproto3.FrontendMessage{&pgproto3.Parse{Name: name, Query: query}}, execBatch(name)...)
}

func wantReplies(t *testing.T, what string, got []string, want ...string) {
	t.Helper()
	if !equalStrings(got, want) {
		t.Fatalf("%s: client got %q, want %q", what, got, want)
	}
}

// A named statement prepared for the shunt node runs there, on its first
// execution and on every reuse; the fast node never sees it.
func TestShuntExtended_NamedStatementStaysOnShunt(t *testing.T) {
	s := startShuntSession(t, 0)
	s.client.send(prepareExec("s1", "SELECT * FROM big")...)
	wantReplies(t, "prepare and run", s.client.until(),
		"*pgproto3.ParseComplete", "*pgproto3.BindComplete", "C:SHUNT:SELECT * FROM big", "Z:I")
	s.client.send(execBatch("s1")...)
	wantReplies(t, "reuse", s.client.until(), "*pgproto3.BindComplete", "C:SHUNT:SELECT * FROM big", "Z:I")
	s.end(t)
	for _, m := range s.fast.seen() {
		if m != "S" {
			t.Fatalf("fast node got %q", s.fast.seen())
		}
	}
}

// The unnamed statement: after an approved one ran on the fast node, a
// shunted one must not run the fast node's old statement.
func TestShuntExtended_UnnamedStatementNotStale(t *testing.T) {
	s := startShuntSession(t, 0)
	s.client.send(prepareExec("", "SELECT 1 FROM small")...)
	wantReplies(t, "approved", s.client.until(),
		"*pgproto3.ParseComplete", "*pgproto3.BindComplete", "C:FAST:SELECT 1 FROM small", "Z:I")
	s.client.send(prepareExec("", "SELECT * FROM big")...)
	wantReplies(t, "shunted", s.client.until(),
		"*pgproto3.ParseComplete", "*pgproto3.BindComplete", "C:SHUNT:SELECT * FROM big", "Z:I")
	// After a simple Query the unnamed statement is gone: a Bind to it is an
	// error, never a run of either node's leftover statement.
	s.client.send(&pgproto3.Query{String: "SELECT 2"})
	wantReplies(t, "query", s.client.until(), "C:FAST:SELECT 2", "Z:I")
	s.client.send(execBatch("")...)
	got := s.client.until()
	if len(got) != 2 || !strings.Contains(got[0], "unnamed prepared statement does not exist") || got[1] != "Z:I" {
		t.Fatalf("Bind after Query: client got %q", got)
	}
	s.end(t)
}

// A statement analysed at Bind runs where its bound values send it: the
// shunt node gets its own copy, whose ParseComplete the client never sees.
// Closing it closes the copy too.
func TestShuntExtended_BindTimeRouting(t *testing.T) {
	s := startShuntSession(t, 0)
	q := "SELECT * FROM t LIMIT $1"
	s.client.send(&pgproto3.Parse{Name: "q", Query: q}, &pgproto3.Bind{PreparedStatement: "q", Parameters: [][]byte{[]byte("5")}},
		&pgproto3.Execute{}, &pgproto3.Sync{})
	wantReplies(t, "small limit", s.client.until(),
		"*pgproto3.ParseComplete", "*pgproto3.BindComplete", "C:FAST:"+q, "Z:I")
	s.client.send(execBatch("q", []byte("600000"))...)
	wantReplies(t, "large limit", s.client.until(), "*pgproto3.BindComplete", "C:SHUNT:"+q, "Z:I")
	s.client.send(execBatch("q", []byte("7"))...)
	wantReplies(t, "small again", s.client.until(), "*pgproto3.BindComplete", "C:FAST:"+q, "Z:I")

	s.client.send(&pgproto3.Close{ObjectType: 'S', Name: "q"}, &pgproto3.Sync{})
	wantReplies(t, "close", s.client.until(), "*pgproto3.CloseComplete", "Z:I")
	// The shunt node's copy is closed before its next work.
	s.client.send(&pgproto3.Query{String: "SELECT * FROM big2"})
	wantReplies(t, "next shunted", s.client.until(), "C:SHUNT:SELECT * FROM big2", "Z:I")
	shunt := s.shunt.seen()
	var copyName string
	for _, m := range shunt {
		if strings.HasPrefix(m, "P:") {
			copyName = strings.SplitN(m[2:], "=", 2)[0]
		}
	}
	if copyName == "" || copyName == "q" {
		t.Fatalf("shunt node got %q, want a proxy-named copy of q", shunt)
	}
	if !strings.Contains(strings.Join(shunt, ","), "C:S"+copyName+",Q:SELECT * FROM big2") {
		t.Fatalf("shunt node got %q, want the copy closed before the next query", shunt)
	}
	s.end(t)
}

// An array bound to a function argument routes by its size.
func TestShuntExtended_BindTimeArrayRouting(t *testing.T) {
	s := startShuntSession(t, 0)
	q := "SELECT * FROM unnest($1::int[])"
	small, large := []byte("{1,2,3}"), []byte("{"+strings.Repeat("1,", 500000)+"1}")
	s.client.send(&pgproto3.Parse{Name: "q", Query: q}, &pgproto3.Bind{PreparedStatement: "q", Parameters: [][]byte{small}},
		&pgproto3.Execute{}, &pgproto3.Sync{})
	wantReplies(t, "small array", s.client.until(),
		"*pgproto3.ParseComplete", "*pgproto3.BindComplete", "C:FAST:"+q, "Z:I")
	s.client.send(execBatch("q", large)...)
	wantReplies(t, "large array", s.client.until(), "*pgproto3.BindComplete", "C:SHUNT:"+q, "Z:I")
	s.client.send(execBatch("q", small)...)
	wantReplies(t, "small again", s.client.until(), "*pgproto3.BindComplete", "C:FAST:"+q, "Z:I")
	s.end(t)
}

// One batch (up to Sync) runs on one node. A shunted statement after
// approved ones in the same batch is refused; approved statements after a
// shunted one go to the shunt node with it.
func TestShuntExtended_MixedBatch(t *testing.T) {
	s := startShuntSession(t, 0)
	small := prepareExec("", "SELECT 1 FROM small")
	big := prepareExec("", "SELECT * FROM big")
	s.client.send(append(append([]pgproto3.FrontendMessage{}, small[:3]...), big...)...)
	got := s.client.until()
	if len(got) != 5 || got[2] != "C:FAST:SELECT 1 FROM small" || !strings.Contains(got[3], "fast and the shunt node") || got[4] != "Z:I" {
		t.Fatalf("fast then shunted: client got %q", got)
	}
	s.client.send(append(append([]pgproto3.FrontendMessage{}, big[:3]...), small...)...)
	wantReplies(t, "shunted then fast", s.client.until(),
		"*pgproto3.ParseComplete", "*pgproto3.BindComplete", "C:SHUNT:SELECT * FROM big",
		"*pgproto3.ParseComplete", "*pgproto3.BindComplete", "C:SHUNT:SELECT 1 FROM small", "Z:I")
	s.end(t)
}

// Pipelined queries for different nodes are answered in the order sent,
// even when the first node is slower.
func TestShuntExtended_PipelinedOrder(t *testing.T) {
	s := startShuntSession(t, 100*time.Millisecond)
	s.client.send(&pgproto3.Query{String: "SELECT * FROM big2"}, &pgproto3.Query{String: "SELECT 1"})
	wantReplies(t, "first", s.client.until(), "C:SHUNT:SELECT * FROM big2", "Z:I")
	wantReplies(t, "second", s.client.until(), "C:FAST:SELECT 1", "Z:I")
	s.end(t)
}

// The prepare-then-execute flow drivers such as pgx use: Parse, Describe,
// Sync; then Bind, Describe portal, Execute, Sync. Each execution runs where
// its values send it.
func TestShuntExtended_PrepareDescribeFlow(t *testing.T) {
	s := startShuntSession(t, 0)
	q := "SELECT * FROM t OFFSET $1"
	s.client.send(&pgproto3.Parse{Name: "stmt_1", Query: q}, &pgproto3.Describe{ObjectType: 'S', Name: "stmt_1"}, &pgproto3.Sync{})
	wantReplies(t, "prepare", s.client.until(), "*pgproto3.ParseComplete", "*pgproto3.NoData", "Z:I")
	run := func(v string) []string {
		s.client.send(&pgproto3.Bind{PreparedStatement: "stmt_1", Parameters: [][]byte{[]byte(v)}},
			&pgproto3.Describe{ObjectType: 'P'}, &pgproto3.Execute{}, &pgproto3.Sync{})
		return s.client.until()
	}
	wantReplies(t, "large", run("2000000"), "*pgproto3.BindComplete", "*pgproto3.NoData", "C:SHUNT:"+q, "Z:I")
	wantReplies(t, "small", run("20"), "*pgproto3.BindComplete", "*pgproto3.NoData", "C:FAST:"+q, "Z:I")
	wantReplies(t, "large again", run("3000000"), "*pgproto3.BindComplete", "*pgproto3.NoData", "C:SHUNT:"+q, "Z:I")
	if n := strings.Count(strings.Join(s.shunt.seen(), ","), "P:"); n != 1 {
		t.Fatalf("shunt node got %q, want the statement prepared once", s.shunt.seen())
	}
	s.end(t)
}

// When the shunt node cannot be reached, a shunted statement is refused and
// the session carries on.
func TestShuntExtended_ShuntUnavailable(t *testing.T) {
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	p := New(Config{Mode: config.ModeShunt, Analyzer: slowAgent{}, ShuntAddr: addr, ShuntSSLMode: "disable", ShuntUser: "u", ShuntDatabase: "db"})
	proxyClient, peerClient := regTCPPair(t)
	proxyServer, peerServer := regTCPPair(t)
	t.Cleanup(func() { _ = peerClient.Close(); _ = peerServer.Close() })
	fast := &statefulNode{name: "FAST"}
	go fast.serve(peerServer, false)
	client := newPGClient(t, peerClient)
	reason := make(chan string, 1)
	go func() { reason <- p.proxyQueryPhaseShunt(proxyClient, proxyServer, "db") }()

	client.send(prepareExec("", "SELECT * FROM big")...)
	got := client.until()
	if len(got) != 2 || !strings.Contains(got[0], "shunt node unavailable") || got[1] != "Z:I" {
		t.Fatalf("client got %q", got)
	}
	client.send(prepareExec("", "SELECT 1 FROM small")...)
	wantReplies(t, "after", client.until(), "*pgproto3.ParseComplete", "*pgproto3.BindComplete", "C:FAST:SELECT 1 FROM small", "Z:I")
	client.send(&pgproto3.Terminate{})
	if r := <-reason; r != "client sent Terminate" {
		t.Fatalf("session ended with %q", r)
	}
}
