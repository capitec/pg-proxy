package proxy

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"

	"pgproxy/internal/config"
)

// shuntLogin runs the shunt login for a client with cc against a fake shunt
// node, and returns the startup parameters it sent and the queries that
// followed before the session was ready.
func shuntLogin(t *testing.T, p *Proxy, cc *connContext) (map[string]string, []string) {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	client, _ := net.Pipe()
	p.connContexts.Store(client, cc)
	type result struct {
		params  map[string]string
		queries []string
	}
	got := make(chan result, 1)
	go func() {
		c, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer func() { _ = c.Close() }()
		be := pgproto3.NewBackend(c, c)
		sm, serr := be.ReceiveStartupMessage()
		if serr != nil {
			return
		}
		_, _ = c.Write(append(regMsg(&pgproto3.AuthenticationOk{}), regMsg(&pgproto3.ReadyForQuery{TxStatus: 'I'})...))
		res := result{params: sm.(*pgproto3.StartupMessage).Parameters}
		_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		for {
			m, rerr := be.Receive()
			if rerr != nil {
				break
			}
			if q, ok := m.(*pgproto3.Query); ok {
				res.queries = append(res.queries, q.String)
				_, _ = c.Write(append(regMsg(&pgproto3.CommandComplete{CommandTag: []byte("SET")}), regMsg(&pgproto3.ReadyForQuery{TxStatus: 'I'})...))
			}
		}
		got <- res
	}()
	conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if err := p.proxyStartupPhaseForShunt(client, conn); err != nil {
		t.Fatal(err)
	}
	r := <-got
	return r.params, r.queries
}

// In password mode the shunt session is opened on the client's database
// with its session parameters, and runs as the client's own role: before,
// a deliberately bad query ran with the shunt account's privileges.
func TestShuntSessionTakesClientIdentity(t *testing.T) {
	cc := &connContext{database: "appdb", username: "alice", analysisRole: "alice",
		sessionParams: map[string]string{"application_name": "report-tool", "timezone": "UTC"}}

	p := New(Config{Mode: config.ModeShunt, ShuntUser: "shunt_svc", ShuntPassword: "pw", ShuntDatabase: "shuntdb"})
	params, queries := shuntLogin(t, p, cc)
	if params["user"] != "shunt_svc" || params["database"] != "appdb" || params["application_name"] != "report-tool" || params["timezone"] != "UTC" {
		t.Fatalf("shunt login sent %v", params)
	}
	if !equalStrings(queries, []string{`SET ROLE "alice"`}) {
		t.Fatalf("shunt session ran %q, want SET ROLE to the client", queries)
	}

	// SHUNT_RUN_AS_SERVICE_ACCOUNT keeps the old behaviour.
	p = New(Config{Mode: config.ModeShunt, ShuntUser: "shunt_svc", ShuntDatabase: "shuntdb", ShuntAsServiceAccount: true})
	if _, queries := shuntLogin(t, p, cc); len(queries) != 0 {
		t.Fatalf("shunt session ran %q, want no SET ROLE", queries)
	}
}

// The client cannot get the shunt account back on the shunt node with RESET
// ROLE (or set_config, DISCARD ALL); on the fast node, its own session, it may.
func TestShuntRefusesRoleChangeOnShuntNode(t *testing.T) {
	s := startShuntSession(t, 0)
	s.client.send(&pgproto3.Query{String: "RESET ROLE; SELECT * FROM big"})
	if got := s.client.until(); len(got) != 2 || !strings.Contains(got[0], "changing the session role is not allowed on the shunt node") {
		t.Fatalf("client got %q", got)
	}
	s.client.send(&pgproto3.Query{String: "RESET ROLE"})
	wantReplies(t, "fast node", s.client.until(), "C:FAST:RESET ROLE", "Z:I")
	for _, m := range s.shunt.seen() {
		if strings.Contains(m, "ROLE") {
			t.Fatalf("shunt node got %q", s.shunt.seen())
		}
	}
	s.end(t)
}

// Settings the client made on the fast node are replayed on the shunt
// session before its next batch there; their replies are not shown.
func TestShuntReplaysSessionSettings(t *testing.T) {
	s := startShuntSession(t, 0)
	s.client.send(&pgproto3.Query{String: "SET search_path = app, public"})
	wantReplies(t, "set", s.client.until(), "C:FAST:SET search_path = app, public", "Z:I")
	s.client.send(&pgproto3.Query{String: "SET LOCAL statement_timeout = 5"}) // not replayed
	s.client.until()
	s.client.send(&pgproto3.Query{String: "SELECT * FROM big"})
	wantReplies(t, "shunted", s.client.until(), "C:SHUNT:SELECT * FROM big", "Z:I")
	s.client.send(&pgproto3.Query{String: "SET TimeZone = 'UTC'"})
	s.client.until()
	s.client.send(&pgproto3.Query{String: "SELECT * FROM big"})
	wantReplies(t, "shunted again", s.client.until(), "C:SHUNT:SELECT * FROM big", "Z:I")
	want := []string{
		"Q:SET search_path = app, public",
		"Q:SELECT * FROM big",
		"Q:SET search_path = app, public; SET TimeZone = 'UTC'",
		"Q:SELECT * FROM big",
	}
	if got := s.shunt.seen(); !equalStrings(got, want) {
		t.Fatalf("shunt node got %q, want %q", got, want)
	}
	s.end(t)
}

// A JWT client's case-variant APPLICATION_NAME is not forwarded next to the
// proxy's application_name, which carries its identity: Postgres matches
// names without case and the last one wins.
func TestStartupParamsNormalisedForJWT(t *testing.T) {
	body := startupBytes(map[string]string{"user": "x", "database": "db", "APPLICATION_NAME": "jwt:ceo@bank.example",
		"DateStyle": "ISO", "datestyle": "German"})[4:]
	out := parseStartupParams(replaceStartupCredentials(body, "svc", "db", "attacker@bank.example", false))
	if len(out.Options) != 4 || out.Options["application_name"] != "jwt:attacker@bank.example" || out.Options["datestyle"] != "ISO" {
		t.Fatalf("forwarded params: %v", out.Options)
	}
}
