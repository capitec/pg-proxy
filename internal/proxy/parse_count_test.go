package proxy

import (
	"log/slog"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"

	"pgproxy/internal/agent"
	"pgproxy/internal/cache"
	"pgproxy/internal/config"
)

// The client-message path parses each query with libpg_query (pgParse,
// pgParseToJSON, pgNormalize). These cases measure how many of those calls
// one client round makes, end to end through a session: TestParsesPerMessage
// holds the counts down and BenchmarkQueryPath reports them with the time.

const (
	pathQuery = "SELECT o.id, o.total FROM orders o JOIN customers c ON c.id = o.customer_id " +
		"WHERE c.region = 'EU' AND o.created_at > now() - interval '7 days' ORDER BY o.total DESC LIMIT 50"
	pathParam = "SELECT id, total FROM orders WHERE customer_id = $1 ORDER BY created_at DESC LIMIT 20"
	pathBound = "SELECT id, total FROM orders WHERE customer_id = $1 ORDER BY created_at DESC LIMIT $2"
)

type pathCase struct {
	name  string
	shunt bool // a shunt node, and an analyzer that sends everything to it
	mode  config.ProxyMode
	jwt   bool
	setup []pgproto3.FrontendMessage // sent once, before measuring
	round []pgproto3.FrontendMessage // one measured round, ending in Query or Sync
	// refused: the round is answered with an error. A statement prepared on
	// the fast node and bound for the shunt node is refused as a mixed batch.
	refused bool
	parses  int // most libpg_query calls per round
}

func approvingAgent() *countingAgent {
	return &countingAgent{decision: agent.QueryDecision{Approved: true, Reason: "ok"}}
}

func extendedRound(query string, params ...[]byte) []pgproto3.FrontendMessage {
	return []pgproto3.FrontendMessage{
		&pgproto3.Parse{Query: query},
		&pgproto3.Bind{Parameters: params},
		&pgproto3.Execute{},
		&pgproto3.Sync{},
	}
}

func pathCases() []pathCase {
	simple := []pgproto3.FrontendMessage{&pgproto3.Query{String: pathQuery}}
	prepare := []pgproto3.FrontendMessage{&pgproto3.Query{String: "PREPARE q1 AS " + pathParam}}
	execute := []pgproto3.FrontendMessage{&pgproto3.Query{String: "EXECUTE q1(42)"}}
	// The most libpg_query calls per round. Before parsedQuery they were, in
	// the same order: blocking 7 8 7 7, JWT 8 9 8 8, shunt (fast node)
	// 9 10 8 8, shunt (shunt node) 10 11 9 9.
	//
	// What is left: a Query is parsed to JSON and normalized. An EXECUTE is
	// also parsed to a protobuf tree to expand it, and its expansion is new
	// text, parsed and normalized again; blocking mode also fingerprints the
	// EXECUTE text itself for metrics. A Parse is parsed to JSON, normalized
	// and parsed to a protobuf tree for the statement records; a statement
	// analysed at Bind is analysed as new text (its bound values), so that
	// text is parsed and normalized at Bind.
	var cases []pathCase
	for _, m := range []struct {
		name                                    string
		mode                                    config.ProxyMode
		jwt, shunt                              bool
		query, execute, parseBind, parseBindLim int
	}{
		{"blocking", config.ModeBlocking, false, false, 2, 5, 3, 5},
		{"blocking_jwt", config.ModeBlocking, true, false, 2, 5, 3, 5},
		{"shunt_fast", config.ModeShunt, false, false, 2, 4, 3, 4},
		// Routing a bound statement to the shunt node logs its fingerprint.
		{"shunt_slow", config.ModeShunt, false, true, 2, 4, 3, 5},
	} {
		cases = append(cases,
			pathCase{name: m.name + "/query", mode: m.mode, jwt: m.jwt, shunt: m.shunt, round: simple, parses: m.query},
			pathCase{name: m.name + "/execute", mode: m.mode, jwt: m.jwt, shunt: m.shunt, setup: prepare, round: execute, parses: m.execute},
			pathCase{name: m.name + "/parse_bind", mode: m.mode, jwt: m.jwt, shunt: m.shunt,
				round: extendedRound(pathParam, []byte("42")), parses: m.parseBind},
			pathCase{name: m.name + "/parse_bind_limit", mode: m.mode, jwt: m.jwt, shunt: m.shunt, refused: m.shunt,
				round: extendedRound(pathBound, []byte("42"), []byte("10")), parses: m.parseBindLim},
		)
	}
	return cases
}

// startPathSession runs a query phase for c with an approval cache and a
// metrics reporter, the configuration that parses the most.
func startPathSession(tb testing.TB, c pathCase) *session {
	tb.Helper()
	cfg := Config{
		Mode:            c.mode,
		Analyzer:        approvingAgent(),
		Cache:           cache.NewMemoryApprovalCache(),
		MetricsReporter: &recordingMetrics{},
	}
	if c.jwt {
		cfg.Authenticator = testAuthenticator{}
	}
	if c.shunt {
		addr, _ := startShuntNode(tb, nil)
		cfg.Analyzer = shuntAllAgent{}
		cfg.ShuntAddr, cfg.ShuntSSLMode, cfg.ShuntUser, cfg.ShuntDatabase = addr, "disable", "shunt_svc", "db"
		cfg.ShuntAsServiceAccount = true
	}
	p := New(cfg)
	proxyClient, peerClient := regTCPPair(tb)
	proxyServer, peerServer := regTCPPair(tb)
	tb.Cleanup(func() { _ = peerClient.Close(); _ = peerServer.Close() })
	p.connContexts.Store(proxyClient, &connContext{database: "db", username: "alice"})
	s := &session{
		client:  newPGClient(tb, peerClient),
		backend: serveRecordingBackend(peerServer, 'I', "SELECT 1"),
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

// roundTrip sends msgs and reads the replies up to ReadyForQuery, failing
// unless an error reply is there exactly when refused says.
func (s *session) roundTrip(tb testing.TB, msgs []pgproto3.FrontendMessage, refused bool) {
	tb.Helper()
	s.client.send(msgs...)
	got := s.client.until()
	errored := false
	for _, r := range got {
		errored = errored || strings.HasPrefix(r, "Error:")
	}
	if errored != refused {
		tb.Fatalf("round answered %q, want refused=%v", got, refused)
	}
}

// measureRounds returns the libpg_query calls per round over n rounds.
func measureRounds(tb testing.TB, s *session, c pathCase, n int) float64 {
	tb.Helper()
	before := pgQueryCalls.Load()
	for range n {
		s.roundTrip(tb, c.round, c.refused)
	}
	return float64(pgQueryCalls.Load()-before) / float64(n)
}

func TestParsesPerMessage(t *testing.T) {
	for _, c := range pathCases() {
		t.Run(c.name, func(t *testing.T) {
			s := startPathSession(t, c)
			if c.setup != nil {
				s.roundTrip(t, c.setup, false)
			}
			s.roundTrip(t, c.round, c.refused) // the first round fills the approval cache
			got := measureRounds(t, s, c, 5)
			t.Logf("%s: %.1f libpg_query calls per round", c.name, got)
			if got > float64(c.parses) {
				t.Errorf("%s: %.1f libpg_query calls per round, want at most %d", c.name, got, c.parses)
			}
			s.terminate(t)
		})
	}
}

// cpuTime is the process's user and system CPU time so far.
func cpuTime(tb testing.TB) time.Duration {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		tb.Fatal(err)
	}
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}

// BenchmarkQueryPath times one client round through a session over
// loopback TCP, analysed (approval cache hit) and forwarded, and reports
// the libpg_query calls it made and the CPU time the process spent on it
// (proxy, fake client and fake backend together). The wall time is mostly
// loopback round trips; cpu-us/op is the figure parsing moves.
func BenchmarkQueryPath(b *testing.B) {
	logger := slog.Default()
	slog.SetDefault(slog.New(slog.DiscardHandler))
	b.Cleanup(func() { slog.SetDefault(logger) })
	for _, c := range pathCases() {
		b.Run(c.name, func(b *testing.B) {
			s := startPathSession(b, c)
			if c.setup != nil {
				s.roundTrip(b, c.setup, false)
			}
			s.roundTrip(b, c.round, c.refused)
			before, cpu := pgQueryCalls.Load(), cpuTime(b)
			for b.Loop() {
				s.roundTrip(b, c.round, c.refused)
			}
			b.ReportMetric(float64(pgQueryCalls.Load()-before)/float64(b.N), "parses/op")
			b.ReportMetric(float64((cpuTime(b)-cpu).Microseconds())/float64(b.N), "cpu-us/op")
			s.client.send(&pgproto3.Terminate{})
			select {
			case <-s.reason:
			case <-time.After(5 * time.Second):
				b.Fatalf("%s: session did not end", c.name)
			}
		})
	}
}
