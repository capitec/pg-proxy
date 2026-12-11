package proxy

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgproto3"

	"pgproxy/internal/agent"
	"pgproxy/internal/cache"
	"pgproxy/internal/config"
)

// roleAgent records the client role each analysis ran for.
type roleAgent struct {
	mu       sync.Mutex
	roles    []string
	decision agent.QueryDecision
}

func (a *roleAgent) AnalyzeQuery(ctx context.Context, _, _ string) (*agent.QueryDecision, error) {
	a.mu.Lock()
	a.roles = append(a.roles, agent.ClientRole(ctx))
	a.mu.Unlock()
	d := a.decision
	return &d, nil
}
func (*roleAgent) WarmupDatabase(context.Context, string) error { return nil }
func (*roleAgent) Close() error                                 { return nil }

func TestRoleTag(t *testing.T) {
	if roleTag("") != "" {
		t.Error("the service account has no tag")
	}
	a, b := roleTag("alice"), roleTag("bob")
	if a == "" || a == b || a != roleTag("alice") || strings.Contains(a, "alice") {
		t.Errorf("tags alice=%q bob=%q", a, b)
	}
}

// The analysis runs for the client's role, the cached verdict is tagged with
// it, and a cached verdict's text is shown only to the same role: another
// role gets the verdict with neutral text and no details.
func TestAnalysisRoleCarriedAndCachedTextScoped(t *testing.T) {
	const q = "SELECT * FROM orders"
	a := &roleAgent{decision: agent.QueryDecision{Approved: false, Reason: "seq scan on orders_secret_idx", Details: "uses index orders_secret_idx"}}
	mem := cache.NewMemoryApprovalCache()
	p := New(Config{Mode: config.ModeBlocking, Analyzer: a, Cache: mem})

	if ok, reason, _, _, _ := p.analyzeQueryUsing(p.cache, "db", q, "", "alice", "alice"); ok || reason != "seq scan on orders_secret_idx" {
		t.Fatalf("first: ok=%v reason=%q", ok, reason)
	}
	if len(a.roles) != 1 || a.roles[0] != "alice" {
		t.Fatalf("analysis roles %v, want [alice]", a.roles)
	}
	stored, _ := mem.Get(context.Background(), approvalCacheKey("db", q))
	if stored == nil || stored.AnalyzedFor != roleTag("alice") {
		t.Fatalf("cached entry not tagged: %+v", stored)
	}

	ok, reason, details, _, _ := p.analyzeQueryUsing(p.cache, "db", q, "", "alice", "alice")
	if ok || reason != "seq scan on orders_secret_idx (cached)" || details == "" {
		t.Errorf("same role: ok=%v reason=%q details=%q", ok, reason, details)
	}
	ok, reason, details, _, _ = p.analyzeQueryUsing(p.cache, "db", q, "", "bob", "bob")
	if ok || strings.Contains(reason, "secret") || details != "" || reason != cachedVerdictText+" (cached)" {
		t.Errorf("other role: ok=%v reason=%q details=%q", ok, reason, details)
	}
	if len(a.roles) != 1 {
		t.Errorf("a cached verdict must not be re-analysed: %v", a.roles)
	}

	// Shunt mode scopes the text the same way.
	s := New(Config{Mode: config.ModeShunt, Analyzer: a, Cache: mem})
	if _, shunted, reason := s.analyzeQueryShuntUsing(s.cache, "db", q, "", "bob", "bob"); shunted || strings.Contains(reason, "secret") {
		t.Errorf("shunt other role: shunted=%v reason=%q", shunted, reason)
	}
}

func TestCachedReasonFor(t *testing.T) {
	approved := &cache.ApprovedQuery{Status: cache.StatusApproved, Reason: "ok, uses idx_x", AnalyzedFor: roleTag("alice")}
	if got := cachedReasonFor(approved, "alice"); got != "ok, uses idx_x" {
		t.Errorf("same role: %q", got)
	}
	if got := cachedReasonFor(approved, ""); strings.Contains(got, "idx_x") {
		t.Errorf("service account sees another role's text: %q", got)
	}
	untagged := &cache.ApprovedQuery{Status: cache.StatusRejected, Reason: "bad"}
	if got := cachedReasonFor(untagged, ""); got != "bad" {
		t.Errorf("untagged for the service account: %q", got)
	}
	if got := cachedReasonFor(untagged, "alice"); got != cachedVerdictText {
		t.Errorf("untagged for a role: %q", got)
	}
}

// In password mode the client logs in to the backend as its own user, so the
// analysis is limited to that user's privileges.
func TestPasswordModeStartupRecordsAnalysisRole(t *testing.T) {
	p := New(Config{BackendSSLMode: "disable"})
	proxyClient, peerClient := regTCPPair(t)
	proxyServer, peerServer := regTCPPair(t)
	t.Cleanup(func() { _ = peerClient.Close(); _ = peerServer.Close() })

	// Backend: read the startup, then accept it.
	go func() {
		be := pgproto3.NewBackend(peerServer, peerServer)
		if _, err := be.ReceiveStartupMessage(); err != nil {
			return
		}
		be.Send(&pgproto3.AuthenticationOk{})
		be.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
		_ = be.Flush()
	}()
	go drain(peerClient)

	startup := testStartupMessage("report_reader", "app")
	if _, err := p.forwardStartupPhase(proxyClient, proxyServer, startup[:4], startup[4:]); err != nil {
		t.Fatalf("startup: %v", err)
	}
	v, ok := p.connContexts.Load(proxyClient)
	if !ok {
		t.Fatal("no connection context stored")
	}
	if cc := v.(*connContext); cc.analysisRole != "report_reader" || cc.username != "report_reader" {
		t.Errorf("connection context = %+v", cc)
	}
}

// The query loop analyses each query for the connection's role.
func TestQueryLoopAnalysesForConnectionRole(t *testing.T) {
	a := &roleAgent{decision: agent.QueryDecision{Approved: true, Reason: "fine"}}
	p := New(Config{Mode: config.ModeBlocking, Analyzer: a})
	proxyClient, peerClient := regTCPPair(t)
	proxyServer, peerServer := regTCPPair(t)
	t.Cleanup(func() { _ = peerClient.Close(); _ = peerServer.Close() })
	p.connContexts.Store(proxyClient, &connContext{database: "db", username: "u", analysisRole: "report_reader"})

	serveRecordingBackend(peerServer, 'I', "FAST")
	go func() {
		fe := pgproto3.NewFrontend(peerClient, peerClient)
		for {
			m, err := fe.Receive()
			if err != nil {
				return
			}
			if _, ok := m.(*pgproto3.ReadyForQuery); ok {
				_, _ = peerClient.Write(regTerminate)
			}
		}
	}()
	_, _ = peerClient.Write(regMsg(&pgproto3.Query{String: "SELECT * FROM orders"}))
	_ = p.proxyQueryPhase(proxyClient, proxyServer, "db")

	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.roles) != 1 || a.roles[0] != "report_reader" {
		t.Errorf("analysis roles %v, want [report_reader]", a.roles)
	}
}
