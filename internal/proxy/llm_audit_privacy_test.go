package proxy

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"

	"pgproxy/internal/agent"
	"pgproxy/internal/config"
	"pgproxy/internal/reporter"
)

// leakyAgent rejects with details and a fix that echo the query's literal,
// as LLM answers do.
type leakyAgent struct{}

func (leakyAgent) AnalyzeQuery(ctx context.Context, db, q string) (*agent.QueryDecision, error) {
	return &agent.QueryDecision{
		Approved:     false,
		Reason:       "seq scan",
		Details:      "Filter (ssn = '123-45-6789') scans 1M rows",
		SuggestedFix: "SELECT id FROM people WHERE ssn = '123-45-6789' LIMIT 10",
	}, nil
}
func (leakyAgent) WarmupDatabase(context.Context, string) error { return nil }
func (leakyAgent) Close() error                                 { return nil }

type recordingReporter struct {
	reporter.LogReporter
	mu     sync.Mutex
	issues []*reporter.QueryIssue
}

func (r *recordingReporter) Report(ctx context.Context, issue *reporter.QueryIssue) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.issues = append(r.issues, issue)
	return nil
}

type recordingMetrics struct {
	mu      sync.Mutex
	metrics []*reporter.QueryMetrics
}

func (m *recordingMetrics) ReportMetrics(ctx context.Context, q *reporter.QueryMetrics) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.metrics = append(m.metrics, q)
	return nil
}
func (m *recordingMetrics) GetMetrics(context.Context, int) ([]*reporter.QueryMetrics, error) {
	return nil, nil
}
func (m *recordingMetrics) GetMetricsByFingerprint(context.Context, string, int) ([]*reporter.QueryMetrics, error) {
	return nil, nil
}
func (m *recordingMetrics) GetAverageLatency(context.Context, time.Time) (*reporter.LatencyStats, error) {
	return nil, nil
}
func (m *recordingMetrics) Close() error { return nil }

func (m *recordingMetrics) snapshot() []*reporter.QueryMetrics {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]*reporter.QueryMetrics(nil), m.metrics...)
}

// With STORE_RAW_QUERY off, the LLM's details and fix are stored without the
// query's literals, and blocked-query metrics carry the username.
func TestBlockedQuery_AuditRedactsLLMTextAndRecordsUsername(t *testing.T) {
	rep := &recordingReporter{}
	met := &recordingMetrics{}
	p := New(Config{Mode: config.ModeBlocking, Analyzer: leakyAgent{}, Reporter: rep, MetricsReporter: met})

	proxyClient, peerClient := regTCPPair(t)
	proxyServer, peerServer := regTCPPair(t)
	defer func() { _ = peerClient.Close(); _ = peerServer.Close() }()
	p.connContexts.Store(proxyClient, &connContext{database: "db", username: "alice", clientIP: "10.0.0.1"})

	go func() {
		be := pgproto3.NewBackend(peerServer, peerServer)
		for {
			if _, err := be.Receive(); err != nil {
				return
			}
		}
	}()
	clientDone := make(chan struct{})
	go func() {
		defer close(clientDone)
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
	_, _ = peerClient.Write(regMsg(&pgproto3.Query{String: "SELECT id FROM people WHERE ssn = '123-45-6789'"}))

	_ = p.proxyQueryPhase(proxyClient, proxyServer, "db")
	_ = peerClient.Close()
	<-clientDone

	rep.mu.Lock()
	issues := append([]*reporter.QueryIssue(nil), rep.issues...)
	rep.mu.Unlock()
	if len(issues) == 0 {
		t.Fatal("no issue reported")
	}
	for _, is := range issues {
		if strings.Contains(is.Details, "6789") || strings.Contains(is.SuggestedFix, "6789") || strings.Contains(is.Query, "6789") {
			t.Errorf("literal stored in query_issues: %+v", is)
		}
		if is.SuggestedFix == "" {
			t.Error("suggested fix dropped entirely; it should be normalized")
		}
	}

	deadline := time.Now().Add(2 * time.Second)
	for len(met.snapshot()) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	ms := met.snapshot()
	if len(ms) == 0 {
		t.Fatal("no blocked-query metrics reported")
	}
	if ms[0].QueryStatus != reporter.QueryStatusBlocked || ms[0].Username != "alice" {
		t.Errorf("blocked metrics status=%q username=%q, want blocked/alice", ms[0].QueryStatus, ms[0].Username)
	}
}
