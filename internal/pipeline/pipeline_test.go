package pipeline

import (
	"context"
	"errors"
	"testing"
	"time"

	"pgproxy/internal/agent"
	"pgproxy/internal/cache"
	"pgproxy/internal/config"
)

type fakeAnalyzer struct {
	decision *agent.QueryDecision
	err      error
	calls    int
}

func (f *fakeAnalyzer) AnalyzeQuery(ctx context.Context, database, query string) (*agent.QueryDecision, error) {
	f.calls++
	return f.decision, f.err
}

type fakeCache struct {
	entry *cache.ApprovedQuery
	sets  []*cache.ApprovedQuery
}

func (f *fakeCache) Get(ctx context.Context, fp string) (*cache.ApprovedQuery, error) {
	return f.entry, nil
}
func (f *fakeCache) Set(ctx context.Context, fp string, q *cache.ApprovedQuery, ttl time.Duration) error {
	f.sets = append(f.sets, q)
	return nil
}

func newPipeline(a Analyzer, c ApprovalCache, mode config.ProxyMode) *Pipeline {
	cfg := Config{
		Mode:            mode,
		SkipAnalysis:    func(q string) bool { return q == "SELECT 1" },
		Fingerprint:     func(q string) string { return "aabbccddeeff0011" },
		AnalysisTimeout: 5 * time.Second,
		CacheTTL:        time.Hour,
	}
	if a != nil {
		cfg.Analyzer = a
	}
	if c != nil {
		cfg.Cache = c
	}
	return New(cfg)
}

func stmt(sql string) Statement {
	return Statement{Database: "testdb", SQL: sql, ClientIP: "127.0.0.1", Username: "leon"}
}

func TestDecide_PassthroughWithoutAnalyzer(t *testing.T) {
	v := newPipeline(nil, nil, config.ModeBlocking).Decide(stmt("SELECT * FROM t"))
	if !v.Approved || v.Reason != "passthrough mode" {
		t.Errorf("got %+v", v)
	}
}

func TestDecide_EmptyAndSystemQueriesSkip(t *testing.T) {
	a := &fakeAnalyzer{}
	p := newPipeline(a, nil, config.ModeBlocking)
	if v := p.Decide(stmt("   ")); !v.Approved || v.Reason != "empty query" {
		t.Errorf("empty: %+v", v)
	}
	if v := p.Decide(stmt("SELECT 1")); !v.Approved || v.Reason != "system query" {
		t.Errorf("skip: %+v", v)
	}
	if a.calls != 0 {
		t.Errorf("analyzer called %d times for exempt queries", a.calls)
	}
}

func TestDecide_BlockingRejects(t *testing.T) {
	a := &fakeAnalyzer{decision: &agent.QueryDecision{Approved: false, Reason: "cartesian", SuggestedFix: "add ON"}}
	v := newPipeline(a, nil, config.ModeBlocking).Decide(stmt("SELECT * FROM a, b"))
	if v.Approved || v.Reason != "cartesian" || v.SuggestedFix != "add ON" {
		t.Errorf("got %+v", v)
	}
	if v.LLMLatencyMs == nil {
		t.Error("expected latency recorded")
	}
}

func TestDecide_NonBlockingLogsButApproves(t *testing.T) {
	a := &fakeAnalyzer{decision: &agent.QueryDecision{Approved: false, Reason: "cartesian"}}
	v := newPipeline(a, nil, config.ModeNonBlocking).Decide(stmt("SELECT * FROM a, b"))
	if !v.Approved || v.Reason != "cartesian (logged, non-blocking)" {
		t.Errorf("got %+v", v)
	}
}

func TestDecide_FailOpenOnAgentError(t *testing.T) {
	a := &fakeAnalyzer{err: errors.New("bedrock down")}
	v := newPipeline(a, nil, config.ModeBlocking).Decide(stmt("SELECT * FROM a, b"))
	if !v.Approved || v.Reason != "analysis error - fail open" {
		t.Errorf("fail-open violated: %+v", v)
	}
}

func TestDecide_CacheHitSuffixAndNoAgentCall(t *testing.T) {
	a := &fakeAnalyzer{decision: &agent.QueryDecision{Approved: true, Reason: "should not be used"}}
	c := &fakeCache{entry: &cache.ApprovedQuery{Status: cache.StatusRejected, Reason: "cartesian"}}
	v := newPipeline(a, c, config.ModeBlocking).Decide(stmt("SELECT * FROM a, b"))
	if v.Approved || v.Reason != "cartesian (cached)" {
		t.Errorf("got %+v", v)
	}
	if a.calls != 0 {
		t.Error("agent consulted despite cache hit")
	}
}

func TestDecide_CachesDecision(t *testing.T) {
	a := &fakeAnalyzer{decision: &agent.QueryDecision{Approved: false, Reason: "bad"}}
	c := &fakeCache{}
	newPipeline(a, c, config.ModeBlocking).Decide(stmt("SELECT * FROM a, b"))
	if len(c.sets) != 1 || c.sets[0].Status != cache.StatusRejected {
		t.Errorf("cache writes: %+v", c.sets)
	}
}

func TestDecideShunt_RoutesRejectedToShunt(t *testing.T) {
	a := &fakeAnalyzer{decision: &agent.QueryDecision{Approved: false, Reason: "bad"}}
	c := &fakeCache{}
	v := newPipeline(a, c, config.ModeShunt).DecideShunt(stmt("SELECT * FROM a, b"))
	if v.Approved || !v.Shunted || v.Reason != "bad" {
		t.Errorf("got %+v", v)
	}
	if len(c.sets) != 1 || !c.sets[0].Shunted {
		t.Errorf("shunted flag not cached: %+v", c.sets)
	}
}

func TestDecideShunt_CachedShuntedSuffix(t *testing.T) {
	c := &fakeCache{entry: &cache.ApprovedQuery{Status: cache.StatusRejected, Reason: "bad", Shunted: true}}
	a := &fakeAnalyzer{}
	v := newPipeline(a, c, config.ModeShunt).DecideShunt(stmt("SELECT * FROM a, b"))
	if !v.Shunted || v.Reason != "bad (cached, shunted)" {
		t.Errorf("got %+v", v)
	}
}

func TestReportEntriesEmitted(t *testing.T) {
	var entries []ReportEntry
	a := &fakeAnalyzer{decision: &agent.QueryDecision{Approved: false, Reason: "bad"}}
	cfg := Config{
		Analyzer:        a,
		Mode:            config.ModeBlocking,
		SkipAnalysis:    func(string) bool { return false },
		Fingerprint:     func(string) string { return "aabbccddeeff0011" },
		AnalysisTimeout: 5 * time.Second,
		CacheTTL:        time.Hour,
		Report:          func(ctx context.Context, e ReportEntry) { entries = append(entries, e) },
	}
	New(cfg).Decide(stmt("SELECT * FROM a, b"))
	if len(entries) != 1 || !entries[0].WasBlocked || entries[0].CacheHit {
		t.Errorf("entries: %+v", entries)
	}
}
