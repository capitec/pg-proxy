// Package pipeline contains the protocol-neutral query decision core:
// skip-list -> filter -> cache -> agent analysis -> cache write -> report
// -> mode application.
//
// It is extracted from the PostgreSQL wire handler so additional wire
// frontends (e.g. TDS for SQL Server) can share identical governance
// semantics. See docs/multiprotocol-design.md.
//
// Behavioral contract: this package reproduces the proxy's original
// decision logic verbatim, including reason-string suffixes such as
// "(cached)" and "(logged, non-blocking)", fail-open on agent errors,
// and best-effort cache/report handling.
package pipeline

import (
	"context"
	"log/slog"
	"strings"
	"time"

	"pgproxy/internal/agent"
	"pgproxy/internal/cache"
	"pgproxy/internal/config"
	"pgproxy/internal/reporter"
)

// Statement is one client statement awaiting a verdict.
type Statement struct {
	Database string
	SQL      string
	ClientIP string
	Username string
}

// Verdict is the pipeline's decision about a Statement.
type Verdict struct {
	Approved     bool
	Shunted      bool // shunt mode only: statement routes to the shunt node
	Reason       string
	Details      string
	SuggestedFix string
	LLMLatencyMs *int
}

// ReportEntry captures an audit record for the reporter.
type ReportEntry struct {
	Statement    Statement
	Fingerprint  string
	Reason       string
	Details      string
	SuggestedFix string
	Approved     bool
	WasBlocked   bool
	CacheHit     bool
	RoutedTo     reporter.RoutedTo
}

// Filter optionally bypasses analysis for matching statements.
type Filter interface {
	ShouldFilter(query string) bool
}

// Analyzer is the narrow slice of agent.Agent the pipeline needs.
type Analyzer interface {
	AnalyzeQuery(ctx context.Context, database string, query string) (*agent.QueryDecision, error)
}

// ApprovalCache is the narrow slice of cache.ApprovalCache the pipeline needs.
type ApprovalCache interface {
	Get(ctx context.Context, fingerprint string) (*cache.ApprovedQuery, error)
	Set(ctx context.Context, fingerprint string, approval *cache.ApprovedQuery, ttl time.Duration) error
}

// Config wires the pipeline's collaborators. Analyzer, Cache, Filter and
// Report are optional; the pipeline degrades exactly as the proxy did
// (passthrough without an analyzer, no caching without a cache, etc).
type Config struct {
	Analyzer Analyzer
	Cache    ApprovalCache
	Mode     config.ProxyMode
	Filter   Filter

	// SkipAnalysis reports whether a statement is exempt from analysis
	// (system/catalog traffic). Wire-frontend specific.
	SkipAnalysis func(query string) bool
	// Fingerprint produces the cache key for a statement's shape.
	Fingerprint func(query string) string
	// Report records an audit entry (best effort; may be nil).
	Report func(ctx context.Context, e ReportEntry)

	AnalysisTimeout time.Duration
	CacheTTL        time.Duration
}

// Pipeline is safe for concurrent use.
type Pipeline struct {
	cfg Config
}

func New(cfg Config) *Pipeline {
	return &Pipeline{cfg: cfg}
}

func (p *Pipeline) report(ctx context.Context, e ReportEntry) {
	if p.cfg.Report != nil {
		p.cfg.Report(ctx, e)
	}
}

func truncate(s string, maxLen int) string {
	if len(s) > maxLen {
		return s[:maxLen] + "..."
	}
	return s
}

// Decide evaluates a statement under blocking / non-blocking semantics.
// This is the original Proxy.analyzeQuery, verbatim.
func (p *Pipeline) Decide(stmt Statement) Verdict {
	if p.cfg.Analyzer == nil {
		return Verdict{Approved: true, Reason: "passthrough mode"}
	}

	if strings.TrimSpace(stmt.SQL) == "" {
		slog.Debug("query skipped (empty)", "database", stmt.Database)
		return Verdict{Approved: true, Reason: "empty query"}
	}

	if p.cfg.SkipAnalysis != nil && p.cfg.SkipAnalysis(stmt.SQL) {
		slog.Debug("query skipped (system/catalog query)",
			"database", stmt.Database,
			"query_preview", truncate(stmt.SQL, 80),
		)
		return Verdict{Approved: true, Reason: "system query"}
	}

	if p.cfg.Filter != nil && p.cfg.Filter.ShouldFilter(stmt.SQL) {
		slog.Info("query matched filter, bypassing analysis",
			"query_prefix", truncate(stmt.SQL, 80))
		return Verdict{Approved: true, Reason: "matched filter pattern"}
	}

	ctx, cancel := context.WithTimeout(context.Background(), p.cfg.AnalysisTimeout)
	defer cancel()

	fingerprint := p.cfg.Fingerprint(stmt.SQL)

	if p.cfg.Cache != nil {
		cached, err := p.cfg.Cache.Get(ctx, fingerprint)
		if err != nil {
			slog.Error("cache error", "error", err)
		} else if cached != nil {
			slog.Debug("cache hit", "fingerprint", fingerprint[:8], "status", cached.Status, "reason", cached.Reason)
			approved := cached.Status == cache.StatusApproved

			wasBlocked := !approved && p.cfg.Mode == config.ModeBlocking
			p.report(ctx, ReportEntry{
				Statement: stmt, Fingerprint: fingerprint,
				Reason: cached.Reason, Details: cached.Details,
				Approved: approved, WasBlocked: wasBlocked, CacheHit: true,
				RoutedTo: reporter.RoutedToNone,
			})

			if !approved && p.cfg.Mode == config.ModeNonBlocking {
				return Verdict{Approved: true, Reason: cached.Reason + " (logged, non-blocking)", Details: cached.Details}
			}
			return Verdict{Approved: approved, Reason: cached.Reason + " (cached)", Details: cached.Details}
		}
		slog.Debug("cache miss", "fingerprint", fingerprint[:8])
	}

	slog.Info("analyzing query for database", "database", stmt.Database, "query_preview", truncate(stmt.SQL, 80))

	llmStart := time.Now()
	decision, err := p.cfg.Analyzer.AnalyzeQuery(ctx, stmt.Database, stmt.SQL)
	llmLatencyMs := int(time.Since(llmStart).Milliseconds())

	if err != nil {
		slog.Error("agent error, allowing query", "database", stmt.Database, "error", err)
		return Verdict{Approved: true, Reason: "analysis error - fail open", LLMLatencyMs: &llmLatencyMs}
	}

	if p.cfg.Cache != nil {
		status := cache.StatusApproved
		if !decision.Approved {
			status = cache.StatusRejected
		}
		approval := &cache.ApprovedQuery{
			Query:       stmt.SQL,
			Fingerprint: fingerprint,
			Status:      status,
			Reason:      decision.Reason,
			Details:     decision.Details,
			DecidedAt:   time.Now(),
		}
		if err := p.cfg.Cache.Set(ctx, fingerprint, approval, p.cfg.CacheTTL); err != nil {
			slog.Error("cache set error", "error", err)
		} else {
			slog.Debug("cache set", "fingerprint", fingerprint[:8], "status", status)
		}
	}

	if decision.Approved {
		slog.Info("query approved", "reason", decision.Reason)
		if decision.Details != "" {
			slog.Debug("agent details", "details", decision.Details)
		}
	} else {
		slog.Warn("query rejected", "reason", decision.Reason)
		if decision.Details != "" {
			slog.Debug("agent details", "details", decision.Details)
		}
		if decision.SuggestedFix != "" {
			slog.Info("suggested fix", "fix", decision.SuggestedFix)
		}
	}

	wasBlocked := !decision.Approved && p.cfg.Mode == config.ModeBlocking
	p.report(ctx, ReportEntry{
		Statement: stmt, Fingerprint: fingerprint,
		Reason: decision.Reason, Details: decision.Details, SuggestedFix: decision.SuggestedFix,
		Approved: decision.Approved, WasBlocked: wasBlocked, CacheHit: false,
		RoutedTo: reporter.RoutedToNone,
	})

	if !decision.Approved && p.cfg.Mode == config.ModeNonBlocking {
		return Verdict{Approved: true, Reason: decision.Reason + " (logged, non-blocking)", Details: decision.Details, SuggestedFix: decision.SuggestedFix, LLMLatencyMs: &llmLatencyMs}
	}

	return Verdict{Approved: decision.Approved, Reason: decision.Reason, Details: decision.Details, SuggestedFix: decision.SuggestedFix, LLMLatencyMs: &llmLatencyMs}
}

// DecideShunt evaluates a statement under shunt-mode semantics: approved
// statements route to the fast node, rejected statements to the shunt
// node. This is the original Proxy.analyzeQueryShunt, verbatim.
func (p *Pipeline) DecideShunt(stmt Statement) Verdict {
	if p.cfg.Analyzer == nil {
		return Verdict{Approved: true, Reason: "passthrough mode"}
	}

	if p.cfg.SkipAnalysis != nil && p.cfg.SkipAnalysis(stmt.SQL) {
		return Verdict{Approved: true, Reason: "system query"}
	}

	ctx, cancel := context.WithTimeout(context.Background(), p.cfg.AnalysisTimeout)
	defer cancel()

	fingerprint := p.cfg.Fingerprint(stmt.SQL)

	if p.cfg.Cache != nil {
		cached, err := p.cfg.Cache.Get(ctx, fingerprint)
		if err != nil {
			slog.Error("cache error", "error", err)
		} else if cached != nil {
			slog.Debug("cache hit (shunt)", "fingerprint", fingerprint[:8], "status", cached.Status, "shunted", cached.Shunted)

			routedTo := reporter.RoutedToFast
			if cached.Shunted {
				routedTo = reporter.RoutedToShunt
			}
			p.report(ctx, ReportEntry{
				Statement: stmt, Fingerprint: fingerprint,
				Reason: cached.Reason, Details: cached.Details,
				Approved: cached.Status == cache.StatusApproved, WasBlocked: false, CacheHit: true,
				RoutedTo: routedTo,
			})

			if cached.Shunted {
				return Verdict{Approved: false, Shunted: true, Reason: cached.Reason + " (cached, shunted)"}
			}
			return Verdict{Approved: cached.Status == cache.StatusApproved, Reason: cached.Reason + " (cached)"}
		}
		slog.Debug("cache miss (shunt)", "fingerprint", fingerprint[:8])
	}

	slog.Info("analyzing query for database (shunt mode)", "database", stmt.Database, "query_preview", truncate(stmt.SQL, 80))

	llmStart := time.Now()
	decision, err := p.cfg.Analyzer.AnalyzeQuery(ctx, stmt.Database, stmt.SQL)
	_ = int(time.Since(llmStart).Milliseconds()) // TODO: metrics tracking for shunt mode

	if err != nil {
		slog.Error("agent error, routing to fast node", "database", stmt.Database, "error", err)
		return Verdict{Approved: true, Reason: "analysis error - fail open"}
	}

	if p.cfg.Cache != nil {
		status := cache.StatusApproved
		shuntedFlag := false
		if !decision.Approved {
			status = cache.StatusRejected
			shuntedFlag = true // in shunt mode, rejected = shunted
		}
		approval := &cache.ApprovedQuery{
			Query:       stmt.SQL,
			Fingerprint: fingerprint,
			Status:      status,
			Reason:      decision.Reason,
			Details:     decision.Details,
			DecidedAt:   time.Now(),
			Shunted:     shuntedFlag,
		}
		if err := p.cfg.Cache.Set(ctx, fingerprint, approval, p.cfg.CacheTTL); err != nil {
			slog.Error("cache set error", "error", err)
		} else {
			slog.Debug("cache set (shunt)", "fingerprint", fingerprint[:8], "status", status, "shunted", shuntedFlag)
		}
	}

	routedTo := reporter.RoutedToFast
	if !decision.Approved {
		routedTo = reporter.RoutedToShunt
	}
	p.report(ctx, ReportEntry{
		Statement: stmt, Fingerprint: fingerprint,
		Reason: decision.Reason, Details: decision.Details, SuggestedFix: decision.SuggestedFix,
		Approved: decision.Approved, WasBlocked: false, CacheHit: false,
		RoutedTo: routedTo,
	})

	if decision.Approved {
		slog.Info("query approved (shunt mode) -> fast node", "reason", decision.Reason)
		return Verdict{Approved: true, Reason: decision.Reason}
	}

	slog.Warn("query rejected (shunt mode) -> shunt node", "reason", decision.Reason)
	return Verdict{Approved: false, Shunted: true, Reason: decision.Reason}
}
