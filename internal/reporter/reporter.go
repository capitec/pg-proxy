package reporter

import (
	"context"
	"time"
)

// Severity represents the severity of a query issue
type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityWarning  Severity = "warning"
	SeverityCritical Severity = "critical"
)

// RoutedTo represents which node handled a query in shunt mode
type RoutedTo string

const (
	RoutedToFast  RoutedTo = "fast"  // Query went to fast/primary node
	RoutedToShunt RoutedTo = "shunt" // Query was shunted to slow node
	RoutedToNone  RoutedTo = ""      // Not in shunt mode
)

// QueryIssue represents a query analysis result
type QueryIssue struct {
	ID           string    `json:"id"`
	Timestamp    time.Time `json:"timestamp"`
	Query        string    `json:"query"`
	Fingerprint  string    `json:"fingerprint"`
	Reason       string    `json:"reason"`
	Details      string    `json:"details"`
	SuggestedFix string    `json:"suggested_fix"`
	Severity     Severity  `json:"severity"`
	ClientIP     string    `json:"client_ip"`
	Database     string    `json:"database"`
	Username     string    `json:"username"`
	Approved     bool      `json:"approved"`
	WasBlocked   bool      `json:"was_blocked"`
	CacheHit     bool      `json:"cache_hit"`           // Whether the decision came from cache
	RoutedTo     RoutedTo  `json:"routed_to,omitempty"` // Which node handled the query (shunt mode)
}

// Reporter defines the interface for reporting query issues
// Implementations can log to PostgreSQL, Elasticsearch, CloudWatch, etc.
type Reporter interface {
	// Report logs a query issue
	Report(ctx context.Context, issue *QueryIssue) error

	// GetIssues retrieves recent issues (optional, for dashboards)
	GetIssues(ctx context.Context, limit int) ([]*QueryIssue, error)

	// GetIssuesByFingerprint gets issues for a specific query pattern
	GetIssuesByFingerprint(ctx context.Context, fingerprint string, limit int) ([]*QueryIssue, error)

	// GetStats returns aggregate statistics
	GetStats(ctx context.Context) (*ReporterStats, error)

	// Close closes the reporter
	Close() error
}

// ReporterStats holds aggregate statistics
type ReporterStats struct {
	TotalQueries    int64              `json:"total_queries"`
	ApprovedQueries int64              `json:"approved_queries"`
	RejectedQueries int64              `json:"rejected_queries"`
	BlockedQueries  int64              `json:"blocked_queries"`
	LoggedQueries   int64              `json:"logged_queries"`
	BySeverity      map[Severity]int64 `json:"by_severity"`
	TopFingerprints []FingerprintCount `json:"top_fingerprints"`
}

// FingerprintCount tracks issue count per fingerprint
type FingerprintCount struct {
	Fingerprint string    `json:"fingerprint"`
	Count       int64     `json:"count"`
	LastSeen    time.Time `json:"last_seen"`
}
