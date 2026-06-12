package reporter

import (
	"context"
	"time"
)

// QueryStatus represents the outcome of a query execution
type QueryStatus string

const (
	QueryStatusSuccess QueryStatus = "success" // Query executed successfully
	QueryStatusError   QueryStatus = "error"   // Query failed with error
	QueryStatusTimeout QueryStatus = "timeout" // Query timed out
	QueryStatusBlocked QueryStatus = "blocked" // Query was blocked by analysis
)

// QueryMetrics represents performance metrics for a single query execution
type QueryMetrics struct {
	ID             string      `json:"id"`
	Timestamp      time.Time   `json:"timestamp"`
	Fingerprint    string      `json:"fingerprint"`
	QueryText      string      `json:"query_text,omitempty"`
	Database       string      `json:"database"`
	ClientIP       string      `json:"client_ip"`
	Username       string      `json:"username"`
	LLMLatencyMs   *int        `json:"llm_latency_ms,omitempty"`     // May be nil if cache hit
	BackendLatency *int        `json:"backend_latency_ms,omitempty"` // May be nil if blocked
	TotalLatencyMs int         `json:"total_latency_ms"`
	RowsReturned   *int64      `json:"rows_returned,omitempty"`
	QueryStatus    QueryStatus `json:"query_status"`
	ErrorMessage   string      `json:"error_message,omitempty"`
}

// MetricsReporter defines the interface for reporting query performance metrics
type MetricsReporter interface {
	// ReportMetrics logs query performance metrics
	ReportMetrics(ctx context.Context, metrics *QueryMetrics) error

	// GetMetrics retrieves recent metrics
	GetMetrics(ctx context.Context, limit int) ([]*QueryMetrics, error)

	// GetMetricsByFingerprint gets metrics for a specific query pattern
	GetMetricsByFingerprint(ctx context.Context, fingerprint string, limit int) ([]*QueryMetrics, error)

	// GetAverageLatency returns average latency metrics for a time window
	GetAverageLatency(ctx context.Context, since time.Time) (*LatencyStats, error)

	// Close closes the metrics reporter
	Close() error
}

// LatencyStats holds aggregate latency statistics
type LatencyStats struct {
	TotalQueries      int64   `json:"total_queries"`
	AvgLLMLatencyMs   float64 `json:"avg_llm_latency_ms"`
	AvgBackendLatency float64 `json:"avg_backend_latency_ms"`
	AvgTotalLatency   float64 `json:"avg_total_latency_ms"`
	P50TotalLatency   float64 `json:"p50_total_latency_ms"`
	P95TotalLatency   float64 `json:"p95_total_latency_ms"`
	P99TotalLatency   float64 `json:"p99_total_latency_ms"`
}
