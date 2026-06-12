package reporter

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

// LogReporter logs query issues to stdout (for development/debugging)
type LogReporter struct {
	mu     sync.RWMutex
	issues []*QueryIssue
	maxLen int
}

// NewLogReporter creates a new stdout logger reporter
func NewLogReporter(maxIssues int) *LogReporter {
	if maxIssues <= 0 {
		maxIssues = 1000
	}
	return &LogReporter{
		issues: make([]*QueryIssue, 0),
		maxLen: maxIssues,
	}
}

// Report logs a query analysis result to stdout
func (lr *LogReporter) Report(ctx context.Context, issue *QueryIssue) error {
	if issue.Timestamp.IsZero() {
		issue.Timestamp = time.Now()
	}

	action := "APPROVED"
	if !issue.Approved {
		if issue.WasBlocked {
			action = "BLOCKED"
		} else {
			action = "REJECTED"
		}
	}

	fingerprint := issue.Fingerprint
	if len(fingerprint) > 8 {
		fingerprint = fingerprint[:8]
	}

	// Use appropriate log level based on approval status
	logFn := slog.Info
	if !issue.Approved {
		logFn = slog.Warn
	}

	logFn("query analysis",
		"action", action,
		"approved", issue.Approved,
		"query", issue.Query,
		"severity", issue.Severity,
		"fingerprint", fingerprint,
		"reason", issue.Reason,
		"details", issue.Details,
		"suggested_fix", issue.SuggestedFix,
	)

	// Store in memory for GetIssues
	lr.mu.Lock()
	lr.issues = append(lr.issues, issue)
	if len(lr.issues) > lr.maxLen {
		lr.issues = lr.issues[len(lr.issues)-lr.maxLen:]
	}
	lr.mu.Unlock()

	return nil
}

// GetIssues retrieves recent issues from memory
func (lr *LogReporter) GetIssues(ctx context.Context, limit int) ([]*QueryIssue, error) {
	lr.mu.RLock()
	defer lr.mu.RUnlock()

	if limit <= 0 || limit > len(lr.issues) {
		limit = len(lr.issues)
	}

	// Return most recent issues
	start := len(lr.issues) - limit
	if start < 0 {
		start = 0
	}

	result := make([]*QueryIssue, limit)
	copy(result, lr.issues[start:])
	return result, nil
}

// GetIssuesByFingerprint gets issues for a specific query pattern
func (lr *LogReporter) GetIssuesByFingerprint(ctx context.Context, fingerprint string, limit int) ([]*QueryIssue, error) {
	lr.mu.RLock()
	defer lr.mu.RUnlock()

	var result []*QueryIssue
	for i := len(lr.issues) - 1; i >= 0 && len(result) < limit; i-- {
		if lr.issues[i].Fingerprint == fingerprint {
			result = append(result, lr.issues[i])
		}
	}
	return result, nil
}

// GetStats returns aggregate statistics
func (lr *LogReporter) GetStats(ctx context.Context) (*ReporterStats, error) {
	lr.mu.RLock()
	defer lr.mu.RUnlock()

	stats := &ReporterStats{
		TotalQueries: int64(len(lr.issues)),
		BySeverity:   make(map[Severity]int64),
	}

	fpCounts := make(map[string]*FingerprintCount)

	for _, issue := range lr.issues {
		if issue.Approved {
			stats.ApprovedQueries++
		} else {
			stats.RejectedQueries++
			if issue.WasBlocked {
				stats.BlockedQueries++
			} else {
				stats.LoggedQueries++
			}
		}
		stats.BySeverity[issue.Severity]++

		if fc, ok := fpCounts[issue.Fingerprint]; ok {
			fc.Count++
			if issue.Timestamp.After(fc.LastSeen) {
				fc.LastSeen = issue.Timestamp
			}
		} else {
			fpCounts[issue.Fingerprint] = &FingerprintCount{
				Fingerprint: issue.Fingerprint,
				Count:       1,
				LastSeen:    issue.Timestamp,
			}
		}
	}

	// Get top fingerprints
	for _, fc := range fpCounts {
		stats.TopFingerprints = append(stats.TopFingerprints, *fc)
	}

	return stats, nil
}

// Close closes the reporter
func (lr *LogReporter) Close() error {
	return nil
}
