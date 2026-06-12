package reporter

import (
	"context"
	"testing"
	"time"
)

func TestNewLogReporter(t *testing.T) {
	tests := []struct {
		name       string
		maxIssues  int
		wantMaxLen int
	}{
		{"default when zero", 0, 1000},
		{"default when negative", -5, 1000},
		{"custom value", 500, 500},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lr := NewLogReporter(tt.maxIssues)
			if lr.maxLen != tt.wantMaxLen {
				t.Errorf("maxLen = %d, want %d", lr.maxLen, tt.wantMaxLen)
			}
		})
	}
}

func TestLogReporter_Report(t *testing.T) {
	ctx := context.Background()
	lr := NewLogReporter(10)

	issue := &QueryIssue{
		Query:       "SELECT * FROM users",
		Fingerprint: "abc123def456",
		Reason:      "test reason",
		Severity:    SeverityWarning,
		Approved:    false,
		WasBlocked:  true,
	}

	err := lr.Report(ctx, issue)
	if err != nil {
		t.Fatalf("Report() error = %v", err)
	}

	// Verify timestamp was set
	if issue.Timestamp.IsZero() {
		t.Error("expected timestamp to be set")
	}

	// Verify issue was stored
	issues, err := lr.GetIssues(ctx, 10)
	if err != nil {
		t.Fatalf("GetIssues() error = %v", err)
	}
	if len(issues) != 1 {
		t.Errorf("got %d issues, want 1", len(issues))
	}
}

func TestLogReporter_Report_PreservesExistingTimestamp(t *testing.T) {
	ctx := context.Background()
	lr := NewLogReporter(10)

	fixedTime := time.Date(2024, 1, 15, 10, 30, 0, 0, time.UTC)
	issue := &QueryIssue{
		Query:     "SELECT 1",
		Timestamp: fixedTime,
		Approved:  true,
	}

	err := lr.Report(ctx, issue)
	if err != nil {
		t.Fatalf("Report() error = %v", err)
	}

	if !issue.Timestamp.Equal(fixedTime) {
		t.Errorf("timestamp changed: got %v, want %v", issue.Timestamp, fixedTime)
	}
}

func TestLogReporter_MaxIssuesLimit(t *testing.T) {
	ctx := context.Background()
	lr := NewLogReporter(5)

	// Add 10 issues
	for i := 0; i < 10; i++ {
		issue := &QueryIssue{
			Query:       "SELECT ?",
			Fingerprint: "fp" + string(rune('0'+i)),
			Approved:    true,
		}
		_ = lr.Report(ctx, issue)
	}

	// Should only keep the last 5
	issues, _ := lr.GetIssues(ctx, 100)
	if len(issues) != 5 {
		t.Errorf("got %d issues, want 5 (max limit)", len(issues))
	}
}

func TestLogReporter_GetIssues(t *testing.T) {
	ctx := context.Background()
	lr := NewLogReporter(100)

	// Add 5 issues
	for i := 0; i < 5; i++ {
		_ = lr.Report(ctx, &QueryIssue{
			Query:       "SELECT ?",
			Fingerprint: "fp" + string(rune('0'+i)),
			Approved:    true,
		})
	}

	tests := []struct {
		name      string
		limit     int
		wantCount int
	}{
		{"limit less than total", 3, 3},
		{"limit equals total", 5, 5},
		{"limit greater than total", 10, 5},
		{"zero limit returns all", 0, 5},
		{"negative limit returns all", -1, 5},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			issues, err := lr.GetIssues(ctx, tt.limit)
			if err != nil {
				t.Fatalf("GetIssues() error = %v", err)
			}
			if len(issues) != tt.wantCount {
				t.Errorf("got %d issues, want %d", len(issues), tt.wantCount)
			}
		})
	}
}

func TestLogReporter_GetIssuesByFingerprint(t *testing.T) {
	ctx := context.Background()
	lr := NewLogReporter(100)

	// Add mixed fingerprints
	fingerprints := []string{"fp1", "fp2", "fp1", "fp3", "fp1"}
	for _, fp := range fingerprints {
		_ = lr.Report(ctx, &QueryIssue{
			Query:       "SELECT ?",
			Fingerprint: fp,
			Approved:    true,
		})
	}

	tests := []struct {
		name        string
		fingerprint string
		limit       int
		wantCount   int
	}{
		{"find all fp1", "fp1", 10, 3},
		{"find fp2", "fp2", 10, 1},
		{"limit results", "fp1", 2, 2},
		{"non-existent", "fp999", 10, 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			issues, err := lr.GetIssuesByFingerprint(ctx, tt.fingerprint, tt.limit)
			if err != nil {
				t.Fatalf("GetIssuesByFingerprint() error = %v", err)
			}
			if len(issues) != tt.wantCount {
				t.Errorf("got %d issues, want %d", len(issues), tt.wantCount)
			}
		})
	}
}

func TestLogReporter_GetStats(t *testing.T) {
	ctx := context.Background()
	lr := NewLogReporter(100)

	// Add various issues
	issues := []*QueryIssue{
		{Fingerprint: "fp1", Approved: true, Severity: SeverityInfo},
		{Fingerprint: "fp1", Approved: true, Severity: SeverityInfo},
		{Fingerprint: "fp2", Approved: false, WasBlocked: true, Severity: SeverityCritical},
		{Fingerprint: "fp3", Approved: false, WasBlocked: false, Severity: SeverityWarning},
	}

	for _, issue := range issues {
		_ = lr.Report(ctx, issue)
	}

	stats, err := lr.GetStats(ctx)
	if err != nil {
		t.Fatalf("GetStats() error = %v", err)
	}

	if stats.TotalQueries != 4 {
		t.Errorf("TotalQueries = %d, want 4", stats.TotalQueries)
	}
	if stats.ApprovedQueries != 2 {
		t.Errorf("ApprovedQueries = %d, want 2", stats.ApprovedQueries)
	}
	if stats.RejectedQueries != 2 {
		t.Errorf("RejectedQueries = %d, want 2", stats.RejectedQueries)
	}
	if stats.BlockedQueries != 1 {
		t.Errorf("BlockedQueries = %d, want 1", stats.BlockedQueries)
	}
	if stats.LoggedQueries != 1 {
		t.Errorf("LoggedQueries = %d, want 1", stats.LoggedQueries)
	}

	// Check severity counts
	if stats.BySeverity[SeverityInfo] != 2 {
		t.Errorf("BySeverity[info] = %d, want 2", stats.BySeverity[SeverityInfo])
	}
	if stats.BySeverity[SeverityCritical] != 1 {
		t.Errorf("BySeverity[critical] = %d, want 1", stats.BySeverity[SeverityCritical])
	}

	// Check fingerprint counts
	if len(stats.TopFingerprints) != 3 {
		t.Errorf("got %d fingerprints, want 3", len(stats.TopFingerprints))
	}
}

func TestLogReporter_Close(t *testing.T) {
	lr := NewLogReporter(10)
	if err := lr.Close(); err != nil {
		t.Errorf("Close() error = %v", err)
	}
}
