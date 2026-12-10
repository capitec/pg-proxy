package proxy

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"pgproxy/internal/reporter"
)

// stallingReporter blocks every Report until release is closed.
type stallingReporter struct {
	reporter.Reporter
	release chan struct{}
	written atomic.Int64
}

func (r *stallingReporter) Report(ctx context.Context, _ *reporter.QueryIssue) error {
	select {
	case <-r.release:
		r.written.Add(1)
	case <-ctx.Done():
	}
	return nil
}

// A slow reporter database no longer stalls the query path: reportIssue
// returns at once, and past the queue's capacity reports are dropped.
func TestReportIssueDoesNotWaitForReporter(t *testing.T) {
	rep := &stallingReporter{release: make(chan struct{})}
	p := New(Config{Reporter: rep})
	start := time.Now()
	for range auditQueueSize + auditWorkers + 50 {
		p.reportIssue(context.Background(), "SELECT 1", "fp", "reason", "", "", "ip", "db", "u", true, false, false, reporter.RoutedToNone)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("reporting took %s with a stalled reporter", d)
	}
	if n := p.audit.dropped.Load(); n < 50 {
		t.Fatalf("%d reports dropped, want at least 50", n)
	}
	close(rep.release)
	p.FlushReports(5 * time.Second)
	if n := rep.written.Load(); n < auditQueueSize {
		t.Fatalf("%d reports written after the flush, want the %d queued", n, auditQueueSize)
	}
	// After the flush, reports are dropped rather than sent on a closed queue.
	p.reportIssue(context.Background(), "SELECT 1", "fp", "reason", "", "", "ip", "db", "u", true, false, false, reporter.RoutedToNone)
}
