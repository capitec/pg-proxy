package reporter

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

// A writer that is stuck (reporter database down) never blocks add: rows
// beyond the queue are dropped and counted.
func TestWriteQueue_DropsWhenFullWithoutBlocking(t *testing.T) {
	release := make(chan struct{})
	q := newWriteQueue("test", QueueOptions{QueueSize: 2, BatchSize: 1, FlushInterval: time.Millisecond},
		func(ctx context.Context, rows []int) error { <-release; return nil })
	start := time.Now()
	accepted := 0
	for i := 0; i < 100; i++ {
		if q.add(i) {
			accepted++
		}
	}
	if time.Since(start) > time.Second {
		t.Error("add blocked on a stuck writer")
	}
	// One row may be in the writer's hands, two in the queue.
	if accepted > 3 || q.Dropped() != uint64(100-accepted) {
		t.Errorf("accepted %d, dropped %d", accepted, q.Dropped())
	}
	close(release)
	q.close()
	if q.add(1) || q.Dropped() != uint64(101-accepted) {
		t.Error("a row added after close must be dropped and counted")
	}
}

// Rows are written in batches of at most BatchSize, and close writes what
// is still queued.
func TestWriteQueue_BatchesAndDrainsOnClose(t *testing.T) {
	var mu sync.Mutex
	var batches [][]int
	q := newWriteQueue("test", QueueOptions{QueueSize: 1000, BatchSize: 10, FlushInterval: time.Hour},
		func(ctx context.Context, rows []int) error {
			mu.Lock()
			defer mu.Unlock()
			batches = append(batches, append([]int(nil), rows...))
			return nil
		})
	for i := 0; i < 25; i++ {
		q.add(i)
	}
	q.close()
	total := 0
	for _, b := range batches {
		if len(b) > 10 {
			t.Errorf("batch of %d rows", len(b))
		}
		total += len(b)
	}
	if total != 25 {
		t.Errorf("wrote %d rows, want 25 (%v)", total, batches)
	}
}

// A failed write is counted, and the writer carries on.
func TestWriteQueue_CountsFailedWrites(t *testing.T) {
	var calls int
	q := newWriteQueue("test", QueueOptions{BatchSize: 2, FlushInterval: time.Hour},
		func(ctx context.Context, rows []int) error {
			calls++
			if calls == 1 {
				return errors.New("connection refused")
			}
			return nil
		})
	for i := 0; i < 4; i++ {
		q.add(i)
	}
	q.close()
	if q.Failed() != 2 || calls != 2 {
		t.Errorf("failed=%d calls=%d", q.Failed(), calls)
	}
}

func TestValuesClause(t *testing.T) {
	if got := valuesClause(2, 3); got != "($1, $2, $3), ($4, $5, $6)" {
		t.Errorf("valuesClause = %s", got)
	}
}

// reporterTestDB connects to PGPROXY_TEST_PG_URL with search_path set to a
// fresh schema, so tables the tests create or miss are their own.
func reporterTestDB(t *testing.T) *sql.DB {
	t.Helper()
	url := os.Getenv("PGPROXY_TEST_PG_URL")
	if url == "" {
		t.Skip("PGPROXY_TEST_PG_URL not set")
	}
	admin, err := sql.Open("pgx", url)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, s := range []string{`DROP SCHEMA IF EXISTS pp_reporter CASCADE`, `CREATE SCHEMA pp_reporter`} {
		if _, execErr := admin.ExecContext(ctx, s); execErr != nil {
			t.Fatal(execErr)
		}
	}
	t.Cleanup(func() {
		_, _ = admin.ExecContext(context.Background(), `DROP SCHEMA IF EXISTS pp_reporter CASCADE`)
		_ = admin.Close()
	})
	db, err := sql.Open("pgx", url+"&search_path=pp_reporter")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// A custom REPORTER_TABLE_NAME is created with every column Report writes,
// also when migrations ran (AutoMigrate), and an older custom table is
// brought up to date. It used to be created by nothing, so every audit
// write failed (item 7).
func TestPostgresReporter_CustomTableIsCreatedAndWritten(t *testing.T) {
	db := reporterTestDB(t)
	ctx := context.Background()
	// A table as the old ensureTable created it: no approved, cache_hit
	// or routed_to.
	if _, err := db.ExecContext(ctx, `CREATE TABLE old_issues (id UUID PRIMARY KEY, timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
		query TEXT NOT NULL, fingerprint VARCHAR(64) NOT NULL, reason TEXT NOT NULL, details TEXT, suggested_fix TEXT,
		severity VARCHAR(20) NOT NULL, client_ip VARCHAR(45), database_name VARCHAR(255), username VARCHAR(255),
		was_blocked BOOLEAN NOT NULL DEFAULT FALSE, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"custom_issues", "old_issues"} {
		rep, err := NewPostgresReporter(ctx, PostgresConfig{DB: db, TableName: table, AutoMigrate: true})
		if err != nil {
			t.Fatalf("%s: %v", table, err)
		}
		if err := rep.Report(ctx, &QueryIssue{Query: "q", Fingerprint: "fp", Reason: "r", Severity: SeverityInfo,
			Approved: true, CacheHit: true, RoutedTo: RoutedToShunt}); err != nil {
			t.Fatal(err)
		}
		_ = rep.Close()
		var approved, cacheHit bool
		var routed string
		//nolint:gosec // test table names are constants
		if err := db.QueryRowContext(ctx, "SELECT approved, cache_hit, routed_to FROM "+table).Scan(&approved, &cacheHit, &routed); err != nil {
			t.Fatalf("%s: %v", table, err)
		}
		if !approved || !cacheHit || routed != "shunt" {
			t.Errorf("%s: approved=%v cache_hit=%v routed_to=%q", table, approved, cacheHit, routed)
		}
	}
	if got := db.Stats().MaxOpenConnections; got != DefaultMaxOpenConns {
		t.Errorf("reporter pool max open = %d, want %d", got, DefaultMaxOpenConns)
	}
}

// With migrations expected to have created query_issues, a missing table
// fails at startup instead of on every write.
func TestPostgresReporter_MissingTableFailsAtStartup(t *testing.T) {
	db := reporterTestDB(t)
	if _, err := NewPostgresReporter(context.Background(), PostgresConfig{DB: db, AutoMigrate: true}); err == nil {
		t.Fatal("a missing query_issues table must fail NewPostgresReporter")
	}
}

// Metrics are queued and written in batches too.
func TestPostgresMetricsReporter_WritesQueuedMetrics(t *testing.T) {
	db := reporterTestDB(t)
	ctx := context.Background()
	rep, err := NewPostgresMetricsReporter(ctx, PostgresMetricsConfig{DB: db, TableName: "metrics"})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 250; i++ {
		if err := rep.ReportMetrics(ctx, &QueryMetrics{Fingerprint: "fp", TotalLatencyMs: i, QueryStatus: QueryStatusSuccess}); err != nil {
			t.Fatal(err)
		}
	}
	_ = rep.Close()
	var n int
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM metrics").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 250 || rep.Dropped() != 0 {
		t.Errorf("rows=%d dropped=%d", n, rep.Dropped())
	}
}
