package reporter

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"
)

// tableDB answers retention deletes per table: "broken" fails, "nocount"
// cannot report affected rows, anything else deletes 3 rows on the first
// run and none afterwards.
type tableDB struct {
	mu   sync.Mutex
	runs map[string]int
}

func (d *tableDB) count(table string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.runs[table]
}

type tableDrv struct{ d *tableDB }

func (t tableDrv) Open(string) (driver.Conn, error) { return tableConn(t), nil }

type tableConn struct{ d *tableDB }

func (c tableConn) Prepare(q string) (driver.Stmt, error) { return tableStmt{c.d, q}, nil }
func (c tableConn) Close() error                          { return nil }
func (c tableConn) Begin() (driver.Tx, error)             { return nil, errors.New("no tx") }

type tableStmt struct {
	d *tableDB
	q string
}

type noCountResult struct{}

func (noCountResult) LastInsertId() (int64, error) { return 0, nil }
func (noCountResult) RowsAffected() (int64, error) { return 0, errors.New("rows affected unknown") }

func (s tableStmt) Close() error  { return nil }
func (s tableStmt) NumInput() int { return -1 }
func (s tableStmt) Exec([]driver.Value) (driver.Result, error) {
	table := s.q[strings.Index(s.q, `"`)+1:]
	table = table[:strings.Index(table, `"`)]
	s.d.mu.Lock()
	s.d.runs[table]++
	run := s.d.runs[table]
	s.d.mu.Unlock()
	switch table {
	case "broken":
		return nil, errors.New("permission denied for table broken")
	case "nocount":
		return noCountResult{}, nil
	}
	if run == 1 {
		return driver.RowsAffected(3), nil
	}
	return driver.RowsAffected(0), nil
}

func (s tableStmt) Query([]driver.Value) (driver.Rows, error) { return nil, errors.New("no query") }

var tableSeq struct {
	sync.Mutex
	n int
}

func openTableDB(t *testing.T) (*sql.DB, *tableDB) {
	t.Helper()
	tableSeq.Lock()
	tableSeq.n++
	name := fmt.Sprintf("reportertable%d", tableSeq.n)
	tableSeq.Unlock()
	d := &tableDB{runs: map[string]int{}}
	sql.Register(name, tableDrv{d})
	db, err := sql.Open(name, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db, d
}

// lockedBuffer is a log sink safe to read while the retention goroutine
// writes to it.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func captureLogs(t *testing.T) *lockedBuffer {
	t.Helper()
	buf := &lockedBuffer{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return buf
}

func TestDeleteOlderThan_Errors(t *testing.T) {
	db, _ := openTableDB(t)
	if _, err := DeleteOlderThan(context.Background(), db, "broken", 30); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Errorf("exec failure: %v", err)
	}
	if _, err := DeleteOlderThan(context.Background(), db, "nocount", 30); err == nil || !strings.Contains(err.Error(), "rows affected") {
		t.Errorf("rows affected failure: %v", err)
	}
}

// A failing table does not stop retention for the others, and the deletes
// repeat every interval until the context ends.
func TestStartRetention_RunsEveryIntervalAndSurvivesFailures(t *testing.T) {
	logs := captureLogs(t)
	db, d := openTableDB(t)
	ctx, cancel := context.WithCancel(context.Background())
	StartRetention(ctx, db, []string{"broken", "query_issues"}, 30, 10*time.Millisecond)

	deadline := time.Now().Add(2 * time.Second)
	for d.count("query_issues") < 3 {
		if time.Now().After(deadline) {
			cancel()
			t.Fatalf("retention ran %d times, want at least 3", d.count("query_issues"))
		}
		time.Sleep(5 * time.Millisecond)
	}
	if d.count("broken") < 3 {
		t.Errorf("failing table retried %d times", d.count("broken"))
	}
	cancel()
	time.Sleep(30 * time.Millisecond)
	stopped := d.count("query_issues")
	time.Sleep(50 * time.Millisecond)
	if d.count("query_issues") != stopped {
		t.Error("retention kept running after the context ended")
	}

	l := logs.String()
	if !strings.Contains(l, "reporter retention delete failed") || !strings.Contains(l, "reporter retention deleted old rows") {
		t.Errorf("missing retention logs: %s", l)
	}
}

func TestSameDatabaseAndRole_UnparseableIsDifferent(t *testing.T) {
	if sameDatabaseAndRole("postgres://u@h/db\x7f", "postgres://u@h/db") {
		t.Error("unparseable URL compared equal")
	}
}
