package reporter

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestStorableLLMText(t *testing.T) {
	d, f := StorableLLMText("Filter (email = 'alice@example.com') on 1M rows", "SELECT id FROM u WHERE email = 'alice@example.com'", false)
	if strings.Contains(d, "alice") || strings.Contains(f, "alice") {
		t.Errorf("literal kept: details=%q fix=%q", d, f)
	}
	if !strings.Contains(f, "$1") {
		t.Errorf("fix not normalized: %q", f)
	}
	d, f = StorableLLMText("x 'a'", "y 'b'", true)
	if d != "x 'a'" || f != "y 'b'" {
		t.Errorf("STORE_RAW_QUERY=true changed the text: %q %q", d, f)
	}
}

func captureSlog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return &buf
}

func TestWarnSharedReporterDB(t *testing.T) {
	backend := "postgres://app:pw@db.internal:5432/prod"
	cases := []struct {
		name     string
		reporter string
		set      bool
		warn     bool
	}{
		{"unset", backend, false, true},
		{"same url", backend, true, true},
		{"same role, other password encoding", "postgres://app:other@DB.internal:5432/prod?sslmode=require", true, true},
		{"separate role", "postgres://audit_writer:pw@db.internal:5432/prod", true, false},
		{"separate database", "postgres://app:pw@audit.internal:5432/audit", true, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			logs := captureSlog(t)
			WarnSharedReporterDB(c.reporter, backend, c.set)
			got := strings.Contains(logs.String(), "INSERT only")
			if got != c.warn {
				t.Errorf("warned=%v, want %v: %s", got, c.warn, logs.String())
			}
			if strings.Contains(logs.String(), "pw") {
				t.Errorf("warning logged a password: %s", logs.String())
			}
		})
	}
}

// ---- retention, against a fake driver ----

type retDB struct {
	mu       sync.Mutex
	queries  []string
	args     [][]driver.Value
	affected []int64
}

type retDrv struct{ db *retDB }

func (d retDrv) Open(string) (driver.Conn, error) { return retConn(d), nil }

type retConn struct{ db *retDB }

func (c retConn) Prepare(q string) (driver.Stmt, error) { return retStmt{c.db, q}, nil }
func (c retConn) Close() error                          { return nil }
func (c retConn) Begin() (driver.Tx, error)             { return nil, errors.New("no tx") }

type retStmt struct {
	db *retDB
	q  string
}

func (s retStmt) Close() error  { return nil }
func (s retStmt) NumInput() int { return -1 }
func (s retStmt) Exec(args []driver.Value) (driver.Result, error) {
	s.db.mu.Lock()
	defer s.db.mu.Unlock()
	s.db.queries = append(s.db.queries, s.q)
	s.db.args = append(s.db.args, args)
	var n int64
	if len(s.db.affected) > 0 {
		n, s.db.affected = s.db.affected[0], s.db.affected[1:]
	}
	return driver.RowsAffected(n), nil
}
func (s retStmt) Query([]driver.Value) (driver.Rows, error) { return nil, errors.New("no query") }

var retSeq struct {
	sync.Mutex
	n int
}

func openRetDB(t *testing.T, affected ...int64) (*sql.DB, *retDB) {
	retSeq.Lock()
	retSeq.n++
	name := "retfake" + strings.Repeat("x", retSeq.n)
	retSeq.Unlock()
	rec := &retDB{affected: affected}
	sql.Register(name, retDrv{rec})
	db, err := sql.Open(name, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db, rec
}

func TestDeleteOlderThan_BatchesUntilDone(t *testing.T) {
	db, rec := openRetDB(t, retentionBatch, retentionBatch, 7)
	n, err := DeleteOlderThan(context.Background(), db, "query_issues", 30)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2*retentionBatch+7 {
		t.Errorf("deleted %d", n)
	}
	if len(rec.queries) != 3 {
		t.Fatalf("ran %d deletes, want 3", len(rec.queries))
	}
	q := rec.queries[0]
	if !strings.Contains(q, `DELETE FROM "query_issues"`) || !strings.Contains(q, "make_interval(days => $1)") {
		t.Errorf("unexpected delete: %s", q)
	}
	if rec.args[0][0] != int64(30) {
		t.Errorf("days arg = %v", rec.args[0][0])
	}
}

func TestStartRetention_DisabledByDefaultAndRunsWhenSet(t *testing.T) {
	db, rec := openRetDB(t)
	StartRetention(context.Background(), db, []string{"query_issues"}, 0, time.Millisecond)
	time.Sleep(20 * time.Millisecond)
	rec.mu.Lock()
	if len(rec.queries) != 0 {
		t.Errorf("retention ran with days=0: %v", rec.queries)
	}
	rec.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	StartRetention(ctx, db, []string{"query_issues", "query_metrics"}, 7, time.Hour)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		rec.mu.Lock()
		n := len(rec.queries)
		rec.mu.Unlock()
		if n >= 2 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Error("retention did not run on start for both tables")
}
