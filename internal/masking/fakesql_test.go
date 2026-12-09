package masking

import (
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
)

// fakeResult is what a fakeHandler returns for one query.
type fakeResult struct {
	cols []string
	rows [][]driver.Value
	err  error
}

// fakeHandler answers a query sent to the fake database.
type fakeHandler func(query string, args []driver.Value) fakeResult

// fakeSQL records every query and answers it with handler.
type fakeSQL struct {
	mu      sync.Mutex
	queries []string
	handler fakeHandler
}

func (f *fakeSQL) record(q string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.queries = append(f.queries, q)
}

func (f *fakeSQL) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string{}, f.queries...)
}

type fakeSQLDriver struct{ f *fakeSQL }

func (d fakeSQLDriver) Open(string) (driver.Conn, error) { return fakeSQLConn(d), nil }

type fakeSQLConn struct{ f *fakeSQL }

func (c fakeSQLConn) Prepare(q string) (driver.Stmt, error) { return fakeSQLStmt{f: c.f, q: q}, nil }
func (c fakeSQLConn) Close() error                          { return nil }
func (c fakeSQLConn) Begin() (driver.Tx, error)             { return nil, errors.New("no transactions") }

type fakeSQLStmt struct {
	f *fakeSQL
	q string
}

func (s fakeSQLStmt) Close() error  { return nil }
func (s fakeSQLStmt) NumInput() int { return -1 }
func (s fakeSQLStmt) Exec([]driver.Value) (driver.Result, error) {
	s.f.record(s.q)
	return driver.RowsAffected(0), nil
}

func (s fakeSQLStmt) Query(args []driver.Value) (driver.Rows, error) {
	s.f.record(s.q)
	res := s.f.handler(s.q, args)
	if res.err != nil {
		return nil, res.err
	}
	return &fakeSQLRows{cols: res.cols, rows: res.rows}, nil
}

type fakeSQLRows struct {
	cols []string
	rows [][]driver.Value
	i    int
}

func (r *fakeSQLRows) Columns() []string { return r.cols }
func (r *fakeSQLRows) Close() error      { return nil }
func (r *fakeSQLRows) Next(dest []driver.Value) error {
	if r.i >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.i])
	r.i++
	return nil
}

var (
	fakeSQLSeqMu sync.Mutex
	fakeSQLSeq   int
)

// newFakeSQL opens a database whose queries are answered by handler.
func newFakeSQL(t *testing.T, handler fakeHandler) (*sql.DB, *fakeSQL) {
	t.Helper()
	fakeSQLSeqMu.Lock()
	fakeSQLSeq++
	name := fmt.Sprintf("maskingfake%d", fakeSQLSeq)
	fakeSQLSeqMu.Unlock()
	f := &fakeSQL{handler: handler}
	sql.Register(name, fakeSQLDriver{f})
	db, err := sql.Open(name, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db, f
}

// catalogHandler answers information_schema.columns lookups from tables,
// keyed "schema.table", and fails every other query. Lookups that select
// data_type get a second column with the type "text".
func catalogHandler(tables map[string][]string) fakeHandler {
	return func(q string, args []driver.Value) fakeResult {
		if !strings.Contains(q, "information_schema.columns") || len(args) != 2 {
			return fakeResult{err: fmt.Errorf("unexpected query %q", q)}
		}
		withType := strings.Contains(q, "data_type")
		names := []string{"column_name"}
		if withType {
			names = append(names, "data_type")
		}
		var rows [][]driver.Value
		for _, c := range tables[fmt.Sprint(args[0])+"."+fmt.Sprint(args[1])] {
			row := []driver.Value{c}
			if withType {
				row = append(row, "text")
			}
			rows = append(rows, row)
		}
		return fakeResult{cols: names, rows: rows}
	}
}
