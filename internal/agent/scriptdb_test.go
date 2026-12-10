package agent

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
)

// scriptDB is a fake database whose answers are chosen per statement. Every
// statement is recorded. A statement containing a key of fail returns that
// error; a query otherwise returns the rows of the first key of rows it
// contains (one text column), or no rows.
type scriptDB struct {
	mu      sync.Mutex
	queries []string
	fail    map[string]error
	rows    map[string][]string
	opened  int // connections opened
	closed  int // connections closed
}

func (d *scriptDB) record(q string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.queries = append(d.queries, q)
	for k, err := range d.fail {
		if strings.Contains(q, k) {
			return err
		}
	}
	return nil
}

func (d *scriptDB) all() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return strings.Join(d.queries, "\n")
}

type scriptDrv struct{ d *scriptDB }

func (s scriptDrv) Open(string) (driver.Conn, error) {
	s.d.mu.Lock()
	s.d.opened++
	s.d.mu.Unlock()
	return scriptConn(s), nil
}

type scriptConn struct{ d *scriptDB }

func (c scriptConn) Prepare(q string) (driver.Stmt, error) { return scriptStmt{c.d, q}, nil }
func (c scriptConn) Close() error {
	c.d.mu.Lock()
	c.d.closed++
	c.d.mu.Unlock()
	return nil
}
func (c scriptConn) Begin() (driver.Tx, error) { return scriptTx{}, nil }
func (c scriptConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	return scriptTx{}, nil
}

type scriptTx struct{}

func (scriptTx) Commit() error   { return nil }
func (scriptTx) Rollback() error { return nil }

type scriptStmt struct {
	d *scriptDB
	q string
}

func (s scriptStmt) Close() error  { return nil }
func (s scriptStmt) NumInput() int { return -1 }
func (s scriptStmt) Exec([]driver.Value) (driver.Result, error) {
	if err := s.d.record(s.q); err != nil {
		return nil, err
	}
	return driver.RowsAffected(0), nil
}

func (s scriptStmt) Query([]driver.Value) (driver.Rows, error) {
	if err := s.d.record(s.q); err != nil {
		return nil, err
	}
	for k, vals := range s.d.rows {
		if strings.Contains(s.q, k) {
			return &textRows{vals: vals}, nil
		}
	}
	return &textRows{}, nil
}

type textRows struct {
	vals []string
	i    int
}

func (r *textRows) Columns() []string { return []string{"line"} }
func (r *textRows) Close() error      { return nil }
func (r *textRows) Next(dest []driver.Value) error {
	if r.i >= len(r.vals) {
		return io.EOF
	}
	dest[0] = r.vals[r.i]
	r.i++
	return nil
}

var (
	scriptSeqMu sync.Mutex
	scriptSeq   int
)

func newScriptDB(t *testing.T, d *scriptDB) *sql.DB {
	t.Helper()
	scriptSeqMu.Lock()
	scriptSeq++
	name := fmt.Sprintf("agentscript%d", scriptSeq)
	scriptSeqMu.Unlock()
	sql.Register(name, scriptDrv{d})
	db, err := sql.Open(name, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}
