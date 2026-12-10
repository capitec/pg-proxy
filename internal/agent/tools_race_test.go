package agent

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"sync"
	"testing"

	"pgproxy/internal/metadata"
)

type fakeDrv struct{}

func (fakeDrv) Open(string) (driver.Conn, error) { return fakeConn{}, nil }

type fakeConn struct{}

func (fakeConn) Prepare(q string) (driver.Stmt, error) { return fakeStmt{}, nil }
func (fakeConn) Close() error                          { return nil }
func (fakeConn) Begin() (driver.Tx, error)             { return nil, errors.New("no tx") }

type fakeStmt struct{}

func (fakeStmt) Close() error                               { return nil }
func (fakeStmt) NumInput() int                              { return -1 }
func (fakeStmt) Exec([]driver.Value) (driver.Result, error) { return driver.RowsAffected(0), nil }
func (fakeStmt) Query([]driver.Value) (driver.Rows, error)  { return fakeRows{}, nil }

type fakeRows struct{}

func (fakeRows) Columns() []string         { return []string{"a"} }
func (fakeRows) Close() error              { return nil }
func (fakeRows) Next([]driver.Value) error { return io.EOF }

var fakeOnce sync.Once

func fakeDB() *sql.DB {
	fakeOnce.Do(func() { sql.Register("racefake", fakeDrv{}) })
	db, _ := sql.Open("racefake", "")
	return db
}

// Regression: tools iterate cache.Indexes / TableStats / ColumnStats maps
// without the cache lock while Reload swaps/populates them under c.mu.
func TestRaceToolsVsReload(t *testing.T) {
	ctx := context.Background()
	db := fakeDB()
	c, err := metadata.NewCacheWithOptions(ctx, db, nil)
	if err != nil {
		t.Fatal(err)
	}
	tools, _ := NewPostgreSQLTools(db, c)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			_ = c.Reload(ctx)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			_, _ = tools.getIndexes(context.Background(), "")
			_, _ = tools.getTableStats(context.Background(), "")
			_, _ = tools.getColumnStats(context.Background(), "public.t", "")
		}
	}()
	wg.Wait()
}
