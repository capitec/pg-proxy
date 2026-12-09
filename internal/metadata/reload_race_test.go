package metadata

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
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

// Regression (CODE-REVIEW Part 2): GetCacheForDatabase fast path reads cache.Tables (len) without cache.mu
// while concurrent synchronous TTL refreshes (no single-flight) rewrite it.
func TestRacePoolFastPathVsRefresh(t *testing.T) {
	ctx := context.Background()
	c, err := NewCacheWithOptions(ctx, fakeDB(), nil)
	if err != nil {
		t.Fatal(err)
	}
	p := NewCachePool("postgres://u@h/db", nil)
	p.cacheTTL = time.Nanosecond // every call sees a stale cache
	p.caches["db"] = c
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				_, _ = p.GetCacheForDatabase(ctx, "db")
			}
		}()
	}
	wg.Wait()
}

// Regression (CODE-REVIEW Part 2): Refresh -> saveToValkey marshals c.Tables/Indexes/... without
// c.mu while a concurrent Refresh (sync TTL path or background) rewrites them.
func TestRaceSaveToValkeyVsReload(t *testing.T) {
	ctx := context.Background()
	mr := miniredis.RunT(t)
	rc := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	c, err := NewCacheWithOptions(ctx, fakeDB(), &CacheOptions{ValkeyClient: rc, DatabaseName: "db", CacheTTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				_ = c.Refresh(ctx)
			}
		}()
	}
	wg.Wait()
}
