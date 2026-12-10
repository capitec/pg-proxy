package metadata

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"

	"pgproxy/internal/cache/vstore"
	"pgproxy/internal/config"
)

// pathDB is a fake database. Queries containing a key of rows return those
// rows; every other query returns no rows. While block is non-nil, queries
// wait for it to close. pingErr fails Ping.
type pathDB struct {
	mu      sync.Mutex
	rows    map[string]pathRows
	block   chan struct{}
	pingErr error
	queries atomic.Int32
}

type pathRows struct {
	cols []string
	vals [][]driver.Value
}

type pathDrv struct{ d *pathDB }

func (p pathDrv) Open(string) (driver.Conn, error) { return pathConn(p), nil }

type pathConn struct{ d *pathDB }

func (c pathConn) Prepare(q string) (driver.Stmt, error) { return pathStmt{c.d, q}, nil }
func (c pathConn) Close() error                          { return nil }
func (c pathConn) Begin() (driver.Tx, error)             { return nil, errors.New("no tx") }
func (c pathConn) Ping(context.Context) error {
	c.d.mu.Lock()
	defer c.d.mu.Unlock()
	return c.d.pingErr
}

type pathStmt struct {
	d *pathDB
	q string
}

func (s pathStmt) Close() error                               { return nil }
func (s pathStmt) NumInput() int                              { return -1 }
func (s pathStmt) Exec([]driver.Value) (driver.Result, error) { return driver.RowsAffected(0), nil }
func (s pathStmt) Query([]driver.Value) (driver.Rows, error) {
	s.d.queries.Add(1)
	s.d.mu.Lock()
	block := s.d.block
	rows := s.d.rows
	s.d.mu.Unlock()
	if block != nil {
		<-block
	}
	for k, r := range rows {
		if strings.Contains(s.q, k) {
			return &pathResult{cols: r.cols, vals: r.vals}, nil
		}
	}
	return &pathResult{cols: []string{"a"}}, nil
}

type pathResult struct {
	cols []string
	vals [][]driver.Value
	i    int
}

func (r *pathResult) Columns() []string { return r.cols }
func (r *pathResult) Close() error      { return nil }
func (r *pathResult) Next(dest []driver.Value) error {
	if r.i >= len(r.vals) {
		return io.EOF
	}
	copy(dest, r.vals[r.i])
	r.i++
	return nil
}

var (
	pathSeqMu sync.Mutex
	pathSeq   int
)

func newPathDB(t *testing.T, d *pathDB) *sql.DB {
	t.Helper()
	pathSeqMu.Lock()
	pathSeq++
	name := fmt.Sprintf("metapath%d", pathSeq)
	pathSeqMu.Unlock()
	sql.Register(name, pathDrv{d})
	db, err := sql.Open(name, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// A failed load is returned and not stored. Lookups during the backoff that
// follows fail without loading again; the next lookup after it retries.
func TestCachePool_LoadFailureIsNotCached(t *testing.T) {
	pool := NewCachePool("postgres://u:p@localhost:5432/x", nil)
	pool.backoffMin = 50 * time.Millisecond
	var calls atomic.Int32
	pool.load = func(ctx context.Context, db string) (*Cache, error) {
		if calls.Add(1) == 1 {
			return nil, errors.New("connection refused")
		}
		return fakeCache(), nil
	}
	if _, err := pool.GetCacheForDatabase(context.Background(), "db1"); err == nil || !strings.Contains(err.Error(), "connection refused") {
		t.Fatalf("err = %v", err)
	}
	if got := pool.GetCachedDatabases(); len(got) != 0 {
		t.Fatalf("failed load stored: %v", got)
	}
	if _, err := pool.GetCacheForDatabase(context.Background(), "db1"); err == nil || !strings.Contains(err.Error(), "connection refused") {
		t.Fatalf("lookup during backoff: err = %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("loads during backoff = %d, want 1", calls.Load())
	}
	time.Sleep(60 * time.Millisecond)
	if _, err := pool.GetCacheForDatabase(context.Background(), "db1"); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if calls.Load() != 2 {
		t.Errorf("loads = %d, want 2", calls.Load())
	}
}

// Evicting a database closes its connection pool, after a delay: analyses
// that started before the eviction still hold the cache and use its pool.
func TestCachePool_EvictionClosesConnection(t *testing.T) {
	pool := NewCachePool("postgres://u:p@localhost:5432/x", &PoolOptions{MaxDatabases: 1})
	pool.retireAfter = 100 * time.Millisecond
	pool.load = func(ctx context.Context, db string) (*Cache, error) { return fakeCache(), nil }
	ctx := context.Background()
	if _, err := pool.GetCacheForDatabase(ctx, "a"); err != nil {
		t.Fatal(err)
	}
	conn := newPathDB(t, &pathDB{})
	pool.mu.Lock()
	pool.connections["a"] = conn
	pool.mu.Unlock()

	if _, err := pool.GetCacheForDatabase(ctx, "b"); err != nil {
		t.Fatal(err)
	}
	pool.mu.RLock()
	_, kept := pool.connections["a"]
	pool.mu.RUnlock()
	if kept {
		t.Error("evicted database kept its connection")
	}
	if err := conn.PingContext(ctx); err != nil {
		t.Errorf("evicted pool closed under analyses still using it: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for conn.PingContext(ctx) == nil {
		if time.Now().After(deadline) {
			t.Fatal("evicted connection pool was not closed")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// A synchronous refresh that outlasts the caller serves the stale cache
// instead of failing or blocking the lookup.
func TestCachePool_StaleRefreshTimeoutServesStale(t *testing.T) {
	d := &pathDB{}
	c, err := NewCacheWithOptions(context.Background(), newPathDB(t, d), nil)
	if err != nil {
		t.Fatal(err)
	}
	pool := NewCachePool("postgres://u@h/db", &PoolOptions{CacheTTL: time.Millisecond})
	pool.caches["db"] = c
	time.Sleep(5 * time.Millisecond)

	release := make(chan struct{})
	d.mu.Lock()
	d.block = release
	d.mu.Unlock()
	defer close(release)

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	got, err := pool.GetCacheForDatabase(ctx, "db")
	if err != nil || got != c {
		t.Fatalf("got=%p err=%v, want the stale cache", got, err)
	}
	if time.Since(start) > time.Second {
		t.Errorf("lookup waited %v for the refresh", time.Since(start))
	}
}

// Past 80% of the TTL the cache is served at once and refreshed in the
// background.
func TestCachePool_BackgroundRefresh(t *testing.T) {
	d := &pathDB{}
	c, err := NewCacheWithOptions(context.Background(), newPathDB(t, d), nil)
	if err != nil {
		t.Fatal(err)
	}
	ttl := 100 * time.Millisecond
	pool := NewCachePool("postgres://u@h/db", &PoolOptions{CacheTTL: ttl})
	pool.caches["db"] = c
	c.mu.Lock()
	c.loadedAt = time.Now().Add(-90 * time.Millisecond)
	before := c.loadedAt
	c.mu.Unlock()
	loadsBefore := d.queries.Load()

	if got, err := pool.GetCacheForDatabase(context.Background(), "db"); err != nil || got != c {
		t.Fatalf("got=%p err=%v", got, err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		c.mu.RLock()
		refreshed := c.loadedAt.After(before)
		c.mu.RUnlock()
		if refreshed && !c.refreshing.Load() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("background refresh did not run")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if d.queries.Load() == loadsBefore {
		t.Error("background refresh did not query the database")
	}
}

// loadCache reuses a live connection, loads the metadata from it and wires
// the Valkey store.
func TestCachePool_LoadCacheUsesConnectionAndValkey(t *testing.T) {
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer func() { _ = client.Close() }()
	store := vstore.New(client, vstore.Options{Prefix: "test:"})

	d := &pathDB{rows: map[string]pathRows{"FROM pg_stats": {
		cols: []string{"schemaname", "tablename", "attname", "null_frac", "n_distinct"},
		vals: [][]driver.Value{{"public", "users", "email", 0.25, float64(-1)}},
	}}}
	pool := NewCachePool("postgres://u:p@localhost:5432/x", &PoolOptions{ValkeyStore: store, CacheTTL: time.Hour})
	pool.connections["appdb"] = newPathDB(t, d)

	c, err := pool.GetCacheForDatabase(context.Background(), "appdb")
	if err != nil {
		t.Fatal(err)
	}
	cs := c.GetColumnStats("public.users.email")
	if cs == nil || cs.NullFraction != 0.25 {
		t.Errorf("column stats = %+v", cs)
	}
	if !mr.Exists("test:agent-metadata:appdb") {
		t.Errorf("metadata not saved under the store prefix: %v", mr.Keys())
	}
}

// A dead connection is dropped and a new one opened; when that fails the
// error names the database and nothing is cached.
func TestCachePool_DeadConnectionIsReplaced(t *testing.T) {
	d := &pathDB{pingErr: errors.New("broken pipe")}
	dead := newPathDB(t, d)
	pool := NewCachePool("postgres://u:p@127.0.0.1:1/x?connect_timeout=1", nil)
	pool.retireAfter = time.Millisecond
	pool.connections["appdb"] = dead

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := pool.GetCacheForDatabase(ctx, "appdb")
	if err == nil || !strings.Contains(err.Error(), "appdb") {
		t.Fatalf("err = %v", err)
	}
	pool.mu.RLock()
	_, kept := pool.connections["appdb"]
	pool.mu.RUnlock()
	if kept {
		t.Error("dead connection kept")
	}
	deadline := time.Now().Add(2 * time.Second)
	for err := dead.PingContext(ctx); err == nil || !strings.Contains(err.Error(), "closed"); err = dead.PingContext(ctx) {
		if time.Now().After(deadline) {
			t.Fatal("dead connection pool not closed")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestCachePool_OpenMetadataDBRejectsBadURLUnderIAM(t *testing.T) {
	pool := NewCachePool("postgres://u@h/x", &PoolOptions{Config: &config.Config{PostgreSQLIAMAuth: true, PostgreSQLIAMUsername: "iam"}})
	if _, err := pool.openMetadataDB(context.Background(), "postgres://h/%zz"); err == nil {
		t.Error("invalid URL accepted")
	}
}

// The Redshift cache takes its Valkey store and database name from options
// and persists what it loaded.
func TestNewRedshiftCache_WithValkeyStore(t *testing.T) {
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer func() { _ = client.Close() }()
	store := vstore.New(client, vstore.Options{Prefix: "rs:"})

	c, err := NewRedshiftCache(context.Background(), newPathDB(t, &pathDB{}), &RedshiftCacheOptions{ValkeyStore: store, DBName: "dev", CacheTTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if c.valkeyStore != store || c.valkeyClient != client || c.dbName != "dev" || c.cacheTTL != time.Hour {
		t.Errorf("options not applied: %+v", c)
	}
	if len(mr.Keys()) == 0 || !strings.HasPrefix(mr.Keys()[0], "rs:") {
		t.Errorf("metadata not saved under the store prefix: %v", mr.Keys())
	}
}
