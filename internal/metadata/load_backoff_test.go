package metadata

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

// Consecutive failures double the backoff up to its cap, and a success
// clears it.
func TestCachePool_LoadBackoffGrowsAndResets(t *testing.T) {
	pool := NewCachePool("postgres://u:p@localhost:5432/x", nil)
	pool.backoffMin, pool.backoffMax = time.Second, 3*time.Second
	for _, want := range []time.Duration{time.Second, 2 * time.Second, 3 * time.Second, 3 * time.Second} {
		pool.loadFailed("db1", errors.New("timeout"))
		if got := pool.failures["db1"].backoff; got != want {
			t.Errorf("backoff = %s, want %s", got, want)
		}
	}
	pool.store("db1", fakeCache())
	if _, ok := pool.failures["db1"]; ok {
		t.Error("a successful load must clear the backoff")
	}
}

// A failed load retires the connection pool it opened, so databases whose
// metadata never loads do not keep one each.
func TestCachePool_FailedLoadReleasesConnection(t *testing.T) {
	pool := NewCachePool("postgres://u:p@localhost:5432/x", nil)
	pool.retireAfter = time.Millisecond
	conn := newPathDB(t, &pathDB{})
	pool.load = func(ctx context.Context, db string) (*Cache, error) {
		pool.mu.Lock()
		pool.connections[db] = conn
		pool.mu.Unlock()
		return nil, errors.New("canceling statement due to statement timeout")
	}
	if _, err := pool.GetCacheForDatabase(context.Background(), "big"); err == nil {
		t.Fatal("load error not returned")
	}
	pool.mu.RLock()
	_, kept := pool.connections["big"]
	pool.mu.RUnlock()
	if kept {
		t.Error("failed database kept its connection")
	}
	deadline := time.Now().Add(2 * time.Second)
	for conn.PingContext(context.Background()) == nil {
		if time.Now().After(deadline) {
			t.Fatal("connection of a failed load was not closed")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// Close does not wait for the retire delay.
func TestCachePool_CloseClosesRetiringPools(t *testing.T) {
	pool := NewCachePool("postgres://u:p@localhost:5432/x", nil)
	conn := newPathDB(t, &pathDB{})
	pool.mu.Lock()
	pool.retireLocked(conn)
	pool.mu.Unlock()
	_ = pool.Close()
	if conn.PingContext(context.Background()) == nil {
		t.Error("retiring pool left open after Close")
	}
}

// Table sizes are read by OID: a mixed-case table name used to fail the
// unquoted regclass cast, silently leaving every size at zero (item 5).
func TestLoadTableStats_SizesWithMixedCaseNames(t *testing.T) {
	url := os.Getenv("PGPROXY_TEST_PG_URL")
	if url == "" {
		t.Skip("PGPROXY_TEST_PG_URL not set")
	}
	db, err := sql.Open("pgx", url)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	ctx := context.Background()
	for _, s := range []string{
		`DROP TABLE IF EXISTS public."PP_MixedCase", public.pp_sized`,
		`CREATE TABLE public."PP_MixedCase" (id int)`,
		`CREATE TABLE public.pp_sized AS SELECT g AS id FROM generate_series(1, 10000) g`,
		`CREATE INDEX ON public.pp_sized (id)`,
	} {
		if _, err := db.ExecContext(ctx, s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	defer func() {
		_, _ = db.ExecContext(context.Background(), `DROP TABLE IF EXISTS public."PP_MixedCase", public.pp_sized`)
	}()

	c := &Cache{db: db}
	if err := c.loadTableStats(ctx); err != nil {
		t.Fatal(err)
	}
	st := c.TableStats["public.pp_sized"]
	if st == nil || st.TotalBytes == 0 || st.IndexBytes == 0 {
		t.Errorf("pp_sized stats = %+v, want non-zero sizes", st)
	}
	if c.TableStats["public.PP_MixedCase"] == nil {
		t.Error("mixed-case table missing")
	}
}
