package metadata

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"pgproxy/internal/config"
)

func fakeCache() *Cache {
	return &Cache{Tables: map[string]*Table{}, Indexes: map[string][]*Index{}}
}

// A burst of connections to a database whose metadata is not cached used to
// run one load each (serialised behind the pool-wide write lock).
func TestCachePool_ConcurrentLoadsForOneDatabaseRunOnce(t *testing.T) {
	pool := NewCachePool("postgres://u:p@localhost:5432/x", nil)
	var loads atomic.Int32
	pool.load = func(ctx context.Context, db string) (*Cache, error) {
		loads.Add(1)
		time.Sleep(100 * time.Millisecond)
		return fakeCache(), nil
	}
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := pool.GetCacheForDatabase(context.Background(), "db1"); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if n := loads.Load(); n != 1 {
		t.Fatalf("metadata loaded %d times, want 1", n)
	}
}

// The pool-wide lock was held for the whole load, so one slow or unreachable
// database stalled metadata lookups for every other database.
func TestCachePool_SlowLoadDoesNotBlockOtherDatabases(t *testing.T) {
	pool := NewCachePool("postgres://u:p@localhost:5432/x", nil)
	release := make(chan struct{})
	pool.load = func(ctx context.Context, db string) (*Cache, error) {
		if db == "slow" {
			<-release
		}
		return fakeCache(), nil
	}
	defer close(release)
	go func() { _, _ = pool.GetCacheForDatabase(context.Background(), "slow") }()
	time.Sleep(20 * time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := pool.GetCacheForDatabase(ctx, "fast"); err != nil {
		t.Fatalf("lookup for another database blocked behind a slow load: %v", err)
	}

	// A caller that gives up gets its own context error, and the shared load
	// is not cancelled for the others.
	short, cancelShort := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancelShort()
	if _, err := pool.GetCacheForDatabase(short, "slow"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected the caller's deadline, got %v", err)
	}
}

func TestCachePool_EvictsLeastRecentlyUsedDatabase(t *testing.T) {
	pool := NewCachePool("postgres://u:p@localhost:5432/x", &PoolOptions{MaxDatabases: 2})
	pool.load = func(ctx context.Context, db string) (*Cache, error) { return fakeCache(), nil }
	ctx := context.Background()
	for _, db := range []string{"a", "b"} {
		if _, err := pool.GetCacheForDatabase(ctx, db); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Millisecond)
	}
	_, _ = pool.GetCacheForDatabase(ctx, "a") // a is now more recent than b
	time.Sleep(2 * time.Millisecond)
	if _, err := pool.GetCacheForDatabase(ctx, "c"); err != nil {
		t.Fatal(err)
	}
	got := pool.GetCachedDatabases()
	if len(got) != 2 {
		t.Fatalf("cached %v, want 2 databases", got)
	}
	joined := "," + strings.Join(got, ",") + ","
	if strings.Contains(joined, ",b,") || !strings.Contains(joined, ",a,") || !strings.Contains(joined, ",c,") {
		t.Fatalf("cached %v, want a and c (b least recently used)", got)
	}
}

// Under IAM the token was generated once and written into the DSN, so it
// expired 15 minutes later for every new physical connection. The pool must
// generate it per connection: opening succeeds even when a token cannot be
// made yet, and the failure surfaces at connect time.
func TestCachePool_IAMTokenGeneratedPerConnection(t *testing.T) {
	cfg := &config.Config{PostgreSQLIAMAuth: true, PostgreSQLIAMUsername: "iam_user"} // no region: token generation fails
	pool := NewCachePool("postgres://base:pw@127.0.0.1:1/x", &PoolOptions{Config: cfg})
	db, err := pool.openMetadataDB(context.Background(), "postgres://base:pw@127.0.0.1:1/db1")
	if err != nil {
		t.Fatalf("open with IAM must not generate a token up front: %v", err)
	}
	defer func() { _ = db.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err = db.PingContext(ctx)
	if err == nil || !strings.Contains(err.Error(), "IAM") {
		t.Fatalf("expected the per-connection IAM token step to run on connect, got %v", err)
	}
}
