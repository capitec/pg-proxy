package metadata

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func TestReplaceDatabaseInURL(t *testing.T) {
	tests := []struct {
		name    string
		url     string
		newDB   string
		want    string
		wantErr bool
	}{
		{
			name:  "basic replacement",
			url:   "postgres://user:pass@localhost:5432/olddb",
			newDB: "newdb",
			want:  "postgres://user:pass@localhost:5432/newdb",
		},
		{
			name:  "with query params",
			url:   "postgres://user:pass@localhost:5432/olddb?sslmode=disable",
			newDB: "newdb",
			want:  "postgres://user:pass@localhost:5432/newdb?sslmode=disable",
		},
		{
			name:  "add database when missing",
			url:   "postgres://user:pass@localhost:5432",
			newDB: "newdb",
			want:  "postgres://user:pass@localhost:5432/newdb",
		},
		{
			name:  "add database with query params",
			url:   "postgres://user:pass@localhost:5432?sslmode=disable",
			newDB: "newdb",
			want:  "postgres://user:pass@localhost:5432/newdb?sslmode=disable",
		},
		{
			name:  "postgresql prefix",
			url:   "postgresql://user:pass@localhost:5432/olddb",
			newDB: "newdb",
			want:  "postgresql://user:pass@localhost:5432/newdb",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := replaceDatabaseInURL(tt.url, tt.newDB)
			if (err != nil) != tt.wantErr {
				t.Errorf("replaceDatabaseInURL() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !tt.wantErr && got != tt.want {
				t.Errorf("replaceDatabaseInURL() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestCachePool_MultipleDatabase(t *testing.T) {
	// Setup miniredis for Valkey caching
	mr := miniredis.RunT(t)
	defer mr.Close()

	client := redis.NewClient(&redis.Options{
		Addr: mr.Addr(),
	})
	defer func() { _ = client.Close() }()

	// Create pool with Valkey support
	// Note: This test would need real PostgreSQL to fully test
	// For now, we verify the pool structure works correctly
	pool := NewCachePool("postgres://user:pass@localhost:5432/defaultdb", &PoolOptions{
		ValkeyClient: client,
		CacheTTL:     time.Hour,
	})
	defer func() { _ = pool.Close() }()

	// Verify pool is initialized
	if pool == nil {
		t.Fatal("expected pool to be created")
	}

	// Verify no caches exist yet (lazy loading)
	databases := pool.GetCachedDatabases()
	if len(databases) != 0 {
		t.Errorf("expected 0 cached databases initially, got %d", len(databases))
	}

	// Test URL replacement logic
	url1, err := replaceDatabaseInURL("postgres://user:pass@localhost:5432/olddb", "db1")
	if err != nil {
		t.Fatalf("replaceDatabaseInURL() error = %v", err)
	}
	if url1 != "postgres://user:pass@localhost:5432/db1" {
		t.Errorf("replaceDatabaseInURL() = %q, want postgres://user:pass@localhost:5432/db1", url1)
	}

	url2, err := replaceDatabaseInURL("postgres://user:pass@localhost:5432/olddb", "db2")
	if err != nil {
		t.Fatalf("replaceDatabaseInURL() error = %v", err)
	}
	if url2 != "postgres://user:pass@localhost:5432/db2" {
		t.Errorf("replaceDatabaseInURL() = %q, want postgres://user:pass@localhost:5432/db2", url2)
	}

	// Verify URLs are different
	if url1 == url2 {
		t.Error("expected different URLs for different databases")
	}
}

func TestCachePool_InvalidateDatabase(t *testing.T) {
	mr := miniredis.RunT(t)
	defer mr.Close()

	client := redis.NewClient(&redis.Options{
		Addr: mr.Addr(),
	})
	defer func() { _ = client.Close() }()

	pool := NewCachePool("postgres://user:pass@localhost:5432/db", &PoolOptions{
		ValkeyClient: client,
		CacheTTL:     time.Hour,
	})
	defer func() { _ = pool.Close() }()

	ctx := context.Background()

	// Manually add a cache to the pool (simulating lazy loading)
	mockCache := &Cache{
		Tables: map[string]*Table{
			"public.test": {Schema: "public", Name: "test"},
		},
		valkeyClient: client,
		dbName:       "testdb1",
		cacheTTL:     time.Hour,
	}
	_ = mockCache.saveToValkey(ctx)

	pool.mu.Lock()
	pool.caches["testdb1"] = mockCache
	pool.mu.Unlock()

	// Verify cache exists
	databases := pool.GetCachedDatabases()
	if len(databases) != 1 {
		t.Errorf("expected 1 cached database, got %d", len(databases))
	}

	// Invalidate
	err := pool.InvalidateDatabase(ctx, "testdb1")
	if err != nil {
		t.Fatalf("InvalidateDatabase() error = %v", err)
	}

	// Verify cache is removed from pool
	databases = pool.GetCachedDatabases()
	if len(databases) != 0 {
		t.Errorf("expected 0 cached databases after invalidation, got %d", len(databases))
	}

	// Verify Valkey key is removed
	key := "pgproxy:agent-metadata:testdb1"
	exists, _ := client.Exists(ctx, key).Result()
	if exists != 0 {
		t.Error("expected Valkey key to be deleted")
	}
}

func TestCachePool_GetStats(t *testing.T) {
	pool := NewCachePool("postgres://localhost/db", nil)
	defer func() { _ = pool.Close() }()

	// Add mock caches
	pool.mu.Lock()
	pool.caches["db1"] = &Cache{
		Tables: map[string]*Table{
			"public.users":  {Schema: "public", Name: "users"},
			"public.orders": {Schema: "public", Name: "orders"},
		},
		Indexes: map[string][]*Index{
			"public.users": {{Name: "idx1"}, {Name: "idx2"}},
		},
	}
	pool.caches["db2"] = &Cache{
		Tables: map[string]*Table{
			"public.products": {Schema: "public", Name: "products"},
		},
	}
	pool.mu.Unlock()

	stats := pool.GetStats()

	if stats["cached_databases"] != 2 {
		t.Errorf("expected 2 cached_databases, got %v", stats["cached_databases"])
	}
	if stats["total_tables"] != 3 {
		t.Errorf("expected 3 total_tables, got %v", stats["total_tables"])
	}
	if stats["total_indexes"] != 2 {
		t.Errorf("expected 2 total_indexes, got %v", stats["total_indexes"])
	}
}
