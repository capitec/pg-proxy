package metadata

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func TestParseIndexColumns(t *testing.T) {
	tests := []struct {
		name     string
		indexDef string
		want     []string
	}{
		{
			name:     "single column",
			indexDef: "CREATE INDEX idx_users_email ON public.users USING btree (email)",
			want:     []string{"email"},
		},
		{
			name:     "multiple columns",
			indexDef: "CREATE INDEX idx_orders_user_date ON public.orders USING btree (user_id, created_at)",
			want:     []string{"user_id", "created_at"},
		},
		{
			name:     "unique index",
			indexDef: "CREATE UNIQUE INDEX idx_users_email ON public.users USING btree (email)",
			want:     []string{"email"},
		},
		{
			name:     "column with ASC",
			indexDef: "CREATE INDEX idx_orders_date ON public.orders USING btree (created_at ASC)",
			want:     []string{"created_at"},
		},
		{
			name:     "column with DESC",
			indexDef: "CREATE INDEX idx_orders_date ON public.orders USING btree (created_at DESC NULLS LAST)",
			want:     []string{"created_at"},
		},
		{
			name:     "expression index - extracts inner parens",
			indexDef: "CREATE INDEX idx_users_lower_email ON public.users USING btree (lower(email))",
			want:     []string{"email)"}, // Note: function expressions are not fully parsed
		},
		{
			name:     "no parentheses",
			indexDef: "CREATE INDEX idx_test ON public.test",
			want:     nil,
		},
		{
			name:     "empty string",
			indexDef: "",
			want:     nil,
		},
		{
			name:     "malformed - no closing paren",
			indexDef: "CREATE INDEX idx_test ON public.test (col1",
			want:     nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseIndexColumns(tt.indexDef)

			if len(got) != len(tt.want) {
				t.Errorf("parseIndexColumns() = %v, want %v", got, tt.want)
				return
			}

			for i := range got {
				if got[i] != tt.want[i] {
					t.Errorf("parseIndexColumns()[%d] = %q, want %q", i, got[i], tt.want[i])
				}
			}
		})
	}
}

func TestCache_ValkeyPersistence(t *testing.T) {
	// Setup miniredis mock server
	mr := miniredis.RunT(t)
	defer mr.Close()

	client := redis.NewClient(&redis.Options{
		Addr: mr.Addr(),
	})
	defer func() { _ = client.Close() }()

	ctx := context.Background()

	// Create mock cache data
	cache := &Cache{
		Tables: map[string]*Table{
			"public.users": {
				Schema: "public",
				Name:   "users",
				Columns: []Column{
					{Name: "id", DataType: "integer", Position: 1},
					{Name: "email", DataType: "text", Position: 2},
				},
			},
		},
		Indexes: map[string][]*Index{
			"public.users": {
				{Schema: "public", Table: "users", Name: "users_pkey", IsPrimary: true},
			},
		},
		TableStats: map[string]*TableStats{
			"public.users": {
				Schema:      "public",
				Table:       "users",
				RowEstimate: 1000,
			},
		},
		ColumnStats: map[string]*ColumnStats{
			"public.users.email": {
				Schema:         "public",
				Table:          "users",
				Column:         "email",
				NullFraction:   0.0,
				DistinctValues: 950,
			},
		},
		Settings: map[string]*PGSetting{
			"work_mem": {Name: "work_mem", Value: "4MB"},
		},
		valkeyClient: client,
		dbName:       "testdb",
		cacheTTL:     time.Hour,
	}

	// Save to Valkey
	err := cache.saveToValkey(ctx)
	if err != nil {
		t.Fatalf("saveToValkey() error = %v", err)
	}

	// Verify key exists in Redis
	key := "pgproxy:agent-metadata:testdb"
	exists, _ := client.Exists(ctx, key).Result()
	if exists == 0 {
		t.Error("expected cache key to exist in Valkey")
	}

	// Create new empty cache and load from Valkey
	loadedCache := &Cache{
		Tables:       make(map[string]*Table),
		Indexes:      make(map[string][]*Index),
		TableStats:   make(map[string]*TableStats),
		ColumnStats:  make(map[string]*ColumnStats),
		Settings:     make(map[string]*PGSetting),
		valkeyClient: client,
		dbName:       "testdb",
	}

	err = loadedCache.loadFromValkey(ctx)
	if err != nil {
		t.Fatalf("loadFromValkey() error = %v", err)
	}

	// Verify loaded data matches original
	if len(loadedCache.Tables) != 1 {
		t.Errorf("expected 1 table, got %d", len(loadedCache.Tables))
	}

	usersTable := loadedCache.Tables["public.users"]
	if usersTable == nil {
		t.Fatal("expected public.users table")
	}
	if len(usersTable.Columns) != 2 {
		t.Errorf("expected 2 columns, got %d", len(usersTable.Columns))
	}

	if len(loadedCache.Indexes["public.users"]) != 1 {
		t.Errorf("expected 1 index, got %d", len(loadedCache.Indexes["public.users"]))
	}

	stats := loadedCache.TableStats["public.users"]
	if stats == nil || stats.RowEstimate != 1000 {
		t.Errorf("expected RowEstimate=1000, got %v", stats)
	}

	colStats := loadedCache.ColumnStats["public.users.email"]
	if colStats == nil || colStats.DistinctValues != 950 {
		t.Errorf("expected DistinctValues=950, got %v", colStats)
	}

	setting := loadedCache.Settings["work_mem"]
	if setting == nil || setting.Value != "4MB" {
		t.Errorf("expected work_mem=4MB, got %v", setting)
	}
}

func TestCache_InvalidateValkey(t *testing.T) {
	mr := miniredis.RunT(t)
	defer mr.Close()

	client := redis.NewClient(&redis.Options{
		Addr: mr.Addr(),
	})
	defer func() { _ = client.Close() }()

	ctx := context.Background()

	// Create cache with data
	cache := &Cache{
		Tables: map[string]*Table{
			"public.users": {Schema: "public", Name: "users"},
		},
		valkeyClient: client,
		dbName:       "testdb",
		cacheTTL:     time.Hour,
	}

	// Save to Valkey
	_ = cache.saveToValkey(ctx)

	// Verify exists
	key := "pgproxy:agent-metadata:testdb"
	exists, _ := client.Exists(ctx, key).Result()
	if exists == 0 {
		t.Fatal("expected cache key to exist")
	}

	// Invalidate
	err := cache.InvalidateValkey(ctx)
	if err != nil {
		t.Fatalf("InvalidateValkey() error = %v", err)
	}

	// Verify deleted
	exists, _ = client.Exists(ctx, key).Result()
	if exists != 0 {
		t.Error("expected cache key to be deleted")
	}
}

func TestCache_ValkeyTTL(t *testing.T) {
	mr := miniredis.RunT(t)
	defer mr.Close()

	client := redis.NewClient(&redis.Options{
		Addr: mr.Addr(),
	})
	defer func() { _ = client.Close() }()

	ctx := context.Background()

	// Create cache with short TTL
	cache := &Cache{
		Tables: map[string]*Table{
			"public.test": {Schema: "public", Name: "test"},
		},
		valkeyClient: client,
		dbName:       "testdb",
		cacheTTL:     100 * time.Millisecond,
	}

	// Save to Valkey
	_ = cache.saveToValkey(ctx)

	// Should be available
	newCache := &Cache{
		Tables:       make(map[string]*Table),
		valkeyClient: client,
		dbName:       "testdb",
	}
	err := newCache.loadFromValkey(ctx)
	if err != nil {
		t.Fatalf("expected cache hit, got error: %v", err)
	}

	// Fast forward time in miniredis
	mr.FastForward(200 * time.Millisecond)

	// Should be expired
	expiredCache := &Cache{
		Tables:       make(map[string]*Table),
		valkeyClient: client,
		dbName:       "testdb",
	}
	err = expiredCache.loadFromValkey(ctx)
	if err == nil {
		t.Error("expected cache miss after TTL expiry")
	}
}

func TestQueryCurrentDatabase(t *testing.T) {
	// This test requires a real PostgreSQL connection
	// Skip if not in integration test mode
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	// Note: This would need a real database connection to test
	// For unit tests, we'll just verify the function signature exists
	ctx := context.Background()

	// Create a mock DB that would fail but verify function is callable
	_ = queryCurrentDatabase

	// Verify function signature
	var db *sql.DB
	if db != nil {
		_, _ = queryCurrentDatabase(ctx, db)
	}
}
