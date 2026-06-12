package masking

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func TestMemoryMetadataCache(t *testing.T) {
	ctx := context.Background()
	cache := NewMemoryMetadataCache()

	// Test cache miss
	result, err := cache.GetTableColumns(ctx, "testdb", "public", "users")
	if err != nil {
		t.Fatalf("GetTableColumns() error = %v", err)
	}
	if result != nil {
		t.Errorf("expected cache miss, got %v", result)
	}

	// Test cache set and hit
	columns := map[string]string{
		"id":    "integer",
		"email": "text",
		"name":  "varchar",
	}
	err = cache.SetTableColumns(ctx, "testdb", "public", "users", columns, time.Hour)
	if err != nil {
		t.Fatalf("SetTableColumns() error = %v", err)
	}

	result, err = cache.GetTableColumns(ctx, "testdb", "public", "users")
	if err != nil {
		t.Fatalf("GetTableColumns() error = %v", err)
	}
	if result == nil {
		t.Fatal("expected cache hit, got nil")
	}
	if len(result) != 3 {
		t.Errorf("expected 3 columns, got %d", len(result))
	}
	if result["email"] != "text" {
		t.Errorf("expected email type 'text', got %q", result["email"])
	}

	// Test delete
	err = cache.Delete(ctx, "testdb", "public", "users")
	if err != nil {
		t.Fatalf("Delete() error = %v", err)
	}

	result, err = cache.GetTableColumns(ctx, "testdb", "public", "users")
	if err != nil {
		t.Fatalf("GetTableColumns() error = %v", err)
	}
	if result != nil {
		t.Errorf("expected cache miss after delete, got %v", result)
	}
}

func TestMemoryMetadataCache_MultipleTablesAndDatabases(t *testing.T) {
	ctx := context.Background()
	cache := NewMemoryMetadataCache()

	// Add metadata for multiple tables in different databases
	_ = cache.SetTableColumns(ctx, "db1", "public", "users", map[string]string{"id": "int"}, time.Hour)
	_ = cache.SetTableColumns(ctx, "db1", "public", "orders", map[string]string{"order_id": "int"}, time.Hour)
	_ = cache.SetTableColumns(ctx, "db2", "public", "users", map[string]string{"user_id": "int"}, time.Hour)

	// Verify each table is cached separately
	result, _ := cache.GetTableColumns(ctx, "db1", "public", "users")
	if result == nil || result["id"] != "int" {
		t.Error("db1.users not cached correctly")
	}

	result, _ = cache.GetTableColumns(ctx, "db1", "public", "orders")
	if result == nil || result["order_id"] != "int" {
		t.Error("db1.orders not cached correctly")
	}

	result, _ = cache.GetTableColumns(ctx, "db2", "public", "users")
	if result == nil || result["user_id"] != "int" {
		t.Error("db2.users not cached correctly")
	}

	// FlushDatabase should only clear db1 entries
	err := cache.FlushDatabase(ctx, "db1")
	if err != nil {
		t.Fatalf("FlushDatabase() error = %v", err)
	}

	// Verify db1 entries are gone
	result, _ = cache.GetTableColumns(ctx, "db1", "public", "users")
	if result != nil {
		t.Error("db1.users should be flushed")
	}

	result, _ = cache.GetTableColumns(ctx, "db1", "public", "orders")
	if result != nil {
		t.Error("db1.orders should be flushed")
	}

	// Verify db2 entry still exists
	result, _ = cache.GetTableColumns(ctx, "db2", "public", "users")
	if result == nil {
		t.Error("db2.users should still be cached")
	}
}

func TestValkeyMetadataCache(t *testing.T) {
	// Setup miniredis mock server
	mr := miniredis.RunT(t)
	defer mr.Close()

	client := redis.NewClient(&redis.Options{
		Addr: mr.Addr(),
	})
	defer func() { _ = client.Close() }()

	ctx := context.Background()
	cache := NewValkeyMetadataCache(client, "test:")

	// Test cache miss
	result, err := cache.GetTableColumns(ctx, "testdb", "public", "users")
	if err != nil {
		t.Fatalf("GetTableColumns() error = %v", err)
	}
	if result != nil {
		t.Errorf("expected cache miss, got %v", result)
	}

	// Test cache set and hit
	columns := map[string]string{
		"id":       "integer",
		"email":    "text",
		"password": "varchar",
	}
	err = cache.SetTableColumns(ctx, "testdb", "public", "users", columns, time.Hour)
	if err != nil {
		t.Fatalf("SetTableColumns() error = %v", err)
	}

	result, err = cache.GetTableColumns(ctx, "testdb", "public", "users")
	if err != nil {
		t.Fatalf("GetTableColumns() error = %v", err)
	}
	if result == nil {
		t.Fatal("expected cache hit, got nil")
	}
	if len(result) != 3 {
		t.Errorf("expected 3 columns, got %d", len(result))
	}
	if result["email"] != "text" {
		t.Errorf("expected email type 'text', got %q", result["email"])
	}

	// Verify key format in Redis
	keys := mr.Keys()
	expectedKey := "test:metadata:testdb:public.users"
	found := false
	for _, k := range keys {
		if k == expectedKey {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected key %q not found in Redis, keys: %v", expectedKey, keys)
	}

	// Test delete
	err = cache.Delete(ctx, "testdb", "public", "users")
	if err != nil {
		t.Fatalf("Delete() error = %v", err)
	}

	result, err = cache.GetTableColumns(ctx, "testdb", "public", "users")
	if err != nil {
		t.Fatalf("GetTableColumns() error = %v", err)
	}
	if result != nil {
		t.Errorf("expected cache miss after delete, got %v", result)
	}
}

func TestValkeyMetadataCache_FlushDatabase(t *testing.T) {
	mr := miniredis.RunT(t)
	defer mr.Close()

	client := redis.NewClient(&redis.Options{
		Addr: mr.Addr(),
	})
	defer func() { _ = client.Close() }()

	ctx := context.Background()
	cache := NewValkeyMetadataCache(client, "test:")

	// Add metadata for multiple tables in different databases
	_ = cache.SetTableColumns(ctx, "db1", "public", "users", map[string]string{"id": "int"}, time.Hour)
	_ = cache.SetTableColumns(ctx, "db1", "public", "orders", map[string]string{"order_id": "int"}, time.Hour)
	_ = cache.SetTableColumns(ctx, "db2", "public", "users", map[string]string{"user_id": "int"}, time.Hour)

	// Flush db1
	err := cache.FlushDatabase(ctx, "db1")
	if err != nil {
		t.Fatalf("FlushDatabase() error = %v", err)
	}

	// Verify db1 entries are gone
	result, _ := cache.GetTableColumns(ctx, "db1", "public", "users")
	if result != nil {
		t.Error("db1.users should be flushed")
	}

	result, _ = cache.GetTableColumns(ctx, "db1", "public", "orders")
	if result != nil {
		t.Error("db1.orders should be flushed")
	}

	// Verify db2 entry still exists
	result, _ = cache.GetTableColumns(ctx, "db2", "public", "users")
	if result == nil {
		t.Error("db2.users should still be cached")
	}
}

func TestValkeyMetadataCache_TTL(t *testing.T) {
	mr := miniredis.RunT(t)
	defer mr.Close()

	client := redis.NewClient(&redis.Options{
		Addr: mr.Addr(),
	})
	defer func() { _ = client.Close() }()

	ctx := context.Background()
	cache := NewValkeyMetadataCache(client, "test:")

	// Set with short TTL
	columns := map[string]string{"id": "int"}
	err := cache.SetTableColumns(ctx, "testdb", "public", "users", columns, 100*time.Millisecond)
	if err != nil {
		t.Fatalf("SetTableColumns() error = %v", err)
	}

	// Should be in cache
	result, _ := cache.GetTableColumns(ctx, "testdb", "public", "users")
	if result == nil {
		t.Error("expected cache hit")
	}

	// Fast forward time in miniredis
	mr.FastForward(200 * time.Millisecond)

	// Should be expired
	result, _ = cache.GetTableColumns(ctx, "testdb", "public", "users")
	if result != nil {
		t.Error("expected cache miss after TTL expiry")
	}
}

func TestValkeyMetadataCache_DefaultKeyPrefix(t *testing.T) {
	mr := miniredis.RunT(t)
	defer mr.Close()

	client := redis.NewClient(&redis.Options{
		Addr: mr.Addr(),
	})
	defer func() { _ = client.Close() }()

	ctx := context.Background()
	cache := NewValkeyMetadataCache(client, "") // Empty prefix should default to "pgproxy:"

	columns := map[string]string{"id": "int"}
	_ = cache.SetTableColumns(ctx, "testdb", "public", "users", columns, time.Hour)

	// Verify default prefix is used
	keys := mr.Keys()
	expectedKey := "pgproxy:metadata:testdb:public.users"
	found := false
	for _, k := range keys {
		if k == expectedKey {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected default key prefix 'pgproxy:', got keys: %v", keys)
	}
}
