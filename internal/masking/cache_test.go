package masking

import (
	"context"
	"testing"
	"time"
)

func TestMemoryRewriteCache_BasicOperations(t *testing.T) {
	cache := NewMemoryRewriteCache()
	ctx := context.Background()

	// Test Set and Get
	result := &CachedRewrite{
		OriginalQuery:  "SELECT * FROM users",
		RewrittenQuery: "SELECT '***' AS email FROM users",
		WasRewritten:   true,
		CachedAt:       time.Now(),
	}

	fingerprint := "abc123"
	err := cache.Set(ctx, fingerprint, result, time.Hour)
	if err != nil {
		t.Fatalf("Set failed: %v", err)
	}

	// Get should return the cached value
	got, err := cache.Get(ctx, fingerprint)
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}
	if got == nil {
		t.Fatal("Get returned nil, expected cached value")
	}
	if got.OriginalQuery != result.OriginalQuery {
		t.Errorf("OriginalQuery = %q, want %q", got.OriginalQuery, result.OriginalQuery)
	}
	if got.RewrittenQuery != result.RewrittenQuery {
		t.Errorf("RewrittenQuery = %q, want %q", got.RewrittenQuery, result.RewrittenQuery)
	}
	if got.WasRewritten != result.WasRewritten {
		t.Errorf("WasRewritten = %v, want %v", got.WasRewritten, result.WasRewritten)
	}
}

func TestMemoryRewriteCache_CacheMiss(t *testing.T) {
	cache := NewMemoryRewriteCache()
	ctx := context.Background()

	// Get non-existent key should return nil without error
	got, err := cache.Get(ctx, "nonexistent")
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}
	if got != nil {
		t.Errorf("Expected nil for cache miss, got %+v", got)
	}
}

func TestMemoryRewriteCache_Delete(t *testing.T) {
	cache := NewMemoryRewriteCache()
	ctx := context.Background()

	// Set a value
	result := &CachedRewrite{
		OriginalQuery:  "SELECT id FROM users",
		RewrittenQuery: "SELECT id FROM users",
		WasRewritten:   false,
	}
	fingerprint := "def456"
	_ = cache.Set(ctx, fingerprint, result, time.Hour)

	// Verify it exists
	got, _ := cache.Get(ctx, fingerprint)
	if got == nil {
		t.Fatal("Expected value before delete")
	}

	// Delete it
	err := cache.Delete(ctx, fingerprint)
	if err != nil {
		t.Fatalf("Delete failed: %v", err)
	}

	// Should be gone
	got, err = cache.Get(ctx, fingerprint)
	if err != nil {
		t.Fatalf("Get after delete failed: %v", err)
	}
	if got != nil {
		t.Errorf("Expected nil after delete, got %+v", got)
	}
}

func TestMemoryRewriteCache_Delete_NonExistent(t *testing.T) {
	cache := NewMemoryRewriteCache()
	ctx := context.Background()

	// Delete non-existent key should not error
	err := cache.Delete(ctx, "nonexistent")
	if err != nil {
		t.Errorf("Delete of non-existent key should not error, got: %v", err)
	}
}

func TestMemoryRewriteCache_Clear(t *testing.T) {
	cache := NewMemoryRewriteCache()
	ctx := context.Background()

	// Set multiple values
	for i := 0; i < 5; i++ {
		result := &CachedRewrite{
			OriginalQuery: "SELECT " + string(rune('a'+i)),
		}
		_ = cache.Set(ctx, "fp"+string(rune('0'+i)), result, time.Hour)
	}

	// Clear all
	err := cache.Clear(ctx)
	if err != nil {
		t.Fatalf("Clear failed: %v", err)
	}

	// All should be gone
	for i := 0; i < 5; i++ {
		got, _ := cache.Get(ctx, "fp"+string(rune('0'+i)))
		if got != nil {
			t.Errorf("Expected nil after clear for fp%d, got %+v", i, got)
		}
	}
}

func TestMemoryRewriteCache_Expiration(t *testing.T) {
	cache := NewMemoryRewriteCache()
	ctx := context.Background()

	// Set with very short TTL
	result := &CachedRewrite{
		OriginalQuery: "SELECT * FROM orders",
	}
	_ = cache.Set(ctx, "expiring", result, 10*time.Millisecond)

	// Should exist immediately
	got, _ := cache.Get(ctx, "expiring")
	if got == nil {
		t.Fatal("Expected value immediately after set")
	}

	// Wait for expiration
	time.Sleep(20 * time.Millisecond)

	// Should be expired now
	got, err := cache.Get(ctx, "expiring")
	if err != nil {
		t.Fatalf("Get after expiration failed: %v", err)
	}
	if got != nil {
		t.Errorf("Expected nil after expiration, got %+v", got)
	}
}

func TestMemoryRewriteCache_Overwrite(t *testing.T) {
	cache := NewMemoryRewriteCache()
	ctx := context.Background()

	fingerprint := "overwrite"

	// Set initial value
	result1 := &CachedRewrite{
		OriginalQuery:  "SELECT * FROM users",
		RewrittenQuery: "SELECT '***' FROM users",
		WasRewritten:   true,
	}
	_ = cache.Set(ctx, fingerprint, result1, time.Hour)

	// Overwrite with new value
	result2 := &CachedRewrite{
		OriginalQuery:  "SELECT * FROM users",
		RewrittenQuery: "SELECT email FROM users", // Different rewrite
		WasRewritten:   false,
	}
	_ = cache.Set(ctx, fingerprint, result2, time.Hour)

	// Should get the new value
	got, _ := cache.Get(ctx, fingerprint)
	if got == nil {
		t.Fatal("Expected value after overwrite")
	}
	if got.RewrittenQuery != result2.RewrittenQuery {
		t.Errorf("RewrittenQuery = %q, want %q", got.RewrittenQuery, result2.RewrittenQuery)
	}
	if got.WasRewritten != result2.WasRewritten {
		t.Errorf("WasRewritten = %v, want %v", got.WasRewritten, result2.WasRewritten)
	}
}

func TestMemoryRewriteCache_WithMaskedColumns(t *testing.T) {
	cache := NewMemoryRewriteCache()
	ctx := context.Background()

	result := &CachedRewrite{
		OriginalQuery:  "SELECT id, email, phone FROM users",
		RewrittenQuery: "SELECT id, '***' AS email, '***' AS phone FROM users",
		WasRewritten:   true,
		MaskedColumns: []MaskedColumnInfo{
			{Schema: "public", Table: "users", Column: "email", MaskType: MaskEmail},
			{Schema: "public", Table: "users", Column: "phone", MaskType: MaskPhone},
		},
		CachedAt: time.Now(),
	}

	_ = cache.Set(ctx, "masked", result, time.Hour)

	got, _ := cache.Get(ctx, "masked")
	if got == nil {
		t.Fatal("Expected cached value")
	}
	if len(got.MaskedColumns) != 2 {
		t.Fatalf("Expected 2 masked columns, got %d", len(got.MaskedColumns))
	}
	if got.MaskedColumns[0].Column != "email" {
		t.Errorf("First masked column = %q, want %q", got.MaskedColumns[0].Column, "email")
	}
	if got.MaskedColumns[1].MaskType != MaskPhone {
		t.Errorf("Second mask type = %q, want %q", got.MaskedColumns[1].MaskType, MaskPhone)
	}
}

func TestMemoryRewriteCache_Concurrency(t *testing.T) {
	cache := NewMemoryRewriteCache()
	ctx := context.Background()

	// Run concurrent operations
	done := make(chan bool)
	iterations := 100

	// Writer goroutine
	go func() {
		for i := 0; i < iterations; i++ {
			result := &CachedRewrite{OriginalQuery: "query"}
			_ = cache.Set(ctx, "concurrent", result, time.Hour)
		}
		done <- true
	}()

	// Reader goroutine
	go func() {
		for i := 0; i < iterations; i++ {
			_, _ = cache.Get(ctx, "concurrent")
		}
		done <- true
	}()

	// Delete goroutine
	go func() {
		for i := 0; i < iterations/10; i++ {
			_ = cache.Delete(ctx, "concurrent")
			time.Sleep(time.Millisecond)
		}
		done <- true
	}()

	// Wait for all goroutines
	<-done
	<-done
	<-done

	// Should not have panicked - test passes if we get here
}

func TestCachedRewrite_Fields(t *testing.T) {
	now := time.Now()
	cached := &CachedRewrite{
		OriginalQuery:  "SELECT * FROM users WHERE id = 1",
		RewrittenQuery: "SELECT '***' AS email FROM users WHERE id = ?",
		WasRewritten:   true,
		MaskedColumns: []MaskedColumnInfo{
			{
				Schema:   "public",
				Table:    "users",
				Column:   "email",
				MaskType: MaskEmail,
			},
		},
		CachedAt: now,
	}

	// Verify all fields are accessible and correct
	if cached.OriginalQuery == "" {
		t.Error("OriginalQuery should not be empty")
	}
	if cached.RewrittenQuery == "" {
		t.Error("RewrittenQuery should not be empty")
	}
	if !cached.WasRewritten {
		t.Error("WasRewritten should be true")
	}
	if len(cached.MaskedColumns) != 1 {
		t.Errorf("Expected 1 masked column, got %d", len(cached.MaskedColumns))
	}
	if cached.CachedAt.IsZero() {
		t.Error("CachedAt should not be zero")
	}
}

func TestMaskedColumnInfo_Fields(t *testing.T) {
	col := MaskedColumnInfo{
		Schema:   "myschema",
		Table:    "mytable",
		Column:   "mycolumn",
		MaskType: MaskHash,
	}

	if col.Schema != "myschema" {
		t.Errorf("Schema = %q, want %q", col.Schema, "myschema")
	}
	if col.Table != "mytable" {
		t.Errorf("Table = %q, want %q", col.Table, "mytable")
	}
	if col.Column != "mycolumn" {
		t.Errorf("Column = %q, want %q", col.Column, "mycolumn")
	}
	if col.MaskType != MaskHash {
		t.Errorf("MaskType = %q, want %q", col.MaskType, MaskHash)
	}
}
