package masking

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func TestMemoryRewriteCache_DefaultBound(t *testing.T) {
	c := NewMemoryRewriteCache()
	defer func() { _ = c.Close() }()
	if c.maxEntries != DefaultMemoryRewriteCacheMaxEntries {
		t.Errorf("maxEntries = %d, want %d", c.maxEntries, DefaultMemoryRewriteCacheMaxEntries)
	}
}

// Every distinct query is a cache entry, so an unbounded cache grows without
// limit under unique queries. The cache must stay at its bound.
func TestMemoryRewriteCache_BoundedLRU(t *testing.T) {
	ctx := context.Background()
	c := NewMemoryRewriteCacheWithSize(3)
	defer func() { _ = c.Close() }()

	put := func(k string) {
		if err := c.Set(ctx, k, &CachedRewrite{RewrittenQuery: k}, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	put("a")
	put("b")
	put("c")
	// Touch "a" so "b" becomes least recently used.
	if got, _ := c.Get(ctx, "a"); got == nil {
		t.Fatal("expected hit for a")
	}
	put("d")

	if c.Len() != 3 {
		t.Fatalf("Len = %d, want 3", c.Len())
	}
	if got, _ := c.Get(ctx, "b"); got != nil {
		t.Error("b should have been evicted")
	}
	for _, k := range []string{"a", "c", "d"} {
		if got, _ := c.Get(ctx, k); got == nil {
			t.Errorf("%s should still be cached", k)
		}
	}

	for i := 0; i < 1000; i++ {
		put(fmt.Sprintf("q%d", i))
	}
	if c.Len() != 3 {
		t.Errorf("Len after 1000 inserts = %d, want 3", c.Len())
	}
}

func TestMemoryRewriteCache_DeleteAndClearKeepIndexConsistent(t *testing.T) {
	ctx := context.Background()
	c := NewMemoryRewriteCacheWithSize(2)
	defer func() { _ = c.Close() }()

	_ = c.Set(ctx, "a", &CachedRewrite{}, time.Hour)
	_ = c.Set(ctx, "b", &CachedRewrite{}, time.Hour)
	_ = c.Delete(ctx, "a")
	if c.Len() != 1 {
		t.Errorf("Len after delete = %d, want 1", c.Len())
	}
	_ = c.Clear(ctx)
	if c.Len() != 0 {
		t.Errorf("Len after clear = %d, want 0", c.Len())
	}
	_ = c.Set(ctx, "x", &CachedRewrite{}, -time.Second) // already expired
	c.cleanup()
	if c.Len() != 0 {
		t.Errorf("Len after cleanup = %d, want 0", c.Len())
	}
}
