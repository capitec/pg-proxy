package cache

import (
	"context"
	"testing"
	"time"
)

func TestMemoryApprovalCache_BasicOperations(t *testing.T) {
	cache := NewMemoryApprovalCache()
	defer func() { _ = cache.Close() }()

	ctx := context.Background()
	fingerprint := "abc123def456"

	// Test Get on empty cache
	result, err := cache.Get(ctx, fingerprint)
	if err != nil {
		t.Fatalf("Get() unexpected error: %v", err)
	}
	if result != nil {
		t.Errorf("Get() on empty cache should return nil, got %+v", result)
	}

	// Test Set and Get
	approval := &ApprovedQuery{
		Query:       "SELECT * FROM users",
		Fingerprint: fingerprint,
		Status:      StatusApproved,
		Reason:      "Query is efficient",
		Details:     "Uses index on id column",
		DecidedAt:   time.Now(),
	}

	err = cache.Set(ctx, fingerprint, approval, time.Hour)
	if err != nil {
		t.Fatalf("Set() unexpected error: %v", err)
	}

	result, err = cache.Get(ctx, fingerprint)
	if err != nil {
		t.Fatalf("Get() unexpected error: %v", err)
	}
	if result == nil {
		t.Fatal("Get() should return cached value")
	}
	if result.Query != approval.Query {
		t.Errorf("Query = %q, want %q", result.Query, approval.Query)
	}
	if result.Status != approval.Status {
		t.Errorf("Status = %v, want %v", result.Status, approval.Status)
	}
}

func TestMemoryApprovalCache_ShuntedField(t *testing.T) {
	cache := NewMemoryApprovalCache()
	defer func() { _ = cache.Close() }()

	ctx := context.Background()

	// Test with Shunted = false
	approvedQuery := &ApprovedQuery{
		Query:       "SELECT * FROM users WHERE id = 1",
		Fingerprint: "approved123",
		Status:      StatusApproved,
		Reason:      "Efficient query",
		Shunted:     false,
		DecidedAt:   time.Now(),
	}

	err := cache.Set(ctx, "approved123", approvedQuery, time.Hour)
	if err != nil {
		t.Fatalf("Set() unexpected error: %v", err)
	}

	// Test with Shunted = true
	shuntedQuery := &ApprovedQuery{
		Query:       "SELECT * FROM users",
		Fingerprint: "shunted456",
		Status:      StatusRejected,
		Reason:      "Full table scan",
		Shunted:     true,
		DecidedAt:   time.Now(),
	}

	err = cache.Set(ctx, "shunted456", shuntedQuery, time.Hour)
	if err != nil {
		t.Fatalf("Set() unexpected error: %v", err)
	}

	// Verify Shunted field is preserved
	result1, _ := cache.Get(ctx, "approved123")
	if result1.Shunted != false {
		t.Errorf("Approved query Shunted = %v, want false", result1.Shunted)
	}

	result2, _ := cache.Get(ctx, "shunted456")
	if result2.Shunted != true {
		t.Errorf("Shunted query Shunted = %v, want true", result2.Shunted)
	}
}

func TestMemoryApprovalCache_Stats_ShuntedCount(t *testing.T) {
	cache := NewMemoryApprovalCache()
	defer func() { _ = cache.Close() }()

	ctx := context.Background()

	// Add some approved queries (not shunted)
	for i := 0; i < 3; i++ {
		approval := &ApprovedQuery{
			Fingerprint: "approved" + string(rune('0'+i)),
			Status:      StatusApproved,
			Shunted:     false,
			DecidedAt:   time.Now(),
		}
		_ = cache.Set(ctx, approval.Fingerprint, approval, time.Hour)
	}

	// Add some rejected but not shunted (blocking mode)
	for i := 0; i < 2; i++ {
		approval := &ApprovedQuery{
			Fingerprint: "rejected" + string(rune('0'+i)),
			Status:      StatusRejected,
			Shunted:     false,
			DecidedAt:   time.Now(),
		}
		_ = cache.Set(ctx, approval.Fingerprint, approval, time.Hour)
	}

	// Add some shunted queries
	for i := 0; i < 4; i++ {
		approval := &ApprovedQuery{
			Fingerprint: "shunted" + string(rune('0'+i)),
			Status:      StatusRejected,
			Shunted:     true,
			DecidedAt:   time.Now(),
		}
		_ = cache.Set(ctx, approval.Fingerprint, approval, time.Hour)
	}

	stats, err := cache.Stats(ctx)
	if err != nil {
		t.Fatalf("Stats() unexpected error: %v", err)
	}

	if stats.TotalQueries != 9 {
		t.Errorf("TotalQueries = %d, want 9", stats.TotalQueries)
	}
	if stats.ApprovedQueries != 3 {
		t.Errorf("ApprovedQueries = %d, want 3", stats.ApprovedQueries)
	}
	if stats.RejectedQueries != 6 {
		t.Errorf("RejectedQueries = %d, want 6", stats.RejectedQueries)
	}
	if stats.ShuntedQueries != 4 {
		t.Errorf("ShuntedQueries = %d, want 4", stats.ShuntedQueries)
	}
}

func TestMemoryApprovalCache_Expiration(t *testing.T) {
	cache := NewMemoryApprovalCache()
	defer func() { _ = cache.Close() }()

	ctx := context.Background()
	fingerprint := "expiring123"

	approval := &ApprovedQuery{
		Fingerprint: fingerprint,
		Status:      StatusApproved,
		DecidedAt:   time.Now(),
	}

	// Set with very short TTL
	err := cache.Set(ctx, fingerprint, approval, 10*time.Millisecond)
	if err != nil {
		t.Fatalf("Set() unexpected error: %v", err)
	}

	// Should exist immediately
	result, _ := cache.Get(ctx, fingerprint)
	if result == nil {
		t.Error("Get() should return value before expiration")
	}

	// Wait for expiration
	time.Sleep(20 * time.Millisecond)

	// Should be expired now
	result, _ = cache.Get(ctx, fingerprint)
	if result != nil {
		t.Error("Get() should return nil after expiration")
	}
}

func TestMemoryApprovalCache_FlushAll(t *testing.T) {
	cache := NewMemoryApprovalCache()
	defer func() { _ = cache.Close() }()

	ctx := context.Background()

	// Add some entries
	for i := 0; i < 5; i++ {
		approval := &ApprovedQuery{
			Fingerprint: "test" + string(rune('0'+i)),
			Status:      StatusApproved,
			DecidedAt:   time.Now(),
		}
		_ = cache.Set(ctx, approval.Fingerprint, approval, time.Hour)
	}

	// Verify entries exist
	stats, _ := cache.Stats(ctx)
	if stats.TotalQueries != 5 {
		t.Errorf("Before flush: TotalQueries = %d, want 5", stats.TotalQueries)
	}

	// Flush
	err := cache.FlushAll(ctx)
	if err != nil {
		t.Fatalf("FlushAll() unexpected error: %v", err)
	}

	// Verify entries are gone
	stats, _ = cache.Stats(ctx)
	if stats.TotalQueries != 0 {
		t.Errorf("After flush: TotalQueries = %d, want 0", stats.TotalQueries)
	}
}

func TestApprovalStatus_Constants(t *testing.T) {
	// Verify constants have expected values
	if StatusUnknown != 0 {
		t.Errorf("StatusUnknown = %d, want 0", StatusUnknown)
	}
	if StatusApproved != 1 {
		t.Errorf("StatusApproved = %d, want 1", StatusApproved)
	}
	if StatusRejected != 2 {
		t.Errorf("StatusRejected = %d, want 2", StatusRejected)
	}
}

func TestMemoryApprovalCache_HitCount(t *testing.T) {
	cache := NewMemoryApprovalCache()
	defer func() { _ = cache.Close() }()

	ctx := context.Background()
	fingerprint := "hitcount123"

	approval := &ApprovedQuery{
		Fingerprint: fingerprint,
		Status:      StatusApproved,
		DecidedAt:   time.Now(),
		HitCount:    0,
	}

	err := cache.Set(ctx, fingerprint, approval, time.Hour)
	if err != nil {
		t.Fatalf("Set() unexpected error: %v", err)
	}

	// First get - should increment HitCount to 1
	result1, _ := cache.Get(ctx, fingerprint)
	if result1.HitCount != 1 {
		t.Errorf("After first Get(), HitCount = %d, want 1", result1.HitCount)
	}

	// Second get - should increment HitCount to 2
	result2, _ := cache.Get(ctx, fingerprint)
	if result2.HitCount != 2 {
		t.Errorf("After second Get(), HitCount = %d, want 2", result2.HitCount)
	}

	// Third get - should increment HitCount to 3
	result3, _ := cache.Get(ctx, fingerprint)
	if result3.HitCount != 3 {
		t.Errorf("After third Get(), HitCount = %d, want 3", result3.HitCount)
	}
}

func TestMemoryApprovalCache_ZeroTTL(t *testing.T) {
	cache := NewMemoryApprovalCache()
	defer func() { _ = cache.Close() }()

	ctx := context.Background()
	fingerprint := "zerottl123"

	approval := &ApprovedQuery{
		Fingerprint: fingerprint,
		Status:      StatusApproved,
		DecidedAt:   time.Now(),
	}

	// Set with zero TTL - should never expire
	err := cache.Set(ctx, fingerprint, approval, 0)
	if err != nil {
		t.Fatalf("Set() unexpected error: %v", err)
	}

	// Should exist immediately
	result, _ := cache.Get(ctx, fingerprint)
	if result == nil {
		t.Error("Get() should return value with zero TTL")
	}

	// Wait a bit and check it still exists (zero TTL = no expiration)
	time.Sleep(10 * time.Millisecond)
	result, _ = cache.Get(ctx, fingerprint)
	if result == nil {
		t.Error("Get() should still return value with zero TTL after waiting")
	}
}

func TestMemoryApprovalCache_HitMissStats(t *testing.T) {
	cache := NewMemoryApprovalCache()
	defer func() { _ = cache.Close() }()

	ctx := context.Background()

	// Initial stats should be zero
	stats, _ := cache.Stats(ctx)
	if stats.HitCount != 0 {
		t.Errorf("Initial HitCount = %d, want 0", stats.HitCount)
	}
	if stats.MissCount != 0 {
		t.Errorf("Initial MissCount = %d, want 0", stats.MissCount)
	}

	// Cache miss - query doesn't exist
	_, _ = cache.Get(ctx, "nonexistent1")
	_, _ = cache.Get(ctx, "nonexistent2")

	stats, _ = cache.Stats(ctx)
	if stats.MissCount != 2 {
		t.Errorf("After 2 misses, MissCount = %d, want 2", stats.MissCount)
	}
	if stats.HitCount != 0 {
		t.Errorf("After misses only, HitCount = %d, want 0", stats.HitCount)
	}

	// Add a cached entry
	approval := &ApprovedQuery{
		Fingerprint: "existing",
		Status:      StatusApproved,
		DecidedAt:   time.Now(),
	}
	_ = cache.Set(ctx, "existing", approval, time.Hour)

	// Cache hit
	_, _ = cache.Get(ctx, "existing")
	_, _ = cache.Get(ctx, "existing")
	_, _ = cache.Get(ctx, "existing")

	stats, _ = cache.Stats(ctx)
	if stats.HitCount != 3 {
		t.Errorf("After 3 hits, HitCount = %d, want 3", stats.HitCount)
	}
	if stats.MissCount != 2 {
		t.Errorf("MissCount should still be 2, got %d", stats.MissCount)
	}
}
