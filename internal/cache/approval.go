package cache

import (
	"context"
	"sync"
	"time"
)

// ApprovalStatus represents whether a query was approved or rejected
type ApprovalStatus int

const (
	StatusUnknown ApprovalStatus = iota
	StatusApproved
	StatusRejected
)

// ApprovedQuery represents a cached query approval decision
type ApprovedQuery struct {
	Query       string
	Fingerprint string
	Status      ApprovalStatus
	Reason      string
	Details     string
	DecidedAt   time.Time
	HitCount    int64
	// Shunted indicates whether this query should be routed to the shunt node
	// This is set when running in shunt mode and the query was rejected
	Shunted bool
	// AnalyzedFor tags the database role the verdict was analysed for (a
	// hash, not the name), empty for the service account. The verdict text
	// may describe objects only that role can read, so it is shown only to
	// clients running as the same role.
	AnalyzedFor string `json:",omitempty"`
}

// ApprovalCache defines the interface for query approval caching
// This interface is Valkey/Redis compatible for future migration
type ApprovalCache interface {
	// Get retrieves an approval decision by query fingerprint
	Get(ctx context.Context, fingerprint string) (*ApprovedQuery, error)

	// Set stores an approval decision
	Set(ctx context.Context, fingerprint string, approval *ApprovedQuery, ttl time.Duration) error

	// Exists checks if a fingerprint exists in the cache
	Exists(ctx context.Context, fingerprint string) (bool, error)

	// Delete removes a fingerprint from the cache
	Delete(ctx context.Context, fingerprint string) error

	// Stats returns cache statistics
	Stats(ctx context.Context) (*ApprovalCacheStats, error)

	// FlushAll clears the entire cache
	FlushAll(ctx context.Context) error

	// Close closes the cache
	Close() error
}

// ApprovalCacheStats holds cache statistics
type ApprovalCacheStats struct {
	TotalQueries    int64
	ApprovedQueries int64
	RejectedQueries int64
	ShuntedQueries  int64 // Queries routed to shunt node
	HitCount        int64
	MissCount       int64
}

// MemoryApprovalCache is an in-memory implementation of ApprovalCache
type MemoryApprovalCache struct {
	mu     sync.RWMutex
	data   map[string]*approvalEntry
	hits   int64
	misses int64
	stopCh chan struct{}
}

type approvalEntry struct {
	approval  *ApprovedQuery
	expiresAt time.Time
}

func (e *approvalEntry) isExpired() bool {
	if e.expiresAt.IsZero() {
		return false
	}
	return time.Now().After(e.expiresAt)
}

// NewMemoryApprovalCache creates a new in-memory approval cache
func NewMemoryApprovalCache() *MemoryApprovalCache {
	mc := &MemoryApprovalCache{
		data:   make(map[string]*approvalEntry),
		stopCh: make(chan struct{}),
	}

	go mc.cleanupLoop()

	return mc
}

func (mc *MemoryApprovalCache) cleanupLoop() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			mc.cleanup()
		case <-mc.stopCh:
			return
		}
	}
}

func (mc *MemoryApprovalCache) cleanup() {
	mc.mu.Lock()
	defer mc.mu.Unlock()

	for key, e := range mc.data {
		if e.isExpired() {
			delete(mc.data, key)
		}
	}
}

// Get retrieves an approval decision
func (mc *MemoryApprovalCache) Get(ctx context.Context, fingerprint string) (*ApprovedQuery, error) {
	mc.mu.RLock()
	e, exists := mc.data[fingerprint]
	mc.mu.RUnlock()

	if !exists || e.isExpired() {
		mc.mu.Lock()
		mc.misses++
		if exists && e.isExpired() {
			delete(mc.data, fingerprint)
		}
		mc.mu.Unlock()
		return nil, nil
	}

	mc.mu.Lock()
	mc.hits++
	e.approval.HitCount++
	mc.mu.Unlock()

	return e.approval, nil
}

// Set stores an approval decision
func (mc *MemoryApprovalCache) Set(ctx context.Context, fingerprint string, approval *ApprovedQuery, ttl time.Duration) error {
	mc.mu.Lock()
	defer mc.mu.Unlock()

	e := &approvalEntry{approval: approval}
	if ttl > 0 {
		e.expiresAt = time.Now().Add(ttl)
	}

	mc.data[fingerprint] = e
	return nil
}

// Exists checks if a fingerprint exists
func (mc *MemoryApprovalCache) Exists(ctx context.Context, fingerprint string) (bool, error) {
	mc.mu.RLock()
	e, exists := mc.data[fingerprint]
	mc.mu.RUnlock()

	if !exists || e.isExpired() {
		return false, nil
	}
	return true, nil
}

// Delete removes a fingerprint
func (mc *MemoryApprovalCache) Delete(ctx context.Context, fingerprint string) error {
	mc.mu.Lock()
	defer mc.mu.Unlock()

	delete(mc.data, fingerprint)
	return nil
}

// Stats returns cache statistics
func (mc *MemoryApprovalCache) Stats(ctx context.Context) (*ApprovalCacheStats, error) {
	mc.mu.RLock()
	defer mc.mu.RUnlock()

	stats := &ApprovalCacheStats{
		HitCount:  mc.hits,
		MissCount: mc.misses,
	}

	for _, e := range mc.data {
		if !e.isExpired() {
			stats.TotalQueries++
			switch e.approval.Status {
			case StatusApproved:
				stats.ApprovedQueries++
			case StatusRejected:
				stats.RejectedQueries++
			}
			if e.approval.Shunted {
				stats.ShuntedQueries++
			}
		}
	}

	return stats, nil
}

// FlushAll clears the cache
func (mc *MemoryApprovalCache) FlushAll(ctx context.Context) error {
	mc.mu.Lock()
	defer mc.mu.Unlock()

	mc.data = make(map[string]*approvalEntry)
	mc.hits = 0
	mc.misses = 0
	return nil
}

// Close stops the cleanup goroutine
func (mc *MemoryApprovalCache) Close() error {
	close(mc.stopCh)
	return nil
}
