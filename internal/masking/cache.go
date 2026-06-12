// Package masking provides data obfuscation via SQL query rewriting.
package masking

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

// RewriteCache caches rewritten queries by fingerprint
type RewriteCache interface {
	// Get retrieves a cached rewrite result
	Get(ctx context.Context, fingerprint string) (*CachedRewrite, error)
	// Set caches a rewrite result
	Set(ctx context.Context, fingerprint string, result *CachedRewrite, ttl time.Duration) error
	// Delete removes a cached entry
	Delete(ctx context.Context, fingerprint string) error
	// Clear removes all cached entries
	Clear(ctx context.Context) error
}

// CachedRewrite represents a cached query rewrite result
type CachedRewrite struct {
	OriginalQuery  string              `json:"original_query"`
	RewrittenQuery string              `json:"rewritten_query"`
	WasRewritten   bool                `json:"was_rewritten"`
	MaskedColumns  []MaskedColumnInfo  `json:"masked_columns,omitempty"`
	CachedAt       time.Time           `json:"cached_at"`
}

// RedisRewriteCache implements RewriteCache using Redis/Valkey
type RedisRewriteCache struct {
	client    *redis.Client
	keyPrefix string
}

// NewRedisRewriteCache creates a new Redis-based rewrite cache
func NewRedisRewriteCache(client *redis.Client, keyPrefix string) *RedisRewriteCache {
	if keyPrefix == "" {
		keyPrefix = "pgproxy:rewrite:"
	}
	return &RedisRewriteCache{
		client:    client,
		keyPrefix: keyPrefix,
	}
}

func (c *RedisRewriteCache) key(fingerprint string) string {
	return c.keyPrefix + fingerprint
}

func (c *RedisRewriteCache) Get(ctx context.Context, fingerprint string) (*CachedRewrite, error) {
	data, err := c.client.Get(ctx, c.key(fingerprint)).Bytes()
	if err == redis.Nil {
		return nil, nil // Cache miss
	}
	if err != nil {
		return nil, fmt.Errorf("redis get error: %w", err)
	}

	var cached CachedRewrite
	if err := json.Unmarshal(data, &cached); err != nil {
		return nil, fmt.Errorf("unmarshal error: %w", err)
	}

	return &cached, nil
}

func (c *RedisRewriteCache) Set(ctx context.Context, fingerprint string, result *CachedRewrite, ttl time.Duration) error {
	data, err := json.Marshal(result)
	if err != nil {
		return fmt.Errorf("marshal error: %w", err)
	}

	if err := c.client.Set(ctx, c.key(fingerprint), data, ttl).Err(); err != nil {
		return fmt.Errorf("redis set error: %w", err)
	}

	return nil
}

func (c *RedisRewriteCache) Delete(ctx context.Context, fingerprint string) error {
	if err := c.client.Del(ctx, c.key(fingerprint)).Err(); err != nil {
		return fmt.Errorf("redis del error: %w", err)
	}
	return nil
}

func (c *RedisRewriteCache) Clear(ctx context.Context) error {
	// Use SCAN to find and delete all keys with our prefix
	var cursor uint64
	for {
		keys, nextCursor, err := c.client.Scan(ctx, cursor, c.keyPrefix+"*", 100).Result()
		if err != nil {
			return fmt.Errorf("redis scan error: %w", err)
		}

		if len(keys) > 0 {
			if err := c.client.Del(ctx, keys...).Err(); err != nil {
				slog.Warn("failed to delete keys during clear", "error", err)
			}
		}

		cursor = nextCursor
		if cursor == 0 {
			break
		}
	}
	return nil
}

// MemoryRewriteCache implements RewriteCache with in-memory storage
type MemoryRewriteCache struct {
	mu      sync.RWMutex
	entries map[string]*memoryCacheEntry
	done    chan struct{} // Signal channel to stop cleanup goroutine
}

type memoryCacheEntry struct {
	result    *CachedRewrite
	expiresAt time.Time
}

// NewMemoryRewriteCache creates a new in-memory rewrite cache.
// The cache starts a background cleanup goroutine that can be stopped by calling Close().
func NewMemoryRewriteCache() *MemoryRewriteCache {
	cache := &MemoryRewriteCache{
		entries: make(map[string]*memoryCacheEntry),
		done:    make(chan struct{}),
	}
	// Start cleanup goroutine
	go cache.cleanupLoop()
	return cache
}

func (c *MemoryRewriteCache) Get(ctx context.Context, fingerprint string) (*CachedRewrite, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	entry, ok := c.entries[fingerprint]
	if !ok {
		return nil, nil // Cache miss
	}

	if time.Now().After(entry.expiresAt) {
		return nil, nil // Expired
	}

	return entry.result, nil
}

func (c *MemoryRewriteCache) Set(ctx context.Context, fingerprint string, result *CachedRewrite, ttl time.Duration) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.entries[fingerprint] = &memoryCacheEntry{
		result:    result,
		expiresAt: time.Now().Add(ttl),
	}
	return nil
}

func (c *MemoryRewriteCache) Delete(ctx context.Context, fingerprint string) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	delete(c.entries, fingerprint)
	return nil
}

func (c *MemoryRewriteCache) Clear(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.entries = make(map[string]*memoryCacheEntry)
	return nil
}

func (c *MemoryRewriteCache) cleanupLoop() {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			c.cleanup()
		case <-c.done:
			return
		}
	}
}

// Close stops the background cleanup goroutine and releases resources.
// This should be called when the cache is no longer needed to prevent goroutine leaks.
func (c *MemoryRewriteCache) Close() error {
	close(c.done)
	return nil
}

func (c *MemoryRewriteCache) cleanup() {
	c.mu.Lock()
	defer c.mu.Unlock()

	now := time.Now()
	for key, entry := range c.entries {
		if now.After(entry.expiresAt) {
			delete(c.entries, key)
		}
	}
}
