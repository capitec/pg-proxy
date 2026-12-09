// Package masking provides data obfuscation via SQL query rewriting.
package masking

import (
	"container/list"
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
	OriginalQuery  string             `json:"original_query"`
	RewrittenQuery string             `json:"rewritten_query"`
	WasRewritten   bool               `json:"was_rewritten"`
	MaskedColumns  []MaskedColumnInfo `json:"masked_columns,omitempty"`
	CachedAt       time.Time          `json:"cached_at"`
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

// DefaultMemoryRewriteCacheMaxEntries bounds the in-memory rewrite cache.
// Each distinct query text is an entry, so without a bound a client sending
// unique queries could grow it without limit.
const DefaultMemoryRewriteCacheMaxEntries = 10000

// MemoryRewriteCache implements RewriteCache with in-memory storage. It holds
// at most maxEntries entries and evicts the least recently used one.
type MemoryRewriteCache struct {
	mu         sync.Mutex
	entries    map[string]*list.Element // fingerprint -> element holding *memoryCacheEntry
	lru        *list.List               // front = most recently used
	maxEntries int
	done       chan struct{} // Signal channel to stop cleanup goroutine
}

type memoryCacheEntry struct {
	fingerprint string
	result      *CachedRewrite
	expiresAt   time.Time
}

// NewMemoryRewriteCache creates a new in-memory rewrite cache holding at most
// DefaultMemoryRewriteCacheMaxEntries entries.
// The cache starts a background cleanup goroutine that can be stopped by calling Close().
func NewMemoryRewriteCache() *MemoryRewriteCache {
	return NewMemoryRewriteCacheWithSize(DefaultMemoryRewriteCacheMaxEntries)
}

// NewMemoryRewriteCacheWithSize creates an in-memory rewrite cache holding at
// most maxEntries entries (DefaultMemoryRewriteCacheMaxEntries if <= 0).
func NewMemoryRewriteCacheWithSize(maxEntries int) *MemoryRewriteCache {
	if maxEntries <= 0 {
		maxEntries = DefaultMemoryRewriteCacheMaxEntries
	}
	cache := &MemoryRewriteCache{
		entries:    make(map[string]*list.Element),
		lru:        list.New(),
		maxEntries: maxEntries,
		done:       make(chan struct{}),
	}
	// Start cleanup goroutine
	go cache.cleanupLoop()
	return cache
}

func (c *MemoryRewriteCache) Get(ctx context.Context, fingerprint string) (*CachedRewrite, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	el, ok := c.entries[fingerprint]
	if !ok {
		return nil, nil // Cache miss
	}

	entry := el.Value.(*memoryCacheEntry)
	if time.Now().After(entry.expiresAt) {
		return nil, nil // Expired
	}

	c.lru.MoveToFront(el)
	return entry.result, nil
}

func (c *MemoryRewriteCache) Set(ctx context.Context, fingerprint string, result *CachedRewrite, ttl time.Duration) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if el, ok := c.entries[fingerprint]; ok {
		entry := el.Value.(*memoryCacheEntry)
		entry.result = result
		entry.expiresAt = time.Now().Add(ttl)
		c.lru.MoveToFront(el)
		return nil
	}

	c.entries[fingerprint] = c.lru.PushFront(&memoryCacheEntry{
		fingerprint: fingerprint,
		result:      result,
		expiresAt:   time.Now().Add(ttl),
	})
	for c.lru.Len() > c.maxEntries {
		oldest := c.lru.Back()
		c.lru.Remove(oldest)
		delete(c.entries, oldest.Value.(*memoryCacheEntry).fingerprint)
	}
	return nil
}

// Len returns the number of entries currently held (including expired ones
// not yet cleaned up).
func (c *MemoryRewriteCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lru.Len()
}

func (c *MemoryRewriteCache) Delete(ctx context.Context, fingerprint string) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if el, ok := c.entries[fingerprint]; ok {
		c.lru.Remove(el)
		delete(c.entries, fingerprint)
	}
	return nil
}

func (c *MemoryRewriteCache) Clear(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.entries = make(map[string]*list.Element)
	c.lru.Init()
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
	for key, el := range c.entries {
		if now.After(el.Value.(*memoryCacheEntry).expiresAt) {
			c.lru.Remove(el)
			delete(c.entries, key)
		}
	}
}
