package masking

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"pgproxy/internal/cache/vstore"

	"github.com/redis/go-redis/v9"
)

// MetadataCache caches database table metadata (column names and types)
// This avoids expensive information_schema queries on every connection
type MetadataCache interface {
	// GetTableColumns retrieves cached column metadata for a table
	GetTableColumns(ctx context.Context, dbName, schema, table string) (map[string]string, error)

	// SetTableColumns stores column metadata for a table
	SetTableColumns(ctx context.Context, dbName, schema, table string, columns map[string]string, ttl time.Duration) error

	// Delete removes cached metadata for a table
	Delete(ctx context.Context, dbName, schema, table string) error

	// FlushDatabase clears all cached metadata for a specific database
	FlushDatabase(ctx context.Context, dbName string) error
}

// ValkeyMetadataCache implements MetadataCache using Valkey/Redis
type ValkeyMetadataCache struct {
	client    redis.UniversalClient
	store     *vstore.Store
	keyPrefix string
}

// NewValkeyMetadataCache creates a new Valkey-backed metadata cache with
// unsigned values and the default read size cap. Production code uses
// NewValkeyMetadataCacheWithStore.
func NewValkeyMetadataCache(client redis.UniversalClient, keyPrefix string) *ValkeyMetadataCache {
	return NewValkeyMetadataCacheWithStore(vstore.New(client, vstore.Options{Prefix: keyPrefix}))
}

// NewValkeyMetadataCacheWithStore creates a Valkey-backed metadata cache
// that shares store's key prefix, value signing and size cap.
func NewValkeyMetadataCacheWithStore(store *vstore.Store) *ValkeyMetadataCache {
	return &ValkeyMetadataCache{
		client:    store.Client(),
		store:     store,
		keyPrefix: store.Prefix(),
	}
}

// tableKey generates a cache key for table column metadata
// Format: {VALKEY_KEY_PREFIX}metadata:{dbname}:{schema}.{table}
func (vc *ValkeyMetadataCache) tableKey(dbName, schema, table string) string {
	return fmt.Sprintf("%smetadata:%s:%s.%s", vc.keyPrefix, dbName, schema, table)
}

// GetTableColumns retrieves cached column metadata for a table
func (vc *ValkeyMetadataCache) GetTableColumns(ctx context.Context, dbName, schema, table string) (map[string]string, error) {
	key := vc.tableKey(dbName, schema, table)
	data, found, err := vc.store.Get(ctx, key)
	if err != nil {
		return nil, fmt.Errorf("valkey get failed: %w", err)
	}
	if !found {
		// Cache miss, or a value that is over the size cap or fails
		// verification (logged by the store).
		return nil, nil
	}

	var columns map[string]string
	if err := json.Unmarshal(data, &columns); err != nil {
		slog.Warn("cached table metadata is not valid JSON; treating as a cache miss", "key", key, "error", err)
		return nil, nil
	}

	slog.Debug("metadata cache hit",
		"db", dbName,
		"table", schema+"."+table,
		"columns", len(columns),
	)

	return columns, nil
}

// SetTableColumns stores column metadata for a table
func (vc *ValkeyMetadataCache) SetTableColumns(ctx context.Context, dbName, schema, table string, columns map[string]string, ttl time.Duration) error {
	key := vc.tableKey(dbName, schema, table)
	data, err := json.Marshal(columns)
	if err != nil {
		return fmt.Errorf("failed to marshal columns: %w", err)
	}

	if err := vc.store.Set(ctx, key, data, ttl); err != nil {
		return fmt.Errorf("valkey set failed: %w", err)
	}

	slog.Debug("metadata cache set",
		"db", dbName,
		"table", schema+"."+table,
		"columns", len(columns),
		"ttl", ttl,
	)

	return nil
}

// Delete removes cached metadata for a table
func (vc *ValkeyMetadataCache) Delete(ctx context.Context, dbName, schema, table string) error {
	key := vc.tableKey(dbName, schema, table)
	if err := vc.client.Del(ctx, key).Err(); err != nil {
		return fmt.Errorf("valkey del failed: %w", err)
	}
	return nil
}

// FlushDatabase clears all cached metadata for a specific database
func (vc *ValkeyMetadataCache) FlushDatabase(ctx context.Context, dbName string) error {
	pattern := fmt.Sprintf("%smetadata:%s:*", vc.keyPrefix, dbName)

	// Find all keys matching this database
	var cursor uint64
	for {
		keys, nextCursor, err := vc.client.Scan(ctx, cursor, pattern, 100).Result()
		if err != nil {
			return fmt.Errorf("valkey scan failed: %w", err)
		}

		if len(keys) > 0 {
			if err := vc.client.Del(ctx, keys...).Err(); err != nil {
				return fmt.Errorf("valkey del failed: %w", err)
			}
			slog.Debug("flushed metadata cache entries", "db", dbName, "count", len(keys))
		}

		cursor = nextCursor
		if cursor == 0 {
			break
		}
	}

	return nil
}

// MemoryMetadataCache implements MetadataCache using in-memory storage
// Used for testing and when Valkey is not available
type MemoryMetadataCache struct {
	mu      sync.RWMutex
	data    map[string]map[string]string // key -> columns
	expires map[string]time.Time         // key -> expiration time
}

// NewMemoryMetadataCache creates a new in-memory metadata cache
func NewMemoryMetadataCache() *MemoryMetadataCache {
	return &MemoryMetadataCache{
		data:    make(map[string]map[string]string),
		expires: make(map[string]time.Time),
	}
}

func (mc *MemoryMetadataCache) tableKey(dbName, schema, table string) string {
	return fmt.Sprintf("%s:%s.%s", dbName, schema, table)
}

func (mc *MemoryMetadataCache) GetTableColumns(ctx context.Context, dbName, schema, table string) (map[string]string, error) {
	mc.mu.RLock()
	key := mc.tableKey(dbName, schema, table)

	// Check if entry exists
	columns, ok := mc.data[key]
	if !ok {
		mc.mu.RUnlock()
		return nil, nil // Cache miss
	}

	// Check if entry has expired
	if expiry, hasExpiry := mc.expires[key]; hasExpiry && time.Now().After(expiry) {
		mc.mu.RUnlock()
		// Entry expired - remove it (need write lock)
		mc.mu.Lock()
		delete(mc.data, key)
		delete(mc.expires, key)
		mc.mu.Unlock()
		return nil, nil // Cache miss (expired)
	}

	// Return a copy to prevent external modification
	result := make(map[string]string, len(columns))
	for k, v := range columns {
		result[k] = v
	}
	mc.mu.RUnlock()
	return result, nil
}

func (mc *MemoryMetadataCache) SetTableColumns(ctx context.Context, dbName, schema, table string, columns map[string]string, ttl time.Duration) error {
	mc.mu.Lock()
	defer mc.mu.Unlock()

	key := mc.tableKey(dbName, schema, table)

	// Store a copy to prevent external modification
	cached := make(map[string]string, len(columns))
	for k, v := range columns {
		cached[k] = v
	}
	mc.data[key] = cached

	// Store expiration time if TTL > 0
	if ttl > 0 {
		mc.expires[key] = time.Now().Add(ttl)
	} else {
		// No TTL means no expiration
		delete(mc.expires, key)
	}

	return nil
}

func (mc *MemoryMetadataCache) Delete(ctx context.Context, dbName, schema, table string) error {
	mc.mu.Lock()
	defer mc.mu.Unlock()

	key := mc.tableKey(dbName, schema, table)
	delete(mc.data, key)
	delete(mc.expires, key)
	return nil
}

func (mc *MemoryMetadataCache) FlushDatabase(ctx context.Context, dbName string) error {
	mc.mu.Lock()
	defer mc.mu.Unlock()

	prefix := dbName + ":"
	for key := range mc.data {
		if len(key) >= len(prefix) && key[:len(prefix)] == prefix {
			delete(mc.data, key)
			delete(mc.expires, key)
		}
	}
	return nil
}
