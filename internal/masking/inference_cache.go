// Package masking provides data obfuscation via SQL query rewriting.
package masking

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"pgproxy/internal/cache/vstore"

	"github.com/redis/go-redis/v9"
)

// DefaultInferenceCacheTTL is the default TTL for inference cache entries.
// Long TTL (2 weeks) is safe because metadata hash validation automatically
// invalidates cache when schema changes are detected.
const DefaultInferenceCacheTTL = 14 * 24 * time.Hour // 2 weeks

// InferredMaskingCache caches LLM-inferred masking decisions for unknown tables
// Each entry includes a metadata hash to detect schema changes and invalidate stale cache.
// Long TTLs (e.g., 2 weeks) are safe because metadata hash validation catches schema changes.
type InferredMaskingCache interface {
	// Get retrieves cached masking decision for a table
	// Returns nil if cache miss or if metadata hash doesn't match (schema changed)
	Get(ctx context.Context, dbName, schema, table string, metadataHash string) (*InferredTableMasking, error)

	// Set caches a masking decision for a table with metadata hash
	Set(ctx context.Context, dbName, schema, table string, metadataHash string, masking *InferredTableMasking, ttl time.Duration) error

	// Delete removes cached masking for a table
	Delete(ctx context.Context, dbName, schema, table string) error

	// FlushDatabase removes all cached masking for a database
	FlushDatabase(ctx context.Context, dbName string) error
}

// InferredTableMasking represents LLM-inferred masking for a table
type InferredTableMasking struct {
	Schema         string                         `json:"schema"`
	Table          string                         `json:"table"`
	Columns        map[string]*InferredColumnMask `json:"columns"` // column name -> mask info
	MetadataHash   string                         `json:"metadata_hash"`
	InferredAt     time.Time                      `json:"inferred_at"`
	InferenceModel string                         `json:"inference_model,omitempty"` // Which Claude model was used
}

// InferredColumnMask represents masking decision for a column
type InferredColumnMask struct {
	ColumnName  string         `json:"column_name"`
	DataType    string         `json:"data_type"`
	IsSensitive bool           `json:"is_sensitive"`
	MaskType    MaskType       `json:"mask_type,omitempty"`
	Params      map[string]any `json:"params,omitempty"`
	Reason      string         `json:"reason"`               // Why it's sensitive (or not)
	Confidence  string         `json:"confidence,omitempty"` // high, medium, low
}

// ValkeyInferenceCache implements InferredMaskingCache using Valkey/Redis
type ValkeyInferenceCache struct {
	client    redis.UniversalClient
	store     *vstore.Store
	keyPrefix string
}

// NewValkeyInferenceCache creates a new Valkey-backed inference cache with
// unsigned values and the default read size cap. Production code uses
// NewValkeyInferenceCacheWithStore.
func NewValkeyInferenceCache(client redis.UniversalClient, keyPrefix string) *ValkeyInferenceCache {
	if keyPrefix == "" {
		keyPrefix = "pgproxy:masking-inference:"
	}
	return &ValkeyInferenceCache{
		client:    client,
		store:     vstore.New(client, vstore.Options{Prefix: keyPrefix}),
		keyPrefix: keyPrefix,
	}
}

// NewValkeyInferenceCacheWithStore creates a Valkey-backed inference cache
// whose keys are store's prefix followed by "masking-inference:", and which
// shares store's value signing and size cap.
func NewValkeyInferenceCacheWithStore(store *vstore.Store) *ValkeyInferenceCache {
	return &ValkeyInferenceCache{
		client:    store.Client(),
		store:     store,
		keyPrefix: store.Key("masking-inference:"),
	}
}

// tableKey generates the cache key for a table
// Format: {VALKEY_KEY_PREFIX}masking-inference:{dbname}:{schema}.{table}
func (vc *ValkeyInferenceCache) tableKey(dbName, schema, table string) string {
	if schema == "" {
		schema = "public"
	}
	return fmt.Sprintf("%s%s:%s.%s", vc.keyPrefix, dbName, schema, table)
}

func (vc *ValkeyInferenceCache) Get(ctx context.Context, dbName, schema, table string, metadataHash string) (*InferredTableMasking, error) {
	key := vc.tableKey(dbName, schema, table)

	slog.Debug("valkey inference cache lookup",
		"key", key,
		"db_name", dbName,
		"schema", schema,
		"table", table,
		"expected_hash", metadataHash[:16]+"...",
	)

	data, found, err := vc.store.Get(ctx, key)
	if err != nil {
		return nil, fmt.Errorf("valkey get error: %w", err)
	}
	if !found {
		// Missing, or over the size cap or failing verification (logged by
		// the store).
		slog.Debug("valkey inference cache miss", "key", key)
		return nil, nil
	}

	var cached InferredTableMasking
	if err := json.Unmarshal(data, &cached); err != nil {
		slog.Warn("failed to unmarshal cached inference, ignoring", "error", err, "key", key)
		return nil, nil
	}

	// Validate metadata hash - if schema changed, cache is invalid.
	// This automatic invalidation is why we can safely use long TTLs (e.g., 2 weeks):
	// - If schema stays stable → cache remains valid for full TTL (cost savings)
	// - If schema changes → hash mismatch triggers immediate invalidation (correctness)
	if cached.MetadataHash != metadataHash {
		slog.Info("inference cache invalidated due to schema change",
			"table", schema+"."+table,
			"cached_hash", cached.MetadataHash[:8],
			"current_hash", metadataHash[:8],
		)
		// Delete stale cache entry; if that fails, the next Get finds the
		// same mismatch and tries again.
		if err := vc.Delete(ctx, dbName, schema, table); err != nil {
			slog.Warn("failed to delete stale inference cache entry", "table", schema+"."+table, "error", err)
		}
		return nil, nil
	}

	return &cached, nil
}

func (vc *ValkeyInferenceCache) Set(ctx context.Context, dbName, schema, table string, metadataHash string, masking *InferredTableMasking, ttl time.Duration) error {
	key := vc.tableKey(dbName, schema, table)

	// Ensure metadata hash is set
	masking.MetadataHash = metadataHash

	data, err := json.Marshal(masking)
	if err != nil {
		return fmt.Errorf("json marshal error: %w", err)
	}

	if err := vc.store.Set(ctx, key, data, ttl); err != nil {
		return fmt.Errorf("valkey set error: %w", err)
	}

	slog.Info("valkey cached inference decision",
		"key", key,
		"db_name", dbName,
		"schema", schema,
		"table", table,
		"columns", len(masking.Columns),
		"metadata_hash", metadataHash[:16]+"...",
		"ttl", ttl,
	)

	return nil
}

func (vc *ValkeyInferenceCache) Delete(ctx context.Context, dbName, schema, table string) error {
	key := vc.tableKey(dbName, schema, table)
	if err := vc.client.Del(ctx, key).Err(); err != nil {
		return fmt.Errorf("valkey del error: %w", err)
	}
	return nil
}

func (vc *ValkeyInferenceCache) FlushDatabase(ctx context.Context, dbName string) error {
	pattern := fmt.Sprintf("%s%s:*", vc.keyPrefix, dbName)
	var cursor uint64
	deletedCount := 0

	for {
		keys, nextCursor, err := vc.client.Scan(ctx, cursor, pattern, 100).Result()
		if err != nil {
			return fmt.Errorf("valkey scan error: %w", err)
		}

		if len(keys) > 0 {
			if err := vc.client.Del(ctx, keys...).Err(); err != nil {
				slog.Warn("failed to delete keys during flush", "error", err)
			} else {
				deletedCount += len(keys)
			}
		}

		cursor = nextCursor
		if cursor == 0 {
			break
		}
	}

	slog.Info("flushed inference cache for database",
		"database", dbName,
		"deleted_keys", deletedCount,
	)

	return nil
}

// ComputeTableMetadataHash generates a hash of table metadata (columns and types)
// This is used to detect schema changes and invalidate cached inference
func ComputeTableMetadataHash(schema, table string, columns map[string]string) string {
	// Sort columns for deterministic hashing
	colNames := make([]string, 0, len(columns))
	for name := range columns {
		colNames = append(colNames, name)
	}
	sort.Strings(colNames)

	// Build canonical string representation
	var sb strings.Builder
	sb.WriteString(schema)
	sb.WriteString(".")
	sb.WriteString(table)
	sb.WriteString("|")
	for _, name := range colNames {
		sb.WriteString(name)
		sb.WriteString(":")
		sb.WriteString(columns[name])
		sb.WriteString(",")
	}

	// SHA256 hash
	hash := sha256.Sum256([]byte(sb.String()))
	return fmt.Sprintf("%x", hash)
}

// MemoryInferenceCache implements InferredMaskingCache using in-memory storage
// For development/testing only - production should use ValkeyInferenceCache
// It is safe for concurrent use: it is the default when Valkey is not
// configured, and every client connection uses it at once.
type MemoryInferenceCache struct {
	mu      sync.RWMutex
	entries map[string]*InferredTableMasking
}

// NewMemoryInferenceCache creates a new in-memory inference cache
func NewMemoryInferenceCache() *MemoryInferenceCache {
	return &MemoryInferenceCache{
		entries: make(map[string]*InferredTableMasking),
	}
}

func (mc *MemoryInferenceCache) tableKey(dbName, schema, table string) string {
	if schema == "" {
		schema = "public"
	}
	return fmt.Sprintf("%s:%s.%s", dbName, schema, table)
}

func (mc *MemoryInferenceCache) Get(ctx context.Context, dbName, schema, table string, metadataHash string) (*InferredTableMasking, error) {
	key := mc.tableKey(dbName, schema, table)
	mc.mu.RLock()
	cached, ok := mc.entries[key]
	mc.mu.RUnlock()
	if !ok {
		return nil, nil
	}

	// Validate metadata hash
	if cached.MetadataHash != metadataHash {
		slog.Info("inference cache invalidated due to schema change (memory cache)",
			"table", schema+"."+table,
		)
		mc.mu.Lock()
		// Only delete the entry we inspected; a concurrent Set may have replaced it.
		if mc.entries[key] == cached {
			delete(mc.entries, key)
		}
		mc.mu.Unlock()
		return nil, nil
	}

	return cached, nil
}

func (mc *MemoryInferenceCache) Set(ctx context.Context, dbName, schema, table string, metadataHash string, masking *InferredTableMasking, ttl time.Duration) error {
	key := mc.tableKey(dbName, schema, table)
	// Store a copy so the caller's value is not mutated or shared.
	entry := *masking
	entry.MetadataHash = metadataHash
	mc.mu.Lock()
	mc.entries[key] = &entry
	mc.mu.Unlock()
	return nil
}

func (mc *MemoryInferenceCache) Delete(ctx context.Context, dbName, schema, table string) error {
	key := mc.tableKey(dbName, schema, table)
	mc.mu.Lock()
	delete(mc.entries, key)
	mc.mu.Unlock()
	return nil
}

func (mc *MemoryInferenceCache) FlushDatabase(ctx context.Context, dbName string) error {
	prefix := dbName + ":"
	mc.mu.Lock()
	defer mc.mu.Unlock()
	for key := range mc.entries {
		if strings.HasPrefix(key, prefix) {
			delete(mc.entries, key)
		}
	}
	return nil
}
