# Async LLM Inference Caching for Data Masking

## Problem

When `unknown_table_behavior: llm_inference` is configured in the masking system, the **first query** hitting an unknown table causes significant latency:

1. Database query for column metadata (~100ms)
2. **Synchronous LLM call** to Claude for masking inference (~2-5 seconds)
3. Query is blocked until inference completes

This creates a poor user experience for the first user to query each unknown table.

## Solution

**Async LLM inference caching** with Valkey that:

- Caches LLM-inferred masking decisions per table
- Includes metadata hash to detect schema changes and invalidate stale cache
- Pre-warms cache asynchronously when metadata is available
- Query-time: checks cache first, only calls LLM on cache miss

## Architecture

### Components

1. **InferredMaskingCache Interface** ([inference_cache.go](../internal/masking/inference_cache.go))
   - `ValkeyInferenceCache` - Production implementation using Valkey/Redis
   - `MemoryInferenceCache` - Development/testing implementation

2. **Metadata Hashing** ([inference_cache.go:170](../internal/masking/inference_cache.go#L170))
   - SHA256 hash of table schema (columns + types)
   - Detects schema changes and invalidates stale cache
   - Format: `{schema}.{table}|col1:type1,col2:type2,...`

3. **MaskingAgent Integration** ([agent.go](../internal/masking/agent.go))
   - Checks inference cache before LLM calls
   - Caches LLM inference results automatically
   - `InferTableMasking()` method for manual/async inference

4. **Service Prewarming** ([service.go:251](../internal/masking/service.go#L251))
   - `PrewarmUnknownTables()` discovers all unknown tables
   - Asynchronously infers masking using LLM
   - Caches results for future queries

## Cache Keys

```
{VALKEY_KEY_PREFIX}masking-inference:{dbname}:{schema}.{table}
```

`VALKEY_KEY_PREFIX` defaults to `pgproxy:` followed by the backend host and
port from `PG_BACKEND_URL`, for example `pgproxy:db.prod.internal:5432:`.

Examples, with that default prefix:
- `pgproxy:db.prod.internal:5432:masking-inference:mydb:public.customers`
- `pgproxy:db.prod.internal:5432:masking-inference:analytics:staging.orders`

Values are signed and verified like every other Valkey value when
`VALKEY_HMAC_KEY` is set (see the README's Valkey cache section); a value that
fails verification is a cache miss and the table is inferred again.

## Cache Entry Structure

```json
{
  "schema": "public",
  "table": "customers",
  "columns": {
    "email": {
      "column_name": "email",
      "is_sensitive": true,
      "mask_type": "email",
      "reason": "PII - email address",
      "confidence": "high"
    },
    "id": {
      "column_name": "id",
      "is_sensitive": false,
      "reason": "Non-sensitive identifier"
    }
  },
  "metadata_hash": "a3f5e8...",
  "inferred_at": "2026-03-12T10:30:00Z",
  "inference_model": "claude-sonnet-4"
}
```

## Configuration

### Environment Variables

```bash
# Enable Valkey for inference caching (production)
VALKEY_URL=redis://valkey:6379

# Database name for cache keys
DATABASE_NAME=mydb

# Optional: Override default TTL (defaults to 2 weeks)
# Long TTL is safe because metadata hash validation catches schema changes
INFERENCE_CACHE_TTL=336h  # 2 weeks (default)
```

### Service Configuration

```go
import "pgproxy/internal/masking"

// Create Valkey client
valkeyClient := redis.NewUniversalClient(&redis.UniversalOptions{
    Addrs: []string{"valkey:6379"},
})

// Create inference cache. In the proxy, every Valkey user shares one
// vstore.Store carrying VALKEY_KEY_PREFIX, the HMAC keys and the size cap.
store := vstore.New(valkeyClient, vstore.Options{
    Prefix:           "pgproxy:db.prod.internal:5432:", // VALKEY_KEY_PREFIX
    HMACKey:          hmacKey,                          // VALKEY_HMAC_KEY
    PreviousHMACKeys: previousHMACKeys,                 // VALKEY_HMAC_PREVIOUS_KEYS
})
inferenceCache := masking.NewValkeyInferenceCacheWithStore(store)

// Configure masking service
maskingService, err := masking.NewService(ctx, db, masking.ServiceConfig{
    Enabled:        true,
    ConfigPath:     "masking_config.yaml",
    InferenceCache: inferenceCache,
    DatabaseName:   "mydb",
}, proxyCfg)

// Prewarm cache asynchronously (optional but recommended)
if err := maskingService.PrewarmUnknownTables(ctx); err != nil {
    log.Warn("failed to prewarm inference cache", "error", err)
}
```

## Query Flow

### Without Inference Cache (Original)

```
Client Query
    ↓
Unknown Table Detected
    ↓
Get Column Metadata (100ms)
    ↓
❌ LLM Inference (2-5 seconds) ← BLOCKING
    ↓
Apply Masking
    ↓
Execute Query
```

**First query latency: 2-5 seconds**

### With Inference Cache (Optimized)

```
Client Query
    ↓
Unknown Table Detected
    ↓
✅ Check Inference Cache (5ms) ← CACHE HIT
    ↓
Apply Cached Masking
    ↓
Execute Query
```

**First query latency: ~5ms (99% improvement)**

### With Async Prewarming (Best)

```
Proxy Startup
    ↓
Discover All Tables
    ↓
Async Prewarm Unknown Tables (background)
    ├─ Table 1: Infer + Cache (2s)
    ├─ Table 2: Infer + Cache (2s)
    └─ Table 3: Infer + Cache (2s)

[Meanwhile, queries execute normally]

Client Query (to prewarmed table)
    ↓
✅ Cache Hit (5ms)
    ↓
Execute Query
```

**All queries fast from the start**

## Schema Change Handling

When a table schema changes (columns added/removed/renamed), the metadata hash changes:

```go
// Original schema
columns := map[string]string{"id": "integer", "email": "text"}
hash1 := ComputeTableMetadataHash("public", "users", columns)
// hash1 = "a3f5e8..."

// After adding a column
columns = map[string]string{"id": "integer", "email": "text", "name": "varchar"}
hash2 := ComputeTableMetadataHash("public", "users", columns)
// hash2 = "b7c2d9..." (different!)

// Cache lookup with new hash returns nil (cache miss)
cached, _ := cache.Get(ctx, "mydb", "public", "users", hash2)
// cached == nil → triggers new LLM inference
```

The stale cache entry is automatically deleted and a new inference is performed.

## Manual Cache Management

### Invalidate Single Table

```go
err := inferenceCache.Delete(ctx, "mydb", "public", "customers")
```

### Flush Entire Database

```go
err := inferenceCache.FlushDatabase(ctx, "mydb")
```

### Trigger Prewarming

```go
// After DDL changes or to refresh inference
err := maskingService.PrewarmUnknownTables(ctx)
```

## Performance Characteristics

### Cache Hit (Typical)
- **Latency**: ~5ms
- **Bedrock Calls**: 0
- **Cost**: $0
- **Cache TTL**: 2 weeks (automatically invalidated on schema changes)

### Cache Miss (First Query)
- **Latency**: 2-5 seconds
- **Bedrock Calls**: 1 per unknown table
- **Cost**: ~$0.003 per table (Claude Sonnet)
- **Frequency**: Once per table per 2 weeks (unless schema changes)

### Prewarming (Startup)
- **Duration**: 2-5 seconds per unknown table
- **Parallelism**: Sequential with 500ms delay between tables
- **Best Practice**: Run async, don't block startup
- **Benefit**: Eliminates cold-start latency for all tables

## Testing

See [inference_cache_test.go](../internal/masking/inference_cache_test.go) for examples.

### Run Tests

```bash
# Unit tests (no infrastructure needed)
go test -v ./internal/masking/... -run TestComputeTableMetadataHash
go test -v ./internal/masking/... -run TestMemoryInferenceCache

# Integration tests (requires Valkey)
docker compose up -d valkey
go test -v ./internal/masking/... -run TestValkeyInferenceCache
```

## Migration Guide

### Existing Deployments

1. **No code changes required** - inference caching is backward compatible
2. Add `VALKEY_URL` and `DATABASE_NAME` environment variables
3. Restart proxy - inference caching activates automatically
4. (Optional) Call `PrewarmUnknownTables()` on startup for best performance

### Development/Testing

```go
// Use memory cache (no Valkey needed)
inferenceCache := masking.NewMemoryInferenceCache()

maskingService, _ := masking.NewService(ctx, db, masking.ServiceConfig{
    InferenceCache: inferenceCache,
    // ...
}, proxyCfg)
```

## Monitoring

### Logs to Watch

```json
// Cache hit
{"level":"debug","msg":"inference cache hit","table":"public.customers","columns":3,"age":"2h"}

// Cache miss
{"level":"debug","msg":"inference cache miss","table":"public.orders"}

// LLM inference cached
{"level":"info","msg":"cached inference decision","table":"public.orders","columns":8}

// Prewarming
{"level":"info","msg":"prewarmed table masking inference","table":"public.customers","sensitive_columns":2,"total_columns":5}
{"level":"info","msg":"prewarming complete","tables_processed":12}

// Schema change detected
{"level":"info","msg":"inference cache invalidated due to schema change","table":"public.users","cached_hash":"a3f5e8","current_hash":"b7c2d9"}
```

### Metrics to Track

- Inference cache hit rate
- LLM inference latency (when cache miss occurs)
- Number of tables prewarmed
- Cache invalidations due to schema changes

## Best Practices

1. **Always use Valkey in production** - MemoryInferenceCache is for development only
2. **Enable prewarming** - Call `PrewarmUnknownTables()` on startup or after DDL changes
3. **Use default TTL** - 2-week TTL is safe thanks to metadata hash validation
4. **Monitor cache hits** - Low hit rate indicates frequent schema changes
5. **Run prewarming async** - Don't block startup waiting for prewarming to complete
6. **Trust metadata hashing** - Schema changes are automatically detected and cached entries invalidated

## Troubleshooting

### High Latency on First Query

**Symptom**: First query to unknown table takes 2-5 seconds

**Cause**: Inference cache miss, synchronous LLM call

**Solution**: Enable prewarming on startup

### Cache Always Missing

**Symptom**: Every query triggers LLM inference

**Causes**:
1. Valkey not configured (`VALKEY_URL` missing)
2. Database name not set (`DATABASE_NAME` missing)
3. Schema changing frequently (check metadata hash)

**Solution**: Verify configuration, check logs for cache errors

### Stale Inference Results

**Symptom**: Masking decisions don't match current schema

**Cause**: Schema changed but cache not invalidated (metadata hash should handle this)

**Solution**:
1. Verify metadata hash is being computed correctly
2. Manually flush cache: `inferenceCache.FlushDatabase(ctx, "mydb")`
3. Re-run prewarming: `maskingService.PrewarmUnknownTables(ctx)`

## Future Enhancements

- [ ] Batch LLM inference (analyze multiple tables in one call)
- [ ] Confidence-based TTL (high confidence = longer cache)
- [ ] Active learning (update inference based on user feedback)
- [ ] Cross-database pattern sharing (learn from similar schemas)
- [ ] Prometheus metrics for cache performance
