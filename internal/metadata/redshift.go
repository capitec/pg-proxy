package metadata

import (
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"sort"
	"sync"
	"time"

	"pgproxy/internal/cache/vstore"

	"github.com/redis/go-redis/v9"
)

// RedshiftCache holds Redshift-specific metadata
type RedshiftCache struct {
	mu           sync.RWMutex
	db           *sql.DB
	valkeyClient redis.UniversalClient
	valkeyStore  *vstore.Store
	dbName       string
	cacheTTL     time.Duration

	Tables           map[string]*RedshiftTable    // key: "schema.table"
	DistributionKeys map[string]*DistributionInfo // key: "schema.table"
	SortKeys         map[string]*SortKeyInfo      // key: "schema.table"
	TableStats       map[string]*TableStatsInfo   // key: "schema.table"
	TableSkew        map[string]*TableSkewInfo    // key: "schema.table"
}

// redshiftCacheData is the serialisable snapshot stored in Valkey.
// Only Tables is stored; the derived maps (DistributionKeys, SortKeys, TableSkew)
// are recomputed from Tables on load, which avoids serialising 3× redundant data
// and keeps the payload small enough to gzip-compress to a few MB.
type redshiftCacheData struct {
	Tables   map[string]*RedshiftTable `json:"tables"`
	CachedAt time.Time                 `json:"cached_at"`
}

// RedshiftTable represents a Redshift table with columns
type RedshiftTable struct {
	Schema    string
	Name      string
	Columns   []RedshiftColumn
	DistStyle int // pg_class.reldiststyle: 0=EVEN, 1=KEY, 8=ALL
}

// RedshiftColumn represents a column in Redshift
type RedshiftColumn struct {
	Name         string
	DataType     string
	IsNullable   bool
	Encoding     string // Redshift compression encoding
	DistKey      bool   // Is this the distribution key column?
	SortKeyOrder int    // 0 if not a sort key, otherwise the sort key position
}

// DistributionInfo describes how a table is distributed across nodes
type DistributionInfo struct {
	Schema         string
	Table          string
	DistStyle      string   // "EVEN", "KEY", "ALL"
	DistKeyColumns []string // Empty for EVEN/ALL, column names for KEY
}

// SortKeyInfo describes the sort key configuration
type SortKeyInfo struct {
	Schema      string
	Table       string
	SortStyle   string         // "COMPOUND" or "INTERLEAVED"
	SortColumns []string       // In order
	SortKeyMap  map[string]int // column -> position
}

// TableStatsInfo holds table statistics from svv_table_info
type TableStatsInfo struct {
	Schema   string
	Table    string
	SizeMB   int64
	RowCount int64
	SkewRows float64
}

// TableSkewInfo describes data distribution imbalance
type TableSkewInfo struct {
	Schema       string
	Table        string
	RowCount     int64
	SliceCount   int
	MinSliceRows int64
	MaxSliceRows int64
	SkewRatio    float64 // max/avg ratio, 1.0 is perfect, >2.0 is bad
}

// RedshiftCacheOptions configures optional Valkey persistence for RedshiftCache.
type RedshiftCacheOptions struct {
	ValkeyClient redis.UniversalClient
	// ValkeyStore, when set, replaces ValkeyClient (see CacheOptions).
	ValkeyStore *vstore.Store
	DBName      string
	CacheTTL    time.Duration
}

// NewRedshiftCache creates a new Redshift metadata cache and loads all metadata.
// When opts is non-nil and a ValkeyClient is provided the cache is read from
// (and written to) Valkey so subsequent restarts skip the expensive Redshift
// catalog queries.
func NewRedshiftCache(ctx context.Context, db *sql.DB, opts *RedshiftCacheOptions) (*RedshiftCache, error) {
	c := &RedshiftCache{
		db:               db,
		Tables:           make(map[string]*RedshiftTable),
		DistributionKeys: make(map[string]*DistributionInfo),
		SortKeys:         make(map[string]*SortKeyInfo),
		TableStats:       make(map[string]*TableStatsInfo),
		TableSkew:        make(map[string]*TableSkewInfo),
	}

	if opts != nil {
		c.valkeyClient, c.valkeyStore = valkeyStoreFor(opts.ValkeyClient, opts.ValkeyStore)
		c.dbName = opts.DBName
		c.cacheTTL = opts.CacheTTL
	}

	if err := c.Reload(ctx); err != nil {
		return nil, err
	}

	return c, nil
}

// Reload refreshes metadata, using Valkey as a read-through cache when configured.
// On a cache hit the expensive Redshift catalog queries are skipped entirely.
// On a miss the data is loaded from Redshift and immediately persisted to Valkey.
func (c *RedshiftCache) Reload(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.valkeyClient != nil {
		if err := c.loadFromValkey(ctx); err == nil {
			return nil // cache hit — skip Redshift queries
		}
	}

	slog.Debug("loading metadata from Redshift")

	if err := c.loadTables(ctx); err != nil {
		return fmt.Errorf("failed to load tables: %w", err)
	}

	if err := c.loadDistributionKeys(ctx); err != nil {
		return fmt.Errorf("failed to load distribution keys: %w", err)
	}

	if err := c.loadSortKeys(ctx); err != nil {
		return fmt.Errorf("failed to load sort keys: %w", err)
	}

	if err := c.loadTableStats(ctx); err != nil {
		slog.Warn("failed to load table stats", "error", err)
		// Non-fatal - continue without stats
	}

	if err := c.loadTableSkew(ctx); err != nil {
		slog.Warn("failed to load table skew", "error", err)
		// Non-fatal - continue without skew
	}

	slog.Info("metadata loaded", "tables", len(c.Tables), "with_stats", len(c.TableStats))

	if c.valkeyClient != nil {
		if err := c.saveToValkey(ctx); err != nil {
			slog.Warn("failed to persist Redshift metadata to Valkey", "error", err)
		}
	}

	return nil
}

// maxRedshiftMetadataBytes caps the decompressed metadata read from Valkey.
var maxRedshiftMetadataBytes = 256 << 20 // var so tests can lower it

// loadFromValkey restores metadata from Valkey. Returns an error (cache miss or
// Valkey unavailable) so the caller can fall through to loading from Redshift.
func (c *RedshiftCache) loadFromValkey(ctx context.Context) error {
	if c.valkeyClient == nil || c.dbName == "" {
		return fmt.Errorf("valkey not configured")
	}

	key := c.store().Key("redshift-metadata:" + c.dbName)

	// The compressed value is bounded by VALKEY_MAX_VALUE_BYTES and, with
	// VALKEY_HMAC_KEY, verified; the decompressed size is bounded below.
	data, found, err := c.store().Get(ctx, key)
	if err != nil {
		slog.Warn("Valkey get failed for Redshift metadata", "key", key, "error", err)
		return fmt.Errorf("valkey get failed: %w", err)
	}
	if !found {
		slog.Debug("Redshift metadata cache miss", "key", key)
		return fmt.Errorf("cache miss")
	}

	// Decompress gzip payload written by saveToValkey.
	gr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("failed to create gzip reader for Redshift metadata: %w", err)
	}
	defer func() { _ = gr.Close() }()
	// Bound the decompressed size: a small gzip value can expand to gigabytes,
	// and anything that can write to Valkey could otherwise exhaust memory on
	// every start. Past the limit, fall through to loading from Redshift.
	raw, err := io.ReadAll(io.LimitReader(gr, int64(maxRedshiftMetadataBytes)+1))
	if err != nil {
		return fmt.Errorf("failed to decompress Redshift metadata: %w", err)
	}
	if len(raw) > maxRedshiftMetadataBytes {
		return fmt.Errorf("cached Redshift metadata exceeds %d bytes; ignoring it", maxRedshiftMetadataBytes)
	}

	var cached redshiftCacheData
	if err := json.Unmarshal(raw, &cached); err != nil {
		return fmt.Errorf("failed to unmarshal Redshift metadata: %w", err)
	}

	c.Tables = cached.Tables

	// Recompute derived maps from Tables — no DB queries required.
	_ = c.loadDistributionKeys(ctx)
	_ = c.loadSortKeys(ctx)

	slog.Info("Redshift metadata loaded from Valkey cache",
		"key", key,
		"tables", len(c.Tables),
		"cached_at", cached.CachedAt,
		"age", time.Since(cached.CachedAt).Round(time.Second),
	)
	return nil
}

// saveToValkey persists the current metadata snapshot to Valkey.
// Only Tables is serialised; derived maps are recomputed cheaply on load.
// The JSON is gzip-compressed before storage — for large clusters (50 K+ tables)
// this typically shrinks a 50 MB payload to 3–5 MB.
func (c *RedshiftCache) saveToValkey(ctx context.Context) error {
	if c.valkeyClient == nil || c.dbName == "" {
		return fmt.Errorf("valkey not configured")
	}

	snapshot := redshiftCacheData{
		Tables:   c.Tables,
		CachedAt: time.Now(),
	}

	raw, err := json.Marshal(snapshot)
	if err != nil {
		return fmt.Errorf("failed to marshal Redshift metadata: %w", err)
	}

	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(raw); err != nil {
		return fmt.Errorf("failed to compress Redshift metadata: %w", err)
	}
	if err := gz.Close(); err != nil {
		return fmt.Errorf("failed to finalise gzip for Redshift metadata: %w", err)
	}

	key := c.store().Key("redshift-metadata:" + c.dbName)

	if err := c.store().Set(ctx, key, buf.Bytes(), c.cacheTTL); err != nil {
		return fmt.Errorf("valkey set failed: %w", err)
	}

	slog.Info("Redshift metadata persisted to Valkey",
		"key", key,
		"tables", len(c.Tables),
		"json_bytes", len(raw),
		"compressed_bytes", buf.Len(),
		"ttl", c.cacheTTL,
	)
	return nil
}

// loadTables loads table and column information from pg_catalog system tables.
// Uses pg_catalog directly instead of pg_table_def (which is search_path-dependent)
// or svv_table_info (which requires superuser/pg_monitor).
func (c *RedshiftCache) loadTables(ctx context.Context) error {
	// pg_attribute in Redshift carries three extra columns not in standard PostgreSQL:
	//   attisdistkey  bool     – true if this column is the distribution key
	//   attsortkeyord smallint – sort-key position (0 = not a sort key)
	//   attencodingtype int    – compression encoding type
	// format_encoding() is a Redshift built-in that maps the encoding integer to a name.
	// All of these are accessible to any user who has USAGE on the schema.
	// reldiststyle is included here so loadDistributionKeys and loadSortKeys can
	// derive everything from the already-loaded in-memory structs without issuing
	// any per-table queries (the original N+1 pattern caused 30+ minute load times).
	query := `
		SELECT
			n.nspname                                          AS schemaname,
			c.relname                                          AS tablename,
			c.reldiststyle                                     AS diststyle,
			a.attname                                          AS columnname,
			pg_catalog.format_type(a.atttypid, a.atttypmod)   AS datatype,
			a.attnotnull                                       AS notnull,
			CASE a.attencodingtype
				WHEN 0 THEN 'none'
				ELSE pg_catalog.format_encoding(a.attencodingtype)
			END                                                AS encoding,
			a.attisdistkey                                     AS distkey,
			a.attsortkeyord                                    AS sortkey
		FROM pg_catalog.pg_attribute a
		JOIN pg_catalog.pg_class     c ON c.oid = a.attrelid
		JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
		WHERE c.relkind = 'r'
		  AND a.attnum > 0
		  AND NOT a.attisdropped
		  AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_internal', 'pg_toast')
		ORDER BY n.nspname, c.relname, a.attnum
	`

	rows, err := c.db.QueryContext(ctx, query)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()

	for rows.Next() {
		var schema, table, column, datatype, encoding string
		var distStyle, sortKey int
		var notNull, distKey bool

		if err := rows.Scan(&schema, &table, &distStyle, &column, &datatype, &notNull, &encoding, &distKey, &sortKey); err != nil {
			return err
		}

		key := schema + "." + table
		tbl, exists := c.Tables[key]
		if !exists {
			tbl = &RedshiftTable{
				Schema:    schema,
				Name:      table,
				Columns:   []RedshiftColumn{},
				DistStyle: distStyle,
			}
			c.Tables[key] = tbl
		}

		tbl.Columns = append(tbl.Columns, RedshiftColumn{
			Name:         column,
			DataType:     datatype,
			IsNullable:   !notNull,
			Encoding:     encoding,
			DistKey:      distKey,
			SortKeyOrder: sortKey,
		})
	}

	return rows.Err()
}

// loadDistributionKeys derives distribution information from the already-loaded
// table structs. No additional database queries are issued.
func (c *RedshiftCache) loadDistributionKeys(_ context.Context) error {
	for key, tbl := range c.Tables {
		distInfo := &DistributionInfo{
			Schema:         tbl.Schema,
			Table:          tbl.Name,
			DistKeyColumns: []string{},
		}

		for _, col := range tbl.Columns {
			if col.DistKey {
				distInfo.DistKeyColumns = append(distInfo.DistKeyColumns, col.Name)
			}
		}

		if len(distInfo.DistKeyColumns) > 0 {
			distInfo.DistStyle = "KEY"
		} else {
			switch tbl.DistStyle {
			case 1:
				distInfo.DistStyle = "KEY"
			case 8:
				distInfo.DistStyle = "ALL"
			default:
				distInfo.DistStyle = "EVEN"
			}
		}

		c.DistributionKeys[key] = distInfo
	}

	return nil
}

// loadSortKeys derives sort-key information from the already-loaded table structs.
// No additional database queries are issued. Sort style defaults to COMPOUND
// (the Redshift default); detecting INTERLEAVED requires svv_table_info which
// demands elevated privileges not available to the service account.
func (c *RedshiftCache) loadSortKeys(_ context.Context) error {
	for key, tbl := range c.Tables {
		sortInfo := &SortKeyInfo{
			Schema:      tbl.Schema,
			Table:       tbl.Name,
			SortColumns: []string{},
			SortKeyMap:  make(map[string]int),
		}

		type sortEntry struct {
			name  string
			order int
		}
		var entries []sortEntry
		for _, col := range tbl.Columns {
			if col.SortKeyOrder > 0 {
				entries = append(entries, sortEntry{col.Name, col.SortKeyOrder})
				sortInfo.SortKeyMap[col.Name] = col.SortKeyOrder
			}
		}

		sort.Slice(entries, func(i, j int) bool { return entries[i].order < entries[j].order })
		for _, e := range entries {
			sortInfo.SortColumns = append(sortInfo.SortColumns, e.name)
		}

		if len(sortInfo.SortColumns) > 0 {
			sortInfo.SortStyle = "COMPOUND"
		}

		c.SortKeys[key] = sortInfo
	}

	return nil
}

// loadTableStats loads approximate table statistics from pg_catalog.
// pg_class.relpages and pg_class.reltuples are populated by ANALYZE and are
// accessible to any user with USAGE on the schema — unlike svv_table_info which
// requires superuser or pg_monitor. Skew is not available via pg_catalog so it
// defaults to 1.0 (no skew).
func (c *RedshiftCache) loadTableStats(ctx context.Context) error {
	query := `
		SELECT
			n.nspname                              AS schema,
			c.relname                              AS table,
			(c.relpages * 8 / 1024)               AS size_mb,
			GREATEST(c.reltuples::bigint, 0)       AS row_count
		FROM pg_catalog.pg_class     c
		JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
		WHERE c.relkind = 'r'
		  AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_internal', 'pg_toast')
	`

	rows, err := c.db.QueryContext(ctx, query)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()

	for rows.Next() {
		var schema, table string
		var sizeMB, rowCount int64

		if err := rows.Scan(&schema, &table, &sizeMB, &rowCount); err != nil {
			return err
		}

		key := schema + "." + table
		c.TableStats[key] = &TableStatsInfo{
			Schema:   schema,
			Table:    table,
			SizeMB:   sizeMB,
			RowCount: rowCount,
			SkewRows: 1.0, // not available without svv_table_info
		}
	}

	return rows.Err()
}

// loadTableSkew loads table skew information at startup
func (c *RedshiftCache) loadTableSkew(ctx context.Context) error {
	// For each table with stats, calculate skew from the skew_rows metric
	// This is faster than querying stv_blocklist for each table
	for key, stats := range c.TableStats {
		skewRatio := stats.SkewRows
		if skewRatio < 1.0 {
			skewRatio = 1.0
		}

		c.TableSkew[key] = &TableSkewInfo{
			Schema:    stats.Schema,
			Table:     stats.Table,
			RowCount:  stats.RowCount,
			SkewRatio: skewRatio,
		}
	}

	return nil
}

// GetTable returns a table by key
func (c *RedshiftCache) GetTable(key string) *RedshiftTable {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.Tables[key]
}

// GetDistributionInfo returns distribution info for a table
func (c *RedshiftCache) GetDistributionInfo(key string) *DistributionInfo {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.DistributionKeys[key]
}

// GetSortKeyInfo returns sort key info for a table
func (c *RedshiftCache) GetSortKeyInfo(key string) *SortKeyInfo {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.SortKeys[key]
}

// GetTableStats returns table statistics by key
func (c *RedshiftCache) GetTableStats(key string) *TableStatsInfo {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.TableStats[key]
}

// GetTableSkew returns cached table skew information
func (c *RedshiftCache) GetTableSkew(key string) *TableSkewInfo {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.TableSkew[key]
}

// store returns the Valkey store. A cache built without options (as tests
// do) gets one with the default prefix and no signing. It is not stored, so
// concurrent callers never race on the field.
func (c *RedshiftCache) store() *vstore.Store {
	if c.valkeyStore == nil {
		return vstore.New(c.valkeyClient, vstore.Options{})
	}
	return c.valkeyStore
}
