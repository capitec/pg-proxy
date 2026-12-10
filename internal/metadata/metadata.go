package metadata

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"pgproxy/internal/cache/vstore"
	"pgproxy/internal/config"

	"github.com/redis/go-redis/v9"
)

// Column represents a table column
type Column struct {
	Name       string
	DataType   string
	IsNullable bool
	Default    *string
	Position   int
}

// Table represents a database table
type Table struct {
	Schema  string
	Name    string
	Columns []Column
}

// Index represents a database index
type Index struct {
	Schema     string
	Table      string
	Name       string
	Columns    []string
	IsUnique   bool
	IsPrimary  bool
	Definition string
}

// TableStats represents table statistics
type TableStats struct {
	Schema          string
	Table           string
	RowEstimate     int64
	TotalBytes      int64
	IndexBytes      int64
	DeadTuples      int64
	LastVacuum      *string
	LastAnalyze     *string
	LastAutoVacuum  *string
	LastAutoAnalyze *string
}

// ColumnStats represents column statistics
type ColumnStats struct {
	Schema         string
	Table          string
	Column         string
	NullFraction   float64
	DistinctValues float64
}

// PGSetting represents a PostgreSQL configuration setting
type PGSetting struct {
	Name    string
	Value   string
	Unit    *string
	Context string
}

// Cache holds all preloaded metadata
type Cache struct {
	mu sync.RWMutex
	db *sql.DB

	// The maps below are replaced as a whole under mu and never mutated after
	// publication. Read them through Snapshot or the Get* accessors, never by
	// field access, while the cache can be reloaded concurrently.
	Tables      map[string]*Table       // key: "schema.table"
	Indexes     map[string][]*Index     // key: "schema.table" -> indexes
	TableStats  map[string]*TableStats  // key: "schema.table"
	ColumnStats map[string]*ColumnStats // key: "schema.table.column"
	Settings    map[string]*PGSetting   // key: setting name

	// colStatsByTable indexes ColumnStats by table, rebuilt on publish.
	colStatsByTable map[tableRef][]*ColumnStats

	// Valkey caching support
	valkeyClient redis.UniversalClient
	valkeyStore  *vstore.Store
	dbName       string
	cacheTTL     time.Duration

	// Refresh tracking (loadedAt is read/written under mu)
	loadedAt   time.Time
	refreshing atomic.Bool // prevents concurrent background refreshes
}

// CacheOptions holds optional configuration for metadata cache
type CacheOptions struct {
	ValkeyClient redis.UniversalClient // Optional Valkey client for persistence
	// ValkeyStore, when set, replaces ValkeyClient: keys take its prefix and
	// values are signed and size-checked as it is configured. With only
	// ValkeyClient, the default prefix and no signing are used.
	ValkeyStore  *vstore.Store
	DatabaseName string        // Database name for cache keys
	CacheTTL     time.Duration // TTL for cached data (default: 1 hour)
}

// NewCache creates a new metadata cache and loads all metadata
func NewCache(ctx context.Context, db *sql.DB) (*Cache, error) {
	return NewCacheWithOptions(ctx, db, nil)
}

// NewCacheWithOptions creates a new metadata cache with optional Valkey support
func NewCacheWithOptions(ctx context.Context, db *sql.DB, opts *CacheOptions) (*Cache, error) {
	c := &Cache{
		db:          db,
		Tables:      make(map[string]*Table),
		Indexes:     make(map[string][]*Index),
		TableStats:  make(map[string]*TableStats),
		ColumnStats: make(map[string]*ColumnStats),
		Settings:    make(map[string]*PGSetting),
		cacheTTL:    config.DefaultMetadataCacheTTL,
	}

	// Configure Valkey if provided
	if opts != nil {
		c.valkeyClient, c.valkeyStore = valkeyStoreFor(opts.ValkeyClient, opts.ValkeyStore)
		c.dbName = opts.DatabaseName
		// Always use opts.CacheTTL (including 0 to disable caching)
		c.cacheTTL = opts.CacheTTL
	}

	// If no database name provided but Valkey is configured, query the actual connected database
	if c.valkeyClient != nil && c.dbName == "" {
		actualDB, err := queryCurrentDatabase(ctx, db)
		if err == nil {
			c.dbName = actualDB
			slog.Debug("detected actual connected database for caching", "database", actualDB)
		} else {
			slog.Debug("could not detect connected database", "error", err)
		}
	}

	// Try to load from Valkey first
	if c.valkeyClient != nil && c.dbName != "" {
		if err := c.loadFromValkey(ctx); err == nil {
			c.loadedAt = time.Now()
			slog.Info("agent metadata loaded from Valkey cache",
				"database", c.dbName,
				"tables", c.TableCount(),
				"indexes", c.countIndexes(),
			)
			return c, nil
		}
		slog.Debug("Valkey cache miss for agent metadata, loading from database")
	}

	// Load from database
	if err := c.Reload(ctx); err != nil {
		return nil, err
	}

	// Save to Valkey for next time
	if c.valkeyClient != nil && c.dbName != "" {
		slog.Debug("attempting to save metadata to Valkey",
			"database", c.dbName,
			"tables", c.TableCount(),
		)
		if err := c.saveToValkey(ctx); err != nil {
			slog.Warn("failed to cache agent metadata to Valkey",
				"database", c.dbName,
				"error", err,
			)
		} else {
			slog.Info("successfully saved metadata to Valkey",
				"database", c.dbName,
				"tables", c.TableCount(),
			)
		}
	} else {
		slog.Debug("not saving to Valkey",
			"valkey_client_nil", c.valkeyClient == nil,
			"dbName_empty", c.dbName == "",
		)
	}

	return c, nil
}

// Snapshot is a consistent, read-only view of the cache's maps. The maps are
// never mutated after publication, so a Snapshot stays valid while the cache
// is reloaded; callers must not modify them.
type Snapshot struct {
	Tables      map[string]*Table
	Indexes     map[string][]*Index
	TableStats  map[string]*TableStats
	ColumnStats map[string]*ColumnStats
	Settings    map[string]*PGSetting
}

// Snapshot returns the current maps under the read lock.
func (c *Cache) Snapshot() Snapshot {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return Snapshot{
		Tables:      c.Tables,
		Indexes:     c.Indexes,
		TableStats:  c.TableStats,
		ColumnStats: c.ColumnStats,
		Settings:    c.Settings,
	}
}

// TableCount returns the number of cached tables.
func (c *Cache) TableCount() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.Tables)
}

// publish atomically replaces all maps (and optionally the load time).
func (c *Cache) publish(s Snapshot, loadedAt time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.Tables = s.Tables
	c.Indexes = s.Indexes
	c.TableStats = s.TableStats
	c.ColumnStats = s.ColumnStats
	c.Settings = s.Settings
	c.colStatsByTable = indexColumnStats(s.ColumnStats)
	if !loadedAt.IsZero() {
		c.loadedAt = loadedAt
	}
}

// Reload refreshes all metadata from the database.
//
// It loads into a private staging cache without holding c.mu, and publishes
// the result only if every loader succeeds. Readers are never blocked for the
// duration of the catalog queries, never see half-filled maps, and a failed
// or timed-out reload leaves the previous metadata in place.
func (c *Cache) Reload(ctx context.Context) error {
	slog.Debug("loading metadata from PostgreSQL")

	staging := &Cache{db: c.db}

	if err := staging.loadTables(ctx); err != nil {
		return fmt.Errorf("loading tables: %w", err)
	}

	if err := staging.loadIndexes(ctx); err != nil {
		return fmt.Errorf("loading indexes: %w", err)
	}

	if err := staging.loadTableStats(ctx); err != nil {
		return fmt.Errorf("loading table stats: %w", err)
	}

	if err := staging.loadColumnStats(ctx); err != nil {
		return fmt.Errorf("loading column stats: %w", err)
	}

	if err := staging.loadSettings(ctx); err != nil {
		return fmt.Errorf("loading settings: %w", err)
	}

	snap := Snapshot{
		Tables:      staging.Tables,
		Indexes:     staging.Indexes,
		TableStats:  staging.TableStats,
		ColumnStats: staging.ColumnStats,
		Settings:    staging.Settings,
	}
	c.publish(snap, time.Now())

	slog.Info("metadata loaded",
		"tables", len(snap.Tables),
		"indexes", countIndexes(snap.Indexes),
		"settings", len(snap.Settings))

	return nil
}

// isStale returns true when the full TTL has elapsed — the cache must be refreshed
// before use (synchronous refresh required).
func (c *Cache) isStale(ttl time.Duration) bool {
	if ttl <= 0 {
		return false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return !c.loadedAt.IsZero() && time.Since(c.loadedAt) >= ttl
}

// needsRefresh returns true when more than 80% of the TTL has elapsed — a background
// refresh should be triggered while the cache is still served to callers.
func (c *Cache) needsRefresh(ttl time.Duration) bool {
	if ttl <= 0 {
		return false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return !c.loadedAt.IsZero() && time.Since(c.loadedAt) > time.Duration(float64(ttl)*0.8)
}

// Refresh reloads metadata from PostgreSQL and updates the Valkey cache.
// loadedAt is updated inside Reload (under c.mu) on success.
func (c *Cache) Refresh(ctx context.Context) error {
	if err := c.Reload(ctx); err != nil {
		return fmt.Errorf("metadata reload failed: %w", err)
	}
	if c.valkeyClient != nil && c.dbName != "" {
		if err := c.saveToValkey(ctx); err != nil {
			// Non-fatal: in-memory cache is fresh even if Valkey write fails
			slog.Warn("failed to update Valkey after metadata refresh",
				"database", c.dbName,
				"error", err,
			)
		}
	}
	return nil
}

func (c *Cache) countIndexes() int {
	return countIndexes(c.Snapshot().Indexes)
}

func countIndexes(indexes map[string][]*Index) int {
	count := 0
	for _, idxs := range indexes {
		count += len(idxs)
	}
	return count
}

func (c *Cache) loadTables(ctx context.Context) error {
	query := `
		SELECT
			table_schema,
			table_name,
			column_name,
			data_type,
			is_nullable,
			column_default,
			ordinal_position
		FROM information_schema.columns
		WHERE table_schema NOT IN ('pg_catalog', 'information_schema')
		ORDER BY table_schema, table_name, ordinal_position
	`

	rows, err := c.db.QueryContext(ctx, query)
	if err != nil {
		return err
	}
	defer func() {
		if err := rows.Close(); err != nil {
			slog.Warn("failed to close rows", "error", err)
		}
	}()

	c.Tables = make(map[string]*Table)

	for rows.Next() {
		// Check for context cancellation during iteration
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		var schema, tableName, colName, dataType, isNullable string
		var colDefault *string
		var position int

		if err := rows.Scan(&schema, &tableName, &colName, &dataType, &isNullable, &colDefault, &position); err != nil {
			return err
		}

		key := schema + "." + tableName
		table, exists := c.Tables[key]
		if !exists {
			table = &Table{Schema: schema, Name: tableName}
			c.Tables[key] = table
		}

		table.Columns = append(table.Columns, Column{
			Name:       colName,
			DataType:   dataType,
			IsNullable: isNullable == "YES",
			Default:    colDefault,
			Position:   position,
		})
	}

	return rows.Err()
}

func (c *Cache) loadIndexes(ctx context.Context) error {
	query := `
		SELECT
			schemaname,
			tablename,
			indexname,
			indexdef
		FROM pg_indexes
		WHERE schemaname NOT IN ('pg_catalog', 'information_schema')
		ORDER BY schemaname, tablename, indexname
	`

	rows, err := c.db.QueryContext(ctx, query)
	if err != nil {
		return err
	}
	defer func() {
		if err := rows.Close(); err != nil {
			slog.Warn("failed to close rows", "error", err)
		}
	}()

	c.Indexes = make(map[string][]*Index)

	for rows.Next() {
		// Check for context cancellation during iteration
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		var schema, tableName, indexName, indexDef string
		if err := rows.Scan(&schema, &tableName, &indexName, &indexDef); err != nil {
			return err
		}

		key := schema + "." + tableName
		idx := &Index{
			Schema:     schema,
			Table:      tableName,
			Name:       indexName,
			Definition: indexDef,
			IsUnique:   strings.Contains(indexDef, "UNIQUE"),
			IsPrimary:  strings.HasSuffix(indexName, "_pkey"),
			Columns:    parseIndexColumns(indexDef),
		}

		c.Indexes[key] = append(c.Indexes[key], idx)
	}

	return rows.Err()
}

func parseIndexColumns(indexDef string) []string {
	// Extract columns from "CREATE INDEX ... ON table (col1, col2)"
	start := strings.LastIndex(indexDef, "(")
	end := strings.LastIndex(indexDef, ")")
	if start == -1 || end == -1 || end <= start {
		return nil
	}

	colsPart := indexDef[start+1 : end]
	parts := strings.Split(colsPart, ",")
	cols := make([]string, 0, len(parts))
	for _, p := range parts {
		col := strings.TrimSpace(p)
		// Remove any ASC/DESC or other modifiers
		if spaceIdx := strings.Index(col, " "); spaceIdx != -1 {
			col = col[:spaceIdx]
		}
		cols = append(cols, col)
	}
	return cols
}

func (c *Cache) loadTableStats(ctx context.Context) error {
	query := `
		SELECT
			schemaname,
			relname,
			n_live_tup,
			n_dead_tup,
			last_vacuum::text,
			last_analyze::text,
			last_autovacuum::text,
			last_autoanalyze::text
		FROM pg_stat_user_tables
	`

	rows, err := c.db.QueryContext(ctx, query)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := rows.Close(); cerr != nil {
			slog.Warn("failed to close rows", "error", cerr)
		}
	}()

	c.TableStats = make(map[string]*TableStats)

	for rows.Next() {
		// Check for context cancellation during iteration
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		var schema, tableName string
		var liveTup, deadTup int64
		var lastVacuum, lastAnalyze, lastAutoVacuum, lastAutoAnalyze *string

		if err = rows.Scan(&schema, &tableName, &liveTup, &deadTup,
			&lastVacuum, &lastAnalyze, &lastAutoVacuum, &lastAutoAnalyze); err != nil {
			return err
		}

		key := schema + "." + tableName
		c.TableStats[key] = &TableStats{
			Schema:          schema,
			Table:           tableName,
			RowEstimate:     liveTup,
			DeadTuples:      deadTup,
			LastVacuum:      lastVacuum,
			LastAnalyze:     lastAnalyze,
			LastAutoVacuum:  lastAutoVacuum,
			LastAutoAnalyze: lastAutoAnalyze,
		}
	}

	// Get table sizes
	sizeQuery := `
		SELECT
			schemaname,
			tablename,
			pg_total_relation_size(schemaname || '.' || tablename) as total_bytes,
			pg_indexes_size(schemaname || '.' || tablename) as index_bytes
		FROM pg_tables
		WHERE schemaname NOT IN ('pg_catalog', 'information_schema')
	`

	sizeRows, err := c.db.QueryContext(ctx, sizeQuery)
	if err != nil {
		// Not fatal, just log
		slog.Warn("could not load table sizes", "error", err)
		return rows.Err()
	}
	defer func() {
		if err := sizeRows.Close(); err != nil {
			slog.Warn("failed to close size rows", "error", err)
		}
	}()

	for sizeRows.Next() {
		// Check for context cancellation during iteration
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		var schema, tableName string
		var totalBytes, indexBytes int64

		if err := sizeRows.Scan(&schema, &tableName, &totalBytes, &indexBytes); err != nil {
			continue
		}

		key := schema + "." + tableName
		if stats, ok := c.TableStats[key]; ok {
			stats.TotalBytes = totalBytes
			stats.IndexBytes = indexBytes
		}
	}

	return rows.Err()
}

// columnStatsQuery reads per-column planner statistics. It deliberately does
// not select most_common_vals or histogram_bounds: those are samples of the
// stored values themselves, and nothing here needs them.
const columnStatsQuery = `
		SELECT
			schemaname,
			tablename,
			attname,
			null_frac,
			n_distinct
		FROM pg_stats
		WHERE schemaname NOT IN ('pg_catalog', 'information_schema')
	`

func (c *Cache) loadColumnStats(ctx context.Context) error {
	rows, err := c.db.QueryContext(ctx, columnStatsQuery)
	if err != nil {
		return err
	}
	defer func() {
		if err := rows.Close(); err != nil {
			slog.Warn("failed to close rows", "error", err)
		}
	}()

	c.ColumnStats = make(map[string]*ColumnStats)

	for rows.Next() {
		// Check for context cancellation during iteration
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		var schema, tableName, colName string
		var nullFrac, nDistinct float64

		if err := rows.Scan(&schema, &tableName, &colName, &nullFrac, &nDistinct); err != nil {
			return err
		}

		key := schema + "." + tableName + "." + colName
		c.ColumnStats[key] = &ColumnStats{
			Schema:         schema,
			Table:          tableName,
			Column:         colName,
			NullFraction:   nullFrac,
			DistinctValues: nDistinct,
		}
	}

	return rows.Err()
}

func (c *Cache) loadSettings(ctx context.Context) error {
	query := `
		SELECT name, setting, unit, context
		FROM pg_settings
		WHERE name IN (
			'work_mem',
			'effective_cache_size',
			'random_page_cost',
			'seq_page_cost',
			'cpu_tuple_cost',
			'cpu_index_tuple_cost',
			'cpu_operator_cost',
			'parallel_tuple_cost',
			'parallel_setup_cost',
			'max_parallel_workers_per_gather',
			'enable_seqscan',
			'enable_indexscan',
			'enable_bitmapscan',
			'enable_hashjoin',
			'enable_mergejoin',
			'enable_nestloop'
		)
	`

	rows, err := c.db.QueryContext(ctx, query)
	if err != nil {
		return err
	}
	defer func() {
		if err := rows.Close(); err != nil {
			slog.Warn("failed to close rows", "error", err)
		}
	}()

	c.Settings = make(map[string]*PGSetting)

	for rows.Next() {
		// Check for context cancellation during iteration
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		var name, value, context string
		var unit *string

		if err := rows.Scan(&name, &value, &unit, &context); err != nil {
			return err
		}

		c.Settings[name] = &PGSetting{
			Name:    name,
			Value:   value,
			Unit:    unit,
			Context: context,
		}
	}

	return rows.Err()
}

// GetTable returns a table by schema.table key
func (c *Cache) GetTable(key string) *Table {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.Tables[key]
}

// GetIndexes returns indexes for a table
func (c *Cache) GetIndexes(tableKey string) []*Index {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.Indexes[tableKey]
}

// GetTableStats returns stats for a table
func (c *Cache) GetTableStats(tableKey string) *TableStats {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.TableStats[tableKey]
}

// tableRef names a table by its parts. "schema.table" keys are ambiguous
// when a name contains a dot.
type tableRef struct{ schema, table string }

// indexColumnStats groups column statistics by table, each group sorted by
// column name.
func indexColumnStats(all map[string]*ColumnStats) map[tableRef][]*ColumnStats {
	out := make(map[tableRef][]*ColumnStats)
	for _, st := range all {
		ref := tableRef{st.Schema, st.Table}
		out[ref] = append(out[ref], st)
	}
	for _, cols := range out {
		sort.Slice(cols, func(i, j int) bool { return cols[i].Column < cols[j].Column })
	}
	return out
}

// ColumnStatsForTable returns the statistics of every column of one table,
// sorted by column name. The slice must not be modified.
func (c *Cache) ColumnStatsForTable(schema, table string) []*ColumnStats {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.colStatsByTable == nil && len(c.ColumnStats) > 0 {
		// A cache that was not published (built directly, as in tests).
		return indexColumnStats(c.ColumnStats)[tableRef{schema, table}]
	}
	return c.colStatsByTable[tableRef{schema, table}]
}

// GetColumnStats returns stats for a column
func (c *Cache) GetColumnStats(columnKey string) *ColumnStats {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.ColumnStats[columnKey]
}

// GetAllTables returns all tables
func (c *Cache) GetAllTables() []*Table {
	c.mu.RLock()
	defer c.mu.RUnlock()
	tables := make([]*Table, 0, len(c.Tables))
	for _, t := range c.Tables {
		tables = append(tables, t)
	}
	return tables
}

// GetAllSettings returns all cached settings
func (c *Cache) GetAllSettings() map[string]*PGSetting {
	c.mu.RLock()
	defer c.mu.RUnlock()
	// Return a copy
	result := make(map[string]*PGSetting, len(c.Settings))
	for k, v := range c.Settings {
		result[k] = v
	}
	return result
}

// GetDB returns the database connection associated with this cache
// This is the connection to the specific database that this cache represents
func (c *Cache) GetDB() *sql.DB {
	return c.db
}

// GetDatabaseName returns the database name this cache is for
func (c *Cache) GetDatabaseName() string {
	return c.dbName
}

// cacheData is the serializable representation of Cache for Valkey storage
type cacheData struct {
	Tables      map[string]*Table       `json:"tables"`
	Indexes     map[string][]*Index     `json:"indexes"`
	TableStats  map[string]*TableStats  `json:"table_stats"`
	ColumnStats map[string]*ColumnStats `json:"column_stats"`
	Settings    map[string]*PGSetting   `json:"settings"`
	CachedAt    time.Time               `json:"cached_at"`
}

// valkeyKey is the Valkey key for this database's metadata.
func (c *Cache) valkeyKey() string {
	return c.store().Key("agent-metadata:" + c.dbName)
}

// valkeyStoreFor returns the client and store to use given the optional
// client and store options: the store wins; a bare client gets a store with
// the default prefix and no signing.
func valkeyStoreFor(client redis.UniversalClient, store *vstore.Store) (redis.UniversalClient, *vstore.Store) {
	if store != nil {
		return store.Client(), store
	}
	if client != nil {
		return client, vstore.New(client, vstore.Options{})
	}
	return nil, nil
}

// loadFromValkey attempts to load metadata from Valkey cache
func (c *Cache) loadFromValkey(ctx context.Context) error {
	if c.valkeyClient == nil || c.dbName == "" {
		return fmt.Errorf("valkey not configured")
	}

	key := c.valkeyKey()

	slog.Debug("attempting to load metadata from Valkey",
		"database", c.dbName,
		"key", key,
	)

	// Size-bounded and, with VALKEY_HMAC_KEY, verified: an over-size or
	// unverifiable value is a miss and the metadata is loaded live.
	data, found, err := c.store().Get(ctx, key)
	if err != nil {
		slog.Warn("Valkey get failed", "database", c.dbName, "key", key, "error", err)
		return fmt.Errorf("valkey get failed: %w", err)
	}
	if !found {
		slog.Debug("Valkey cache miss", "database", c.dbName, "key", key)
		return fmt.Errorf("cache miss")
	}

	slog.Debug("Valkey data retrieved",
		"database", c.dbName,
		"size_bytes", len(data),
	)

	var cached cacheData
	if err := json.Unmarshal(data, &cached); err != nil {
		return fmt.Errorf("failed to unmarshal cached data: %w", err)
	}

	// Restore to cache. loadedAt is left to the caller.
	c.publish(Snapshot{
		Tables:      cached.Tables,
		Indexes:     cached.Indexes,
		TableStats:  cached.TableStats,
		ColumnStats: cached.ColumnStats,
		Settings:    cached.Settings,
	}, time.Time{})

	slog.Debug("agent metadata cache hit",
		"database", c.dbName,
		"cached_at", cached.CachedAt,
		"age", time.Since(cached.CachedAt),
	)

	return nil
}

// saveToValkey saves metadata to Valkey cache
func (c *Cache) saveToValkey(ctx context.Context) error {
	if c.valkeyClient == nil || c.dbName == "" {
		return fmt.Errorf("valkey not configured")
	}

	snap := c.Snapshot()
	data := cacheData{
		Tables:      snap.Tables,
		Indexes:     snap.Indexes,
		TableStats:  snap.TableStats,
		ColumnStats: snap.ColumnStats,
		Settings:    snap.Settings,
		CachedAt:    time.Now(),
	}

	jsonData, err := json.Marshal(data)
	if err != nil {
		return fmt.Errorf("failed to marshal cache data: %w", err)
	}

	key := c.valkeyKey()

	slog.Info("writing metadata to Valkey",
		"database", c.dbName,
		"key", key,
		"size_bytes", len(jsonData),
		"ttl", c.cacheTTL,
	)

	if err := c.store().Set(ctx, key, jsonData, c.cacheTTL); err != nil {
		return fmt.Errorf("valkey set failed: %w", err)
	}

	slog.Info("agent metadata successfully written to Valkey",
		"database", c.dbName,
		"key", key,
		"tables", len(snap.Tables),
		"indexes", countIndexes(snap.Indexes),
	)

	return nil
}

// InvalidateValkey removes the cached metadata from Valkey
// Call this after DDL operations (CREATE/DROP TABLE, ALTER TABLE, etc.)
func (c *Cache) InvalidateValkey(ctx context.Context) error {
	if c.valkeyClient == nil || c.dbName == "" {
		return nil // Nothing to invalidate
	}

	key := c.valkeyKey()
	if err := c.valkeyClient.Del(ctx, key).Err(); err != nil {
		return fmt.Errorf("valkey del failed: %w", err)
	}

	slog.Info("agent metadata cache invalidated", "database", c.dbName)
	return nil
}

// queryCurrentDatabase queries PostgreSQL to get the actual connected database name
// This is used when database name is not provided in configuration
func queryCurrentDatabase(ctx context.Context, db *sql.DB) (string, error) {
	var dbName string
	err := db.QueryRowContext(ctx, "SELECT current_database()").Scan(&dbName)
	if err != nil {
		return "", fmt.Errorf("failed to query current database: %w", err)
	}
	return dbName, nil
}

// store returns the Valkey store. A cache built without options (as tests
// do) gets one with the default prefix and no signing. It is not stored, so
// concurrent callers never race on the field.
func (c *Cache) store() *vstore.Store {
	if c.valkeyStore == nil {
		return vstore.New(c.valkeyClient, vstore.Options{})
	}
	return c.valkeyStore
}
