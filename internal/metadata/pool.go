package metadata

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"pgproxy/internal/cache/vstore"
	"pgproxy/internal/config"
	"pgproxy/internal/pgauth"

	"github.com/redis/go-redis/v9"
	"golang.org/x/sync/singleflight"
)

// DefaultMaxCachedDatabases bounds how many databases' metadata the pool
// keeps (each with its own connection pool) when PoolOptions does not say.
const DefaultMaxCachedDatabases = 1000

// metadataLoadTimeout bounds one metadata load or refresh. Loads run detached
// from the caller that started them, because other callers share the result.
const metadataLoadTimeout = 30 * time.Second

// CachePool manages metadata caches for multiple databases
// Each database gets its own cache and database connection
type CachePool struct {
	mu             sync.RWMutex
	caches         map[string]*Cache        // key: database name
	lastUsed       map[string]*atomic.Int64 // key: database name -> unix nanos of last lookup
	connections    map[string]*sql.DB       // key: database name -> dedicated connection
	baseConnString string                   // Base connection string (will replace database part)
	valkeyClient   redis.UniversalClient
	valkeyStore    *vstore.Store
	cacheTTL       time.Duration
	maxDatabases   int
	cfg            *config.Config // Optional configuration for IAM auth and other settings (can be nil)

	// loads and refreshes collapse concurrent work for the same database:
	// a burst of new connections to one database loads its metadata once.
	loads     singleflight.Group
	refreshes singleflight.Group

	// load creates a database's cache; tests replace it.
	load func(ctx context.Context, dbName string) (*Cache, error)
}

// PoolOptions holds configuration for the cache pool
type PoolOptions struct {
	ValkeyClient redis.UniversalClient // Optional Valkey client for persistence
	// ValkeyStore, when set, replaces ValkeyClient (see CacheOptions).
	ValkeyStore  *vstore.Store
	CacheTTL     time.Duration  // TTL for cached data (default: 1 hour)
	Config       *config.Config // Configuration for IAM auth and other settings
	MaxDatabases int            // Databases kept before the least recently used is evicted (0 = DefaultMaxCachedDatabases)
}

// NewCachePool creates a new metadata cache pool
// baseConnString should be a PostgreSQL connection URL (database will be replaced per-connection)
func NewCachePool(baseConnString string, opts *PoolOptions) *CachePool {
	pool := &CachePool{
		caches:         make(map[string]*Cache),
		lastUsed:       make(map[string]*atomic.Int64),
		connections:    make(map[string]*sql.DB),
		baseConnString: baseConnString,
		cacheTTL:       config.DefaultMetadataCacheTTL,
		maxDatabases:   DefaultMaxCachedDatabases,
	}
	pool.load = pool.loadCache

	if opts != nil {
		pool.valkeyClient, pool.valkeyStore = valkeyStoreFor(opts.ValkeyClient, opts.ValkeyStore)
		// Always use opts.CacheTTL (including 0 to disable caching)
		pool.cacheTTL = opts.CacheTTL
		pool.cfg = opts.Config
		if opts.MaxDatabases > 0 {
			pool.maxDatabases = opts.MaxDatabases
		}
	}

	return pool
}

// GetCacheForDatabase returns the metadata cache for a specific database
// If the cache doesn't exist yet, it will be created and loaded (lazy loading)
func (p *CachePool) GetCacheForDatabase(ctx context.Context, dbName string) (*Cache, error) {
	if dbName == "" {
		return nil, fmt.Errorf("database name is required")
	}

	// Fast path: check if cache already exists
	p.mu.RLock()
	cache, ok := p.caches[dbName]
	if used := p.lastUsed[dbName]; ok && used != nil {
		used.Store(time.Now().UnixNano())
	}
	p.mu.RUnlock()
	if ok {
		slog.Debug("using existing metadata cache", "database", dbName, "tables", cache.TableCount())
		if p.cacheTTL > 0 {
			if cache.isStale(p.cacheTTL) {
				// TTL fully elapsed — refresh before returning stale data. Concurrent
				// callers share one refresh; on failure or timeout the stale cache is served.
				slog.Info("metadata cache TTL expired, refreshing synchronously", "database", dbName)
				if err := p.refreshShared(ctx, dbName, cache); err != nil {
					slog.Warn("synchronous metadata refresh failed, serving stale cache",
						"database", dbName,
						"error", err,
					)
				}
			} else if cache.needsRefresh(p.cacheTTL) {
				// >80% of TTL elapsed — refresh in background, serve current data now
				go p.backgroundRefresh(dbName, cache) //nolint:gosec // G118: the refresh is meant to outlive the lookup that triggers it; it sets its own timeout
			}
		}
		return cache, nil
	}

	// Slow path: load once per database, without holding p.mu, so a slow or
	// unreachable database never blocks lookups for the others.
	ch := p.loads.DoChan(dbName, func() (any, error) {
		p.mu.RLock()
		existing, ok := p.caches[dbName]
		p.mu.RUnlock()
		if ok {
			return existing, nil
		}
		loadCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), metadataLoadTimeout)
		defer cancel()
		c, err := p.load(loadCtx, dbName)
		if err != nil {
			return nil, err
		}
		p.store(dbName, c)
		return c, nil
	})
	select {
	case r := <-ch:
		if r.Err != nil {
			return nil, r.Err
		}
		c, ok := r.Val.(*Cache)
		if !ok {
			return nil, fmt.Errorf("metadata load for %s returned %T, not *Cache", dbName, r.Val)
		}
		return c, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// refreshShared runs one synchronous refresh per database at a time and
// waits for it, or for ctx, whichever comes first.
func (p *CachePool) refreshShared(ctx context.Context, dbName string, cache *Cache) error {
	ch := p.refreshes.DoChan(dbName, func() (any, error) {
		refreshCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), metadataLoadTimeout)
		defer cancel()
		return nil, cache.Refresh(refreshCtx)
	})
	select {
	case r := <-ch:
		return r.Err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// store adds a loaded cache, evicting the least recently used database (and
// closing its connection pool) when the pool is full.
func (p *CachePool) store(dbName string, cache *Cache) {
	p.mu.Lock()
	defer p.mu.Unlock()

	var toClose []*sql.DB
	for len(p.caches) >= p.maxDatabases {
		oldest, oldestAt := "", int64(0)
		for name, at := range p.lastUsed {
			if t := at.Load(); oldest == "" || t < oldestAt {
				oldest, oldestAt = name, t
			}
		}
		if oldest == "" {
			break
		}
		delete(p.caches, oldest)
		delete(p.lastUsed, oldest)
		if conn, ok := p.connections[oldest]; ok {
			toClose = append(toClose, conn)
			delete(p.connections, oldest)
		}
		slog.Info("evicted least recently used metadata cache", "database", oldest, "max_databases", p.maxDatabases)
	}

	p.caches[dbName] = cache
	used := &atomic.Int64{}
	used.Store(time.Now().UnixNano())
	p.lastUsed[dbName] = used

	slog.Info("metadata cache created and stored in pool",
		"database", dbName,
		"tables", cache.TableCount(),
		"indexes", cache.countIndexes(),
		"total_cached_databases", len(p.caches),
	)

	// sql.DB.Close waits for queries already running; do it off the lock.
	for _, conn := range toClose {
		go func(c *sql.DB) { _ = c.Close() }(conn)
	}
}

// loadCache connects to dbName and loads its metadata (from Valkey when cached).
func (p *CachePool) loadCache(ctx context.Context, dbName string) (*Cache, error) {
	slog.Info("creating metadata cache for database",
		"database", dbName,
		"valkey_enabled", p.valkeyClient != nil,
	)

	// Create SQL connection for this specific database
	dbConn, err := p.getConnectionForDatabase(ctx, dbName)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to database %s: %w", dbName, err)
	}

	// Create cache options
	var opts *CacheOptions
	if p.valkeyClient != nil {
		opts = &CacheOptions{
			ValkeyStore:  p.valkeyStore,
			DatabaseName: dbName,
			CacheTTL:     p.cacheTTL,
		}
	} else {
		slog.Warn("no Valkey client available for new database cache",
			"database", dbName,
		)
	}

	// Create and load cache
	slog.Debug("calling NewCacheWithOptions",
		"database", dbName,
		"has_valkey", opts != nil && opts.ValkeyStore != nil,
	)
	cache, err := NewCacheWithOptions(ctx, dbConn, opts)
	if err != nil {
		return nil, fmt.Errorf("failed to create cache for database %s: %w", dbName, err)
	}
	return cache, nil
}

// getConnectionForDatabase gets or creates a database connection for the specified database.
// Callers for the same database are serialised by p.loads.
func (p *CachePool) getConnectionForDatabase(ctx context.Context, dbName string) (*sql.DB, error) {
	// Check if we already have a connection for this database
	p.mu.RLock()
	conn, ok := p.connections[dbName]
	p.mu.RUnlock()
	if ok {
		// Verify connection is still alive
		if err := conn.PingContext(ctx); err == nil {
			return conn, nil
		}
		// Connection is dead, remove it
		slog.Warn("database connection died, recreating", "database", dbName)
		_ = conn.Close()
		p.mu.Lock()
		if p.connections[dbName] == conn {
			delete(p.connections, dbName)
		}
		p.mu.Unlock()
	}

	// Build connection string for this database
	connStr, err := replaceDatabaseInURL(p.baseConnString, dbName)
	if err != nil {
		return nil, fmt.Errorf("failed to build connection string: %w", err)
	}

	db, err := p.openMetadataDB(ctx, connStr)
	if err != nil {
		return nil, fmt.Errorf("failed to open database connection: %w", err)
	}

	// Set conservative connection pool limits for metadata queries
	db.SetMaxOpenConns(2)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(5 * time.Minute)
	db.SetConnMaxIdleTime(1 * time.Minute)

	// Verify connection works
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("failed to ping database %s: %w", dbName, err)
	}

	// Cache the connection
	p.mu.Lock()
	p.connections[dbName] = db
	p.mu.Unlock()

	slog.Debug("created database connection for metadata",
		"database", dbName,
		"iam_auth", p.cfg != nil && p.cfg.PostgreSQLIAMAuth,
	)

	return db, nil
}

// openMetadataDB opens the per-database pool. Under IAM auth the token is
// generated for every new physical connection (pgauth.OpenDB). It used to be
// generated once and baked into the DSN, so after the token's 15 minutes every
// reconnect (ConnMaxLifetime is 5 minutes) failed, the pool was torn down and
// rebuilt, and background refreshes failed until then.
func (p *CachePool) openMetadataDB(ctx context.Context, connStr string) (*sql.DB, error) {
	if p.cfg == nil || !p.cfg.PostgreSQLIAMAuth {
		return sql.Open("pgx", connStr)
	}
	// Connect as the IAM user, as the token is issued for it.
	u, err := url.Parse(connStr)
	if err != nil {
		return nil, fmt.Errorf("invalid connection URL: %w", err)
	}
	u.User = url.User(p.cfg.PostgreSQLIAMUsername)
	return pgauth.OpenDB(ctx, p.cfg, u.String())
}

// replaceDatabaseInURL replaces the database name in a PostgreSQL connection URL
func replaceDatabaseInURL(connURL, newDB string) (string, error) {
	u, err := url.Parse(connURL)
	if err != nil {
		return "", fmt.Errorf("invalid connection URL: %w", err)
	}

	// Replace the path (database name)
	// Path format: /database or empty
	u.Path = "/" + newDB

	return u.String(), nil
}

// backgroundRefresh reloads metadata for a database without blocking callers.
// Uses an atomic flag to prevent concurrent refreshes for the same database.
func (p *CachePool) backgroundRefresh(dbName string, cache *Cache) {
	if !cache.refreshing.CompareAndSwap(false, true) {
		return // refresh already in progress
	}
	defer cache.refreshing.Store(false)

	ctx, cancel := context.WithTimeout(context.Background(), metadataLoadTimeout)
	defer cancel()

	slog.Info("refreshing metadata cache in background (>80% of TTL elapsed)", "database", dbName)
	if err := cache.Refresh(ctx); err != nil {
		slog.Warn("background metadata refresh failed", "database", dbName, "error", err)
		return
	}
	slog.Info("background metadata refresh complete", "database", dbName)
}

// InvalidateDatabase removes cached metadata for a specific database
// Call this after DDL operations on that database
func (p *CachePool) InvalidateDatabase(ctx context.Context, dbName string) error {
	p.mu.Lock()
	cache, ok := p.caches[dbName]
	if ok {
		delete(p.caches, dbName)
		delete(p.lastUsed, dbName)
	}
	p.mu.Unlock()

	if cache != nil {
		// Invalidate Valkey cache
		if err := cache.InvalidateValkey(ctx); err != nil {
			return err
		}
		slog.Info("metadata cache invalidated for database", "database", dbName)
	}

	return nil
}

// GetCachedDatabases returns the list of databases currently cached in the pool
func (p *CachePool) GetCachedDatabases() []string {
	p.mu.RLock()
	defer p.mu.RUnlock()

	databases := make([]string, 0, len(p.caches))
	for dbName := range p.caches {
		databases = append(databases, dbName)
	}
	return databases
}

// Close closes all cached database connections
func (p *CachePool) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()

	// Close all database connections
	for dbName, conn := range p.connections {
		if err := conn.Close(); err != nil {
			slog.Warn("failed to close database connection",
				"database", dbName,
				"error", err,
			)
		}
	}

	// Clear maps
	p.caches = make(map[string]*Cache)
	p.lastUsed = make(map[string]*atomic.Int64)
	p.connections = make(map[string]*sql.DB)

	return nil
}

// GetStats returns statistics about the cache pool
func (p *CachePool) GetStats() map[string]interface{} {
	p.mu.RLock()
	defer p.mu.RUnlock()

	totalTables := 0
	totalIndexes := 0
	// Collect names here rather than calling GetCachedDatabases: taking p.mu.RLock
	// again while holding it deadlocks if a writer queues in between.
	names := make([]string, 0, len(p.caches))
	for dbName, cache := range p.caches {
		names = append(names, dbName)
		totalTables += cache.TableCount()
		totalIndexes += cache.countIndexes()
	}

	return map[string]interface{}{
		"cached_databases": len(p.caches),
		"total_tables":     totalTables,
		"total_indexes":    totalIndexes,
		"database_names":   names,
	}
}
