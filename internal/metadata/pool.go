package metadata

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"net/url"
	"sync"
	"time"

	"pgproxy/internal/cache/vstore"
	"pgproxy/internal/config"
	"pgproxy/internal/pgauth"

	"github.com/redis/go-redis/v9"
)

// CachePool manages metadata caches for multiple databases
// Each database gets its own cache and database connection
type CachePool struct {
	mu             sync.RWMutex
	caches         map[string]*Cache  // key: database name
	connections    map[string]*sql.DB // key: database name -> dedicated connection
	baseConnString string             // Base connection string (will replace database part)
	valkeyClient   redis.UniversalClient
	valkeyStore    *vstore.Store
	cacheTTL       time.Duration
	cfg            *config.Config // Optional configuration for IAM auth and other settings (can be nil)
}

// PoolOptions holds configuration for the cache pool
type PoolOptions struct {
	ValkeyClient redis.UniversalClient // Optional Valkey client for persistence
	// ValkeyStore, when set, replaces ValkeyClient (see CacheOptions).
	ValkeyStore *vstore.Store
	CacheTTL    time.Duration  // TTL for cached data (default: 1 hour)
	Config      *config.Config // Configuration for IAM auth and other settings
}

// NewCachePool creates a new metadata cache pool
// baseConnString should be a PostgreSQL connection URL (database will be replaced per-connection)
func NewCachePool(baseConnString string, opts *PoolOptions) *CachePool {
	pool := &CachePool{
		caches:         make(map[string]*Cache),
		connections:    make(map[string]*sql.DB),
		baseConnString: baseConnString,
		cacheTTL:       config.DefaultMetadataCacheTTL,
	}

	if opts != nil {
		pool.valkeyClient, pool.valkeyStore = valkeyStoreFor(opts.ValkeyClient, opts.ValkeyStore)
		// Always use opts.CacheTTL (including 0 to disable caching)
		pool.cacheTTL = opts.CacheTTL
		pool.cfg = opts.Config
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
	if cache, ok := p.caches[dbName]; ok {
		p.mu.RUnlock()
		slog.Debug("using existing metadata cache",
			"database", dbName,
			"tables", cache.TableCount(),
			"cached_databases_count", len(p.caches),
		)
		if p.cacheTTL > 0 {
			if cache.isStale(p.cacheTTL) {
				// TTL fully elapsed — refresh synchronously before returning stale data
				slog.Info("metadata cache TTL expired, refreshing synchronously", "database", dbName)
				if err := cache.Refresh(ctx); err != nil {
					slog.Warn("synchronous metadata refresh failed, serving stale cache",
						"database", dbName,
						"error", err,
					)
				}
			} else if cache.needsRefresh(p.cacheTTL) {
				// >80% of TTL elapsed — refresh in background, serve current data now
				go p.backgroundRefresh(dbName, cache)
			}
		}
		return cache, nil
	}
	p.mu.RUnlock()

	// Slow path: create new cache for this database
	p.mu.Lock()
	defer p.mu.Unlock()

	// Double-check after acquiring write lock
	if cache, ok := p.caches[dbName]; ok {
		return cache, nil
	}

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
		slog.Debug("configuring Valkey for new database cache",
			"database", dbName,
			"ttl", p.cacheTTL,
			"valkey_client_nil", p.valkeyClient == nil,
		)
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

	slog.Debug("NewCacheWithOptions returned",
		"database", dbName,
		"tables", cache.TableCount(),
		"cache_dbname", cache.GetDatabaseName(),
	)

	// Store in pool
	p.caches[dbName] = cache

	slog.Info("metadata cache created and stored in pool",
		"database", dbName,
		"tables", cache.TableCount(),
		"indexes", cache.countIndexes(),
		"total_cached_databases", len(p.caches),
	)

	return cache, nil
}

// getConnectionForDatabase gets or creates a database connection for the specified database
func (p *CachePool) getConnectionForDatabase(ctx context.Context, dbName string) (*sql.DB, error) {
	// Check if we already have a connection for this database
	if conn, ok := p.connections[dbName]; ok {
		// Verify connection is still alive
		if err := conn.PingContext(ctx); err == nil {
			return conn, nil
		}
		// Connection is dead, remove it
		slog.Warn("database connection died, recreating", "database", dbName)
		_ = conn.Close()
		delete(p.connections, dbName)
		delete(p.caches, dbName) // Also invalidate cache since connection is bad
	}

	// Build connection string for this database
	connStr, err := replaceDatabaseInURL(p.baseConnString, dbName)
	if err != nil {
		return nil, fmt.Errorf("failed to build connection string: %w", err)
	}

	// Apply IAM authentication if enabled
	if p.cfg != nil {
		connStr, err = pgauth.ApplyIAMAuthToConnectionString(ctx, p.cfg, connStr)
		if err != nil {
			return nil, fmt.Errorf("failed to apply IAM authentication: %w", err)
		}
	}

	// Create new connection
	db, err := sql.Open("pgx", connStr)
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
	p.connections[dbName] = db

	slog.Debug("created database connection for metadata",
		"database", dbName,
		"iam_auth", p.cfg != nil && p.cfg.PostgreSQLIAMAuth,
	)

	return db, nil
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

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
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
