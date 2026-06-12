// Package masking provides data obfuscation via SQL query rewriting.
package masking

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"pgproxy/internal/config"
)

// QueryRewriter is the interface for SQL query rewriting
type QueryRewriter interface {
	Rewrite(sql string) *RewriteResult
}

// Service provides query masking using the hybrid deterministic + LLM approach
type Service struct {
	agent    *MaskingAgent
	cache    RewriteCache
	metadata *MaskingMetadata
	rewriter QueryRewriter
	enabled  bool
}

// ServiceConfig holds configuration for the masking service
type ServiceConfig struct {
	Enabled          bool
	ConfigPath       string                // Path to masking YAML config
	Cache            RewriteCache          // Optional cache for query rewrites (nil = use memory cache)
	MetadataCache    MetadataCache         // Optional cache for table metadata (nil = no caching)
	InferenceCache   InferredMaskingCache  // Optional cache for LLM inference decisions (nil = no caching)
	DatabaseName     string                // Database name for metadata cache keys
	MetadataCacheTTL time.Duration         // TTL for metadata cache (0 = use default)
}

// NewService creates a new masking service
func NewService(ctx context.Context, db *sql.DB, cfg ServiceConfig, proxyCfg *config.Config) (*Service, error) {
	if !cfg.Enabled {
		slog.Info("masking service disabled")
		return &Service{enabled: false}, nil
	}

	// Load masking config
	var maskCfg *MaskingConfig
	var err error
	if cfg.ConfigPath != "" {
		maskCfg, err = LoadMaskingConfig(cfg.ConfigPath)
		if err != nil {
			slog.Warn("failed to load masking config, using defaults",
				"path", cfg.ConfigPath,
				"error", err,
			)
			maskCfg = DefaultMaskingConfig()
		} else {
			slog.Info("loaded masking config",
				"path", cfg.ConfigPath,
				"tables", len(maskCfg.Tables),
				"inference_patterns", len(maskCfg.InferencePatterns),
			)
		}
	} else {
		maskCfg = DefaultMaskingConfig()
		slog.Info("using default masking config (no tables defined)")
	}

	// Build metadata (validates config against schema)
	builder := NewMetadataBuilder(db, maskCfg)

	// Configure metadata cache if provided and TTL > 0
	// Note: TTL=0 explicitly disables caching (see METADATA_CACHE_TTL config)
	if cfg.MetadataCache != nil && cfg.DatabaseName != "" && cfg.MetadataCacheTTL > 0 {
		builder = builder.
			WithCache(cfg.MetadataCache, cfg.DatabaseName).
			WithCacheTTL(cfg.MetadataCacheTTL)

		slog.Info("metadata caching enabled",
			"database", cfg.DatabaseName,
			"ttl", cfg.MetadataCacheTTL,
		)
	} else {
		if cfg.MetadataCacheTTL == 0 && cfg.MetadataCache != nil {
			slog.Info("metadata caching disabled (TTL set to 0)")
		} else {
			slog.Debug("metadata caching disabled (no cache or database name)")
		}
	}

	metadata, err := builder.Build(ctx)
	if err != nil {
		return nil, err
	}

	slog.Info("masking metadata built",
		"known_tables", len(metadata.KnownTables),
		"unknown_table_behavior", metadata.UnknownTableBehavior,
	)

	// Create AST-based rewriter for deterministic path
	rewriter := NewASTRewriter(metadata)

	// Create agent for LLM path (may fail if no AWS credentials)
	var agnt *MaskingAgent
	if metadata.UnknownTableBehavior == "llm_inference" {
		// Use inference cache if provided, otherwise use memory cache
		inferenceCache := cfg.InferenceCache
		if inferenceCache == nil {
			inferenceCache = NewMemoryInferenceCache()
			slog.Debug("using in-memory inference cache (consider configuring Valkey for production)")
		}

		agnt, err = NewMaskingAgent(ctx, db, metadata, proxyCfg, inferenceCache, cfg.DatabaseName)
		if err != nil {
			slog.Warn("failed to create masking agent, LLM inference disabled", "error", err)
		}
	}

	// Use memory cache if none provided
	cache := cfg.Cache
	if cache == nil {
		cache = NewMemoryRewriteCache()
	}

	return &Service{
		agent:    agnt,
		cache:    cache,
		metadata: metadata,
		rewriter: rewriter,
		enabled:  true,
	}, nil
}

// RewriteQuery rewrites a query to mask sensitive data
func (s *Service) RewriteQuery(ctx context.Context, query string) (string, error) {
	if !s.enabled {
		return query, nil
	}

	// Skip system schema queries - these should never be masked
	if shouldSkipMasking(query) {
		slog.Debug("skipping masking for system query")
		return query, nil
	}

	// Generate fingerprint for cache lookup
	fingerprint := hashQuery(query)

	// Check cache first
	cached, err := s.cache.Get(ctx, fingerprint)
	if err != nil {
		slog.Debug("rewrite cache error", "error", err)
	} else if cached != nil {
		slog.Debug("rewrite cache hit",
			"fingerprint", truncateFingerprint(fingerprint),
			"was_rewritten", cached.WasRewritten,
		)
		return cached.RewrittenQuery, nil
	}

	// Try deterministic rewriting first
	result := s.rewriter.Rewrite(query)

	slog.Debug("deterministic rewrite result",
		"fully_masked", result.FullyMasked,
		"unknown_tables", len(result.UnknownTables),
		"masked_columns", len(result.MaskedColumns),
		"has_agent", s.agent != nil,
	)

	// If fully masked or no LLM available, use deterministic result
	if result.FullyMasked || s.agent == nil {
		rewritten := result.RewrittenQuery
		if result.Error != nil && s.metadata.UnknownTableBehavior == "block" {
			return "", result.Error
		}

		// Cache the result
		s.cacheResult(ctx, fingerprint, query, rewritten, result.WasRewritten, result.MaskedColumns)

		if result.WasRewritten {
			slog.Debug("deterministic masking applied",
				"fingerprint", truncateFingerprint(fingerprint),
				"masked_columns", len(result.MaskedColumns),
			)
		}
		return rewritten, nil
	}

	// Need LLM for unknown tables
	slog.Debug("using LLM for masking",
		"unknown_tables", len(result.UnknownTables),
	)

	rewritten, err := s.agent.RewriteQuery(ctx, query)
	if err != nil {
		slog.Error("LLM masking failed, using deterministic result", "error", err)
		rewritten = result.RewrittenQuery
	}

	// Cache the result
	s.cacheResult(ctx, fingerprint, query, rewritten, rewritten != query, result.MaskedColumns)

	return rewritten, nil
}

// cacheResult stores a rewrite result in cache
func (s *Service) cacheResult(ctx context.Context, fingerprint, original, rewritten string, wasRewritten bool, masked []MaskedColumnInfo) {
	entry := &CachedRewrite{
		OriginalQuery:  original,
		RewrittenQuery: rewritten,
		WasRewritten:   wasRewritten,
		MaskedColumns:  masked,
		CachedAt:       time.Now(),
	}

	if err := s.cache.Set(ctx, fingerprint, entry, defaultRewriteCacheTTL); err != nil {
		slog.Debug("failed to cache rewrite", "error", err)
	}
}

// Close closes the service
func (s *Service) Close() error {
	if s.agent != nil {
		return s.agent.Close()
	}
	return nil
}

// IsEnabled returns whether masking is enabled
func (s *Service) IsEnabled() bool {
	return s.enabled
}

// GetMetadata returns the masking metadata (for debugging/inspection)
func (s *Service) GetMetadata() *MaskingMetadata {
	return s.metadata
}

// hashQuery creates a fingerprint for a query
func hashQuery(query string) string {
	// Simple FNV-1a hash for fingerprinting
	hash := uint64(14695981039346656037)
	for i := 0; i < len(query); i++ {
		hash ^= uint64(query[i])
		hash *= 1099511628211
	}
	return fmt.Sprintf("%016x", hash)
}

// truncateFingerprint truncates a fingerprint for logging
func truncateFingerprint(fp string) string {
	if len(fp) > 8 {
		return fp[:8]
	}
	return fp
}

// defaultRewriteCacheTTL is the default cache TTL
const defaultRewriteCacheTTL = time.Hour

// PrewarmUnknownTables discovers all tables in the database that are NOT in the masking config
// and asynchronously infers masking using LLM, caching the results for future queries
// This eliminates first-query latency when llm_inference mode is enabled
func (s *Service) PrewarmUnknownTables(ctx context.Context) error {
	if !s.enabled || s.agent == nil {
		slog.Debug("prewarm skipped: masking disabled or no agent")
		return nil
	}

	slog.Info("starting async inference prewarming for unknown tables")

	// Discover all tables in the database
	allTables, err := s.discoverAllTables(ctx)
	if err != nil {
		return fmt.Errorf("failed to discover tables: %w", err)
	}

	// Filter out known tables (those in masking config)
	var unknownTables []struct {
		schema string
		table  string
	}
	for _, t := range allTables {
		if !s.metadata.IsTableKnown(t.schema, t.table) {
			unknownTables = append(unknownTables, t)
		}
	}

	if len(unknownTables) == 0 {
		slog.Info("no unknown tables found, prewarming complete")
		return nil
	}

	slog.Info("discovered unknown tables for prewarming",
		"count", len(unknownTables),
		"total_tables", len(allTables),
	)

	// Prewarm each unknown table asynchronously
	go s.prewarmTablesAsync(context.Background(), unknownTables)

	return nil
}

// discoverAllTables queries the database for all user tables
func (s *Service) discoverAllTables(ctx context.Context) ([]struct{ schema, table string }, error) {
	// Query information_schema for all tables (excluding system schemas)
	query := `
		SELECT table_schema, table_name
		FROM information_schema.tables
		WHERE table_schema NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
		  AND table_type = 'BASE TABLE'
		ORDER BY table_schema, table_name
	`

	rows, err := s.agent.db.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var tables []struct{ schema, table string }
	for rows.Next() {
		var schema, table string
		if err := rows.Scan(&schema, &table); err != nil {
			return nil, err
		}
		tables = append(tables, struct{ schema, table string }{schema, table})
	}

	return tables, rows.Err()
}

// prewarmTablesAsync infers masking for tables in the background
func (s *Service) prewarmTablesAsync(ctx context.Context, tables []struct{ schema, table string }) {
	for i, t := range tables {
		slog.Debug("prewarming table",
			"table", t.schema+"."+t.table,
			"progress", fmt.Sprintf("%d/%d", i+1, len(tables)),
		)

		// Get table columns
		columns, err := s.agent.getTableColumns(ctx, t.schema, t.table)
		if err != nil {
			slog.Warn("failed to get columns for prewarming",
				"table", t.schema+"."+t.table,
				"error", err,
			)
			continue
		}

		// Check if already cached
		columnTypes := make(map[string]string)
		for _, col := range columns {
			columnTypes[col] = "unknown"
		}
		metadataHash := ComputeTableMetadataHash(t.schema, t.table, columnTypes)

		if s.agent.inferenceCache != nil && s.agent.dbName != "" {
			cached, _ := s.agent.inferenceCache.Get(ctx, s.agent.dbName, t.schema, t.table, metadataHash)
			if cached != nil {
				slog.Debug("table already cached, skipping",
					"table", t.schema+"."+t.table,
				)
				continue
			}
		}

		// Infer masking using LLM
		inference, err := s.agent.InferTableMasking(ctx, t.schema, t.table, columns)
		if err != nil {
			slog.Warn("failed to infer masking for table",
				"table", t.schema+"."+t.table,
				"error", err,
			)
			continue
		}

		// Cache the result (2-week TTL is safe due to metadata hash validation)
		if s.agent.inferenceCache != nil && s.agent.dbName != "" {
			if err := s.agent.inferenceCache.Set(ctx, s.agent.dbName, t.schema, t.table, metadataHash, inference, DefaultInferenceCacheTTL); err != nil {
				slog.Warn("failed to cache prewarmed inference",
					"table", t.schema+"."+t.table,
					"error", err,
				)
			} else {
				slog.Info("prewarmed table masking inference",
					"table", t.schema+"."+t.table,
					"sensitive_columns", countSensitiveColumns(inference),
					"total_columns", len(inference.Columns),
				)
			}
		}

		// Small delay between tables to avoid overwhelming the LLM
		time.Sleep(500 * time.Millisecond)
	}

	slog.Info("prewarming complete", "tables_processed", len(tables))
}

// countSensitiveColumns counts how many columns are sensitive in an inference result
func countSensitiveColumns(inference *InferredTableMasking) int {
	count := 0
	for _, col := range inference.Columns {
		if col.IsSensitive {
			count++
		}
	}
	return count
}

// shouldSkipMasking determines if a query should bypass masking entirely
// Returns true for system queries (information_schema, pg_catalog, etc.)
func shouldSkipMasking(query string) bool {
	// Normalize query: lowercase, replace all whitespace with single space
	normalized := strings.ToLower(query)
	// Collapse all whitespace (spaces, tabs, newlines) to single spaces
	normalized = strings.Join(strings.Fields(normalized), " ")

	// System schemas that should never be masked
	systemSchemas := []string{
		"information_schema",
		"pg_catalog",
		"pg_toast",
		"pg_temp",
		"pg_toast_temp",
	}

	// Check if query references any system schema
	for _, schema := range systemSchemas {
		// Look for schema qualified table references
		// Handles: "FROM schema.table", "JOIN schema.table", etc.
		if strings.Contains(normalized, schema+".") {
			return true
		}
	}

	// System tables that might be referenced without schema prefix
	// PostgreSQL's search_path puts pg_catalog first, so these resolve to system tables
	systemTables := []string{
		"pg_constraint",
		"pg_namespace",
		"pg_class",
		"pg_attribute",
		"pg_index",
		"pg_type",
		"pg_proc",
		"pg_database",
		"pg_tables",
		"pg_views",
		"pg_indexes",
		"pg_stat_activity",
		"pg_locks",
	}

	// Check if query references any system table (unqualified)
	for _, table := range systemTables {
		// Look for "FROM table" or "JOIN table" or comma-list appearances.
		// Both ",table" and ", table" (space after comma) are checked because
		// SQL whitespace normalisation preserves the space that follows a comma.
		if strings.Contains(normalized, " from "+table+" ") ||
			strings.Contains(normalized, " from "+table+",") ||
			strings.Contains(normalized, " join "+table+" ") ||
			strings.Contains(normalized, " join "+table+",") ||
			strings.Contains(normalized, ","+table+" ") ||
			strings.Contains(normalized, ","+table+",") ||
			strings.Contains(normalized, ", "+table+" ") ||
			strings.Contains(normalized, ", "+table+",") {
			return true
		}
	}

	return false
}
