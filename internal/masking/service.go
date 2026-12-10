// Package masking provides data obfuscation via SQL query rewriting.
package masking

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	pg_query "github.com/pganalyze/pg_query_go/v6"

	"pgproxy/internal/config"
)

// QueryRewriter is the interface for SQL query rewriting
type QueryRewriter interface {
	Rewrite(sql string) *RewriteResult
}

// Service provides query masking using the hybrid deterministic + LLM approach
type Service struct {
	agent      *MaskingAgent
	cache      RewriteCache
	metadata   *MaskingMetadata
	rewriter   QueryRewriter
	enabled    bool
	dbName     string
	unsafeMode string
}

// Unsafe modes decide what happens to a query the masker cannot prove safe.
const (
	// UnsafeModeAllow logs the query at WARN (masking_unverified=true) and
	// forwards it. This is the default: the proxy fronts read replicas and
	// reads must keep working.
	UnsafeModeAllow = "allow"
	// UnsafeModeRefuse returns ErrUnverifiedQuery instead of forwarding.
	UnsafeModeRefuse = "refuse"
)

// ErrUnverifiedQuery is returned (wrapped with a reason code) when the unsafe
// mode is "refuse" and the masker cannot prove a query is masked.
var ErrUnverifiedQuery = errors.New("masking could not verify the query is safe")

// ServiceConfig holds configuration for the masking service
type ServiceConfig struct {
	Enabled          bool
	ConfigPath       string               // Path to masking YAML config
	Cache            RewriteCache         // Optional cache for query rewrites (nil = use memory cache)
	MetadataCache    MetadataCache        // Optional cache for table metadata (nil = no caching)
	InferenceCache   InferredMaskingCache // Optional cache for LLM inference decisions (nil = no caching)
	DatabaseName     string               // Database name for metadata and rewrite cache keys
	MetadataCacheTTL time.Duration        // TTL for metadata cache (0 = use default)

	// UnsafeMode is "allow" (default) or "refuse"; see UnsafeModeAllow and
	// UnsafeModeRefuse. When empty, settings.unsafe_mode from the masking
	// YAML is used, and when that is empty too, "allow".
	//
	// It is intended to be set from the MASKING_UNSAFE_MODE environment
	// variable. Environment variables are read in internal/config, so that
	// wiring (config field + cmd/pgproxy initMasking) is still pending; until
	// then settings.unsafe_mode in the masking YAML is the way to enable it.
	UnsafeMode string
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

	unsafeMode := resolveUnsafeMode(cfg.UnsafeMode, maskCfg.Settings.UnsafeMode)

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
		"unsafe_mode", unsafeMode,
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
		agent:      agnt,
		cache:      cache,
		metadata:   metadata,
		rewriter:   rewriter,
		enabled:    true,
		dbName:     cfg.DatabaseName,
		unsafeMode: unsafeMode,
	}, nil
}

// resolveUnsafeMode picks the unsafe mode from the service setting, then the
// YAML setting, then the default. An unrecognised value is treated as
// "refuse": someone asked for something other than the default, and the
// stricter reading is the safe one.
func resolveUnsafeMode(serviceValue, yamlValue string) string {
	v := strings.ToLower(strings.TrimSpace(serviceValue))
	if v == "" {
		v = strings.ToLower(strings.TrimSpace(yamlValue))
	}
	switch v {
	case "":
		return UnsafeModeAllow
	case UnsafeModeAllow, UnsafeModeRefuse:
		return v
	default:
		slog.Warn("invalid masking unsafe mode, using refuse", "value", v)
		return UnsafeModeRefuse
	}
}

// RewriteQuery rewrites a query to mask sensitive data.
//
// A query the masker cannot prove safe takes the unverified path: it is
// logged at WARN with masking_unverified=true and a reason code, then
// forwarded (unsafe mode "allow", the default) or refused with
// ErrUnverifiedQuery (unsafe mode "refuse"). Unverified results are never
// cached, so every execution is logged and a later attempt can succeed.
func (s *Service) RewriteQuery(ctx context.Context, query string) (string, error) {
	if !s.enabled {
		return query, nil
	}

	// Generate fingerprint for cache lookup
	fingerprint := hashQuery(s.dbName, query)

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

	// Skip system catalog queries - these should never be masked
	if shouldSkipMasking(query) {
		slog.Debug("skipping masking for system query")
		s.cacheResult(ctx, fingerprint, query, query, false, nil)
		return query, nil
	}

	// Try deterministic rewriting first
	result := s.rewriter.Rewrite(query)

	slog.Debug("deterministic rewrite result",
		"fully_masked", result.FullyMasked,
		"unknown_tables", len(result.UnknownTables),
		"unverified_reasons", result.UnverifiedReasons,
		"masked_columns", len(result.MaskedColumns),
		"has_agent", s.agent != nil,
	)

	switch {
	case result.Error != nil:
		reason := "rewrite_error"
		if strings.HasPrefix(result.Error.Error(), "parse error") {
			reason = "parse_error"
		}
		return s.unverified(fingerprint, query, reason)

	case len(result.UnverifiedReasons) > 0:
		return s.unverified(fingerprint, result.RewrittenQuery, strings.Join(result.UnverifiedReasons, ","))

	case len(result.UnknownTables) > 0:
		return s.handleUnknownTables(ctx, fingerprint, query, result)
	}

	s.cacheResult(ctx, fingerprint, query, result.RewrittenQuery, result.WasRewritten, result.MaskedColumns)
	if result.WasRewritten {
		slog.Debug("deterministic masking applied",
			"fingerprint", truncateFingerprint(fingerprint),
			"masked_columns", len(result.MaskedColumns),
		)
	}
	return result.RewrittenQuery, nil
}

// handleUnknownTables applies unknown_table_behavior to a query whose known
// tables are masked but which also reads tables missing from the config.
func (s *Service) handleUnknownTables(ctx context.Context, fingerprint, query string, result *RewriteResult) (string, error) {
	switch s.metadata.UnknownTableBehavior {
	case "block":
		return "", fmt.Errorf("query references unknown tables: %v", formatUnknownTables(result.UnknownTables))
	case "passthrough":
		// Explicitly configured: unknown tables are forwarded unmasked.
		slog.Warn("unknown tables in query, passing through unmasked (unknown_table_behavior=passthrough)",
			"tables", formatUnknownTables(result.UnknownTables),
			"fingerprint", truncateFingerprint(fingerprint),
		)
		return result.RewrittenQuery, nil
	}

	if s.agent == nil {
		return s.unverified(fingerprint, result.RewrittenQuery, "unknown_tables_without_llm")
	}

	slog.Debug("using LLM for masking", "unknown_tables", len(result.UnknownTables))
	out := s.agent.CompleteMasking(ctx, query, result)
	if !out.Verified {
		// An LLM failure must not fail a read: forward the deterministic
		// result (known tables masked) on the unverified path, uncached so
		// the next execution retries.
		return s.unverified(fingerprint, out.Query, out.Reason)
	}

	s.cacheResult(ctx, fingerprint, query, out.Query, out.Query != query, result.MaskedColumns)
	return out.Query, nil
}

// unverified handles a query that could not be proven safe. The log carries
// only reason codes and a fingerprint, never query text or values.
func (s *Service) unverified(fingerprint, forward, reason string) (string, error) {
	refuse := s.unsafeMode == UnsafeModeRefuse
	action := "allowed"
	if refuse {
		action = "refused"
	}
	slog.Warn("masking could not verify query",
		"masking_unverified", true,
		"reason", reason,
		"fingerprint", truncateFingerprint(fingerprint),
		"action", action,
	)
	if refuse {
		return "", fmt.Errorf("%w (%s)", ErrUnverifiedQuery, reason)
	}
	return forward, nil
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

// hashQuery creates the rewrite cache key for a query on a database. It is a
// SHA-256 over both, so distinct queries cannot collide in practice and the
// same text on another database never shares an entry.
func hashQuery(dbName, query string) string {
	h := sha256.New()
	h.Write([]byte(dbName))
	h.Write([]byte{0})
	h.Write([]byte(query))
	return hex.EncodeToString(h.Sum(nil))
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
	go s.prewarmTablesAsync(context.Background(), unknownTables) //nolint:gosec // G118: prewarming is meant to outlive the call that starts it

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
			// A cache error is treated as a miss: the table is inferred again.
			cached, cerr := s.agent.inferenceCache.Get(ctx, s.agent.dbName, t.schema, t.table, metadataHash)
			if cerr != nil {
				slog.Warn("inference cache lookup failed", "table", t.schema+"."+t.table, "error", cerr)
			}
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

// systemSchemas hold catalog data only and are never masked.
var systemSchemas = map[string]bool{
	"information_schema": true,
	"pg_catalog":         true,
	"pg_toast":           true,
}

// systemTables are catalog relations commonly referenced without a schema.
// PostgreSQL searches pg_catalog before the rest of search_path, so these
// unqualified names resolve to the system catalogs.
var systemTables = map[string]bool{
	"pg_constraint":       true,
	"pg_namespace":        true,
	"pg_class":            true,
	"pg_attribute":        true,
	"pg_index":            true,
	"pg_type":             true,
	"pg_proc":             true,
	"pg_database":         true,
	"pg_tables":           true,
	"pg_views":            true,
	"pg_indexes":          true,
	"pg_stat_activity":    true,
	"pg_locks":            true,
	"pg_roles":            true,
	"pg_settings":         true,
	"pg_description":      true,
	"pg_attrdef":          true,
	"pg_depend":           true,
	"pg_extension":        true,
	"pg_matviews":         true,
	"pg_sequences":        true,
	"pg_trigger":          true,
	"pg_enum":             true,
	"pg_inherits":         true,
	"pg_am":               true,
	"pg_collation":        true,
	"pg_tablespace":       true,
	"pg_stat_replication": true,
}

// isSystemRelation reports whether a table reference resolves to a system
// catalog relation.
func isSystemRelation(schema, table string) bool {
	if schema != "" {
		return systemSchemas[schema] || strings.HasPrefix(schema, "pg_temp") || strings.HasPrefix(schema, "pg_toast_temp")
	}
	return systemTables[table]
}

// shouldSkipMasking determines if a query should bypass masking entirely.
//
// The decision is made from the parse tree, never from the query text: a
// query is skipped only when it is a SELECT, every table it references
// anywhere (FROM, joins, CTEs, subqueries) is a system catalog relation, and
// it calls no function that runs SQL given as text. Text matching let
// "SELECT ssn FROM users -- pg_catalog." skip masking. A query that does not
// parse is never skipped.
func shouldSkipMasking(query string) bool {
	parsed, err := pg_query.Parse(query)
	if err != nil || len(parsed.Stmts) == 0 {
		return false
	}

	tables := 0
	allSystem := true
	for _, raw := range parsed.Stmts {
		if raw.Stmt.GetSelectStmt() == nil {
			return false
		}
		walkNode(raw.Stmt, func(n *pg_query.Node) bool {
			switch v := n.Node.(type) {
			case *pg_query.Node_RangeVar:
				tables++
				if !isSystemRelation(v.RangeVar.Schemaname, v.RangeVar.Relname) {
					allSystem = false
				}
			case *pg_query.Node_FuncCall:
				if name, _ := funcName(v.FuncCall); dynamicSQLFunctions[name] {
					allSystem = false
				}
			}
			return allSystem
		})
		if !allSystem {
			return false
		}
	}
	return tables > 0
}
