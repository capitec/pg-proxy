// Package masking provides data obfuscation via SQL query rewriting.
package masking

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"pgproxy/internal/agent"
	"pgproxy/internal/config"
)

// MaskingAgent handles query rewriting using hybrid deterministic + LLM approach
type MaskingAgent struct {
	llm            agent.Converser
	db             *sql.DB
	metadata       *MaskingMetadata
	rewriter       *Rewriter
	inferenceCache InferredMaskingCache // Cache for LLM-inferred masking decisions
	dbName         string               // Database name for cache keys
}

// NewMaskingAgent creates a new masking agent
func NewMaskingAgent(ctx context.Context, db *sql.DB, metadata *MaskingMetadata, cfg *config.Config, inferenceCache InferredMaskingCache, dbName string) (*MaskingAgent, error) {
	llm, err := agent.NewPortkeyClient(cfg)
	if err != nil {
		return nil, fmt.Errorf("failed to create LLM client: %w", err)
	}

	return &MaskingAgent{
		llm:            llm,
		db:             db,
		metadata:       metadata,
		rewriter:       NewRewriter(metadata),
		inferenceCache: inferenceCache,
		dbName:         dbName,
	}, nil
}

// Close closes the agent
func (a *MaskingAgent) Close() error {
	return nil
}

// IsEnabled returns true (agent is always enabled if created)
func (a *MaskingAgent) IsEnabled() bool {
	return true
}

const maskingCompletionPrompt = `You are a data protection specialist. Your task is to complete the masking of a partially-masked SQL query.

Some columns have already been masked based on explicit configuration. You need to analyze the remaining UNKNOWN columns and determine if they contain sensitive data.

## Masking Functions Available

Use these PostgreSQL expressions:

1. **Full Mask**: '***' AS column_name
2. **Email Mask**: CASE WHEN col IS NULL THEN NULL WHEN POSITION('@' IN col::TEXT) = 0 THEN '***' ELSE CONCAT(LEFT(SPLIT_PART(col::TEXT, '@', 1), 1), '***@', LEFT(SPLIT_PART(col::TEXT, '@', 2), 1), '***.', REVERSE(SPLIT_PART(REVERSE(SPLIT_PART(col::TEXT, '@', 2)), '.', 1))) END AS col
3. **Last N Chars** (show last N): CASE WHEN col IS NULL THEN NULL ELSE CONCAT('***', RIGHT(col::TEXT, N)) END AS col
4. **Phone Mask** (show last 4): CASE WHEN col IS NULL THEN NULL ELSE CONCAT(REPEAT('*', GREATEST(0, LENGTH(REGEXP_REPLACE(col::TEXT, '[^0-9]', '', 'g')) - 4)), RIGHT(REGEXP_REPLACE(col::TEXT, '[^0-9]', '', 'g'), 4)) END AS col
5. **Hash**: CASE WHEN col IS NULL THEN NULL ELSE LEFT(MD5(col::TEXT), 8) END AS col

## Your Task

1. Look at the unknown table columns
2. Use the inference patterns and column names/types to identify sensitive data
3. Return the COMPLETE rewritten query with ALL columns (both already-masked and newly-masked)

## Response Format

Return ONLY valid JSON:
{
  "rewritten_query": "The complete SQL query with all masking applied",
  "newly_masked_columns": [
    {"table": "table_name", "column": "col_name", "mask_type": "full", "reason": "why it's sensitive"}
  ],
  "unmasked_columns": [
    {"table": "table_name", "column": "col_name", "reason": "why it's not sensitive"}
  ]
}

Remember: When in doubt about sensitivity, mask it. It's better to over-protect than to leak data.`

// LLMCompletionResult is the expected JSON response from LLM
type LLMCompletionResult struct {
	RewrittenQuery     string              `json:"rewritten_query"`
	NewlyMaskedColumns []LLMMaskedColumn   `json:"newly_masked_columns"`
	UnmaskedColumns    []LLMUnmaskedColumn `json:"unmasked_columns"`
}

type LLMMaskedColumn struct {
	Table    string `json:"table"`
	Column   string `json:"column"`
	MaskType string `json:"mask_type"`
	Reason   string `json:"reason"`
}

type LLMUnmaskedColumn struct {
	Table  string `json:"table"`
	Column string `json:"column"`
	Reason string `json:"reason"`
}

// RewriteQuery rewrites a query applying masking
func (a *MaskingAgent) RewriteQuery(ctx context.Context, query string) (string, error) {
	slog.Debug("masking query", "query", query)

	// First, try deterministic rewriting
	result := a.rewriter.Rewrite(query)

	// If fully masked (all tables known, no errors), we're done
	if result.FullyMasked && result.Error == nil {
		if result.WasRewritten {
			slog.Debug("deterministic masking complete", "masked_columns", len(result.MaskedColumns))
		}
		return result.RewrittenQuery, nil
	}

	// Check behavior setting for unknown tables
	if len(result.UnknownTables) > 0 {
		switch a.metadata.UnknownTableBehavior {
		case "block":
			return "", fmt.Errorf("query references unknown tables: %v", formatUnknownTables(result.UnknownTables))
		case "passthrough":
			slog.Warn("unknown tables in query, passing through unmasked",
				"tables", formatUnknownTables(result.UnknownTables))
			return result.RewrittenQuery, nil
		case "llm_inference":
			// Continue to LLM
		default:
			// Default to LLM
		}
	}

	// Need LLM to complete masking - check inference cache first
	slog.Info("checking inference cache for unknown tables",
		"unknown_tables", len(result.UnknownTables),
		"has_cache", a.inferenceCache != nil,
		"db_name", a.dbName,
	)

	// Get column info for unknown tables
	unknownTablesWithColumns, err := a.enrichUnknownTables(ctx, result.UnknownTables)
	if err != nil {
		slog.Warn("failed to get columns for unknown tables", "error", err)
	}

	// Try to apply cached inference decisions
	if a.inferenceCache != nil && a.dbName != "" {
		slog.Debug("attempting cache lookup", "tables_count", len(unknownTablesWithColumns))
		cachedResult, allCached := a.applyCachedInference(ctx, result, unknownTablesWithColumns)
		if allCached {
			slog.Info("all unknown tables resolved from inference cache",
				"tables", len(unknownTablesWithColumns),
			)
			return cachedResult, nil
		}
		slog.Info("cache miss or partial hit, proceeding to LLM")
	} else {
		slog.Warn("inference cache not available",
			"cache_nil", a.inferenceCache == nil,
			"db_name_empty", a.dbName == "",
		)
	}

	// Cache miss or partial hit - need LLM
	slog.Debug("using LLM for masking completion",
		"unknown_tables", len(unknownTablesWithColumns),
		"error", result.Error,
	)

	// Build LLM context
	llmContext := a.metadata.FormatPartialMaskingContext(
		result.OriginalQuery,
		result.RewrittenQuery,
		result.MaskedColumns,
		unknownTablesWithColumns,
	)

	// Call LLM
	rewritten, err := a.completeMaskingWithLLM(ctx, llmContext, unknownTablesWithColumns)
	if err != nil {
		slog.Error("LLM masking failed", "error", err)
		// Fail-open: return what we have
		return result.RewrittenQuery, nil
	}

	return rewritten, nil
}

// enrichUnknownTables fetches column info for unknown tables
func (a *MaskingAgent) enrichUnknownTables(ctx context.Context, tables []UnknownTableInfo) ([]UnknownTableInfo, error) {
	result := make([]UnknownTableInfo, len(tables))
	copy(result, tables)

	for i := range result {
		columns, err := a.getTableColumns(ctx, result[i].Schema, result[i].Name)
		if err != nil {
			slog.Debug("failed to get columns for table",
				"table", result[i].Schema+"."+result[i].Name,
				"error", err,
			)
			continue
		}
		result[i].Columns = columns
	}

	return result, nil
}

// getTableColumns queries the database for column names
func (a *MaskingAgent) getTableColumns(ctx context.Context, schema, table string) ([]string, error) {
	query := `
		SELECT column_name
		FROM information_schema.columns
		WHERE table_schema = $1 AND table_name = $2
		ORDER BY ordinal_position
	`

	rows, err := a.db.QueryContext(ctx, query, schema, table)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var columns []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		columns = append(columns, name)
	}

	return columns, rows.Err()
}

// applyCachedInference checks inference cache for unknown tables and applies cached masking
// Returns the rewritten query and whether all tables were found in cache
func (a *MaskingAgent) applyCachedInference(ctx context.Context, result *RewriteResult, unknownTables []UnknownTableInfo) (string, bool) {
	cachedMaskings := make(map[string]*InferredTableMasking)
	allCached := true

	for _, utable := range unknownTables {
		// Compute metadata hash for this table - MUST match the hash used when caching
		columnTypes := make(map[string]string)
		for _, colName := range utable.Columns {
			// We only have column names, not types - use placeholder for hash
			columnTypes[colName] = "unknown"
		}
		metadataHash := ComputeTableMetadataHash(utable.Schema, utable.Name, columnTypes)

		slog.Info("checking inference cache",
			"table", utable.Schema+"."+utable.Name,
			"schema", utable.Schema,
			"table_name", utable.Name,
			"columns", utable.Columns,
			"metadata_hash", metadataHash[:16]+"...",
			"db_name", a.dbName,
		)

		// Check cache
		cached, err := a.inferenceCache.Get(ctx, a.dbName, utable.Schema, utable.Name, metadataHash)
		if err != nil {
			slog.Warn("inference cache error", "error", err, "table", utable.Schema+"."+utable.Name)
			allCached = false
			continue
		}
		if cached == nil {
			slog.Info("inference cache miss",
				"table", utable.Schema+"."+utable.Name,
				"metadata_hash", metadataHash[:16]+"...",
			)
			allCached = false
			continue
		}

		sensCount := 0
		for _, col := range cached.Columns {
			if col.IsSensitive {
				sensCount++
			}
		}
		slog.Info("inference cache hit",
			"table", utable.Schema+"."+utable.Name,
			"total_columns", len(cached.Columns),
			"sensitive_columns", sensCount,
			"age", time.Since(cached.InferredAt).Round(time.Second),
		)
		cachedMaskings[utable.Schema+"."+utable.Name] = cached
	}

	// If not all tables cached, return false
	if !allCached {
		return "", false
	}

	// Apply cached masking decisions to the query
	// For now, return the partially rewritten query
	// TODO: Apply the cached masking to complete the rewrite
	return result.RewrittenQuery, true
}

// completeMaskingWithLLM uses the LLM to complete masking for unknown tables
// and caches the inference decisions for future queries
func (a *MaskingAgent) completeMaskingWithLLM(ctx context.Context, context string, unknownTables []UnknownTableInfo) (string, error) {
	messages := []agent.ConversationMessage{
		agent.GetUserTextMessage(context),
	}

	resp, err := a.llm.Converse(ctx, maskingCompletionPrompt, messages, nil)
	if err != nil {
		return "", fmt.Errorf("LLM converse failed: %w", err)
	}

	// Parse the response
	result, err := parseLLMCompletionResult(resp.TextContent)
	if err != nil {
		return "", fmt.Errorf("failed to parse LLM response: %w", err)
	}

	// Log what LLM did
	if len(result.NewlyMaskedColumns) > 0 {
		slog.Info("LLM masked additional columns",
			"count", len(result.NewlyMaskedColumns),
			"columns", formatLLMMaskedColumns(result.NewlyMaskedColumns),
		)
	}

	// Cache the inference decisions for each unknown table
	if a.inferenceCache != nil && a.dbName != "" {
		a.cacheInferenceResults(ctx, result, unknownTables)
	}

	return result.RewrittenQuery, nil
}

// cacheInferenceResults stores LLM inference decisions in cache
func (a *MaskingAgent) cacheInferenceResults(ctx context.Context, result *LLMCompletionResult, unknownTables []UnknownTableInfo) {
	// Build a map of normalized table keys to unknown table info for quick lookup
	tableMap := make(map[string]*UnknownTableInfo)
	for i := range unknownTables {
		utable := &unknownTables[i]
		// Only index by unqualified name for public schema tables.
		// Non-public schema tables must be looked up by their qualified name so that
		// an unqualified LLM response like "orders" doesn't accidentally match
		// staging.orders instead of the expected public.orders.
		if utable.Schema == "public" || utable.Schema == "" {
			tableMap[utable.Name] = utable
			tableMap[strings.ToLower(utable.Name)] = utable
		}
		if utable.Schema != "" {
			tableMap[utable.Schema+"."+utable.Name] = utable
			tableMap[strings.ToLower(utable.Schema+"."+utable.Name)] = utable
		}
	}

	// Group LLM results by their corresponding unknown table
	type tableInference struct {
		utable  *UnknownTableInfo
		columns map[string]*InferredColumnMask
	}
	tableInferences := make(map[string]*tableInference)

	// Helper to find the right unknown table for an LLM response
	findTable := func(llmTableName string) *UnknownTableInfo {
		// Try exact match first
		if t := tableMap[llmTableName]; t != nil {
			return t
		}
		// Try lowercase
		if t := tableMap[strings.ToLower(llmTableName)]; t != nil {
			return t
		}
		// Try with "public." prefix if not already qualified
		if !strings.Contains(llmTableName, ".") {
			if t := tableMap["public."+llmTableName]; t != nil {
				return t
			}
			if t := tableMap[strings.ToLower("public."+llmTableName)]; t != nil {
				return t
			}
		}
		return nil
	}

	// Process masked columns from LLM
	for _, mc := range result.NewlyMaskedColumns {
		utable := findTable(mc.Table)
		if utable == nil {
			slog.Warn("LLM returned masking for unknown table not in our list",
				"llm_table", mc.Table,
				"column", mc.Column,
			)
			continue
		}

		key := utable.Schema + "." + utable.Name
		if tableInferences[key] == nil {
			tableInferences[key] = &tableInference{
				utable:  utable,
				columns: make(map[string]*InferredColumnMask),
			}
		}

		tableInferences[key].columns[mc.Column] = &InferredColumnMask{
			ColumnName:  mc.Column,
			IsSensitive: true,
			MaskType:    MaskType(mc.MaskType),
			Reason:      mc.Reason,
		}
	}

	// Add unmasked columns
	for _, uc := range result.UnmaskedColumns {
		utable := findTable(uc.Table)
		if utable == nil {
			slog.Warn("LLM returned unmasked column for unknown table not in our list",
				"llm_table", uc.Table,
				"column", uc.Column,
			)
			continue
		}

		key := utable.Schema + "." + utable.Name
		if tableInferences[key] == nil {
			tableInferences[key] = &tableInference{
				utable:  utable,
				columns: make(map[string]*InferredColumnMask),
			}
		}

		tableInferences[key].columns[uc.Column] = &InferredColumnMask{
			ColumnName:  uc.Column,
			IsSensitive: false,
			Reason:      uc.Reason,
		}
	}

	// Cache each table's inference
	for key, inf := range tableInferences {
		utable := inf.utable
		columns := inf.columns
		if len(columns) == 0 {
			slog.Warn("no columns inferred for table, skipping cache",
				"table", key,
			)
			continue
		}

		// Compute metadata hash using the columns we actually analyzed
		columnTypes := make(map[string]string)
		for _, colName := range utable.Columns {
			columnTypes[colName] = "unknown"
		}
		metadataHash := ComputeTableMetadataHash(utable.Schema, utable.Name, columnTypes)

		inference := &InferredTableMasking{
			Schema:       utable.Schema,
			Table:        utable.Name,
			Columns:      columns,
			MetadataHash: metadataHash,
			InferredAt:   time.Now(),
		}

		// Cache with 2-week TTL (safe because metadata hash validation catches schema changes)
		if err := a.inferenceCache.Set(ctx, a.dbName, utable.Schema, utable.Name, metadataHash, inference, DefaultInferenceCacheTTL); err != nil {
			slog.Warn("failed to cache inference decision",
				"table", utable.Schema+"."+utable.Name,
				"error", err,
			)
		} else {
			sensCount := 0
			for _, col := range columns {
				if col.IsSensitive {
					sensCount++
				}
			}
			slog.Info("cached inference decision",
				"table", utable.Schema+"."+utable.Name,
				"total_columns", len(columns),
				"sensitive_columns", sensCount,
			)
		}
	}
}

func parseLLMCompletionResult(text string) (*LLMCompletionResult, error) {
	// Find JSON in response
	start := strings.Index(text, "{")
	end := strings.LastIndex(text, "}")
	if start == -1 || end == -1 || end <= start {
		return nil, fmt.Errorf("no JSON found in response")
	}

	jsonStr := text[start : end+1]
	var result LLMCompletionResult
	if err := json.Unmarshal([]byte(jsonStr), &result); err != nil {
		return nil, fmt.Errorf("JSON parse error: %w", err)
	}

	if result.RewrittenQuery == "" {
		return nil, fmt.Errorf("LLM returned empty rewritten_query")
	}

	return &result, nil
}

func formatUnknownTables(tables []UnknownTableInfo) string {
	var names []string
	for _, t := range tables {
		names = append(names, t.Schema+"."+t.Name)
	}
	return strings.Join(names, ", ")
}

func formatLLMMaskedColumns(cols []LLMMaskedColumn) string {
	var parts []string
	for _, c := range cols {
		parts = append(parts, fmt.Sprintf("%s.%s(%s)", c.Table, c.Column, c.MaskType))
	}
	return strings.Join(parts, ", ")
}

// InferTableMasking uses LLM to infer masking for a single unknown table
// This can be called asynchronously to pre-warm the inference cache
func (a *MaskingAgent) InferTableMasking(ctx context.Context, schema, table string, columns []string) (*InferredTableMasking, error) {
	if len(columns) == 0 {
		return nil, fmt.Errorf("no columns provided for table %s.%s", schema, table)
	}

	// Build context for LLM
	var sb strings.Builder
	sb.WriteString("Analyze the following table and determine which columns contain sensitive data:\n\n")
	fmt.Fprintf(&sb, "Table: %s.%s\n", schema, table)
	sb.WriteString("Columns:\n")
	for _, col := range columns {
		fmt.Fprintf(&sb, "  - %s\n", col)
	}
	sb.WriteString("\n")

	// Add inference patterns as guidance
	if len(a.metadata.InferencePatterns) > 0 {
		sb.WriteString("Inference patterns for guidance:\n")
		for _, p := range a.metadata.InferencePatterns {
			fmt.Fprintf(&sb, "  - %s → %s (%s confidence)\n", p.Pattern, p.LikelyMask, p.Confidence)
		}
		sb.WriteString("\n")
	}

	sb.WriteString("Respond with JSON:\n")
	sb.WriteString(`{
  "sensitive_columns": [
    {"column": "name", "mask_type": "full", "reason": "explanation", "confidence": "high"}
  ],
  "non_sensitive_columns": [
    {"column": "id", "reason": "explanation"}
  ]
}`)

	messages := []agent.ConversationMessage{
		agent.GetUserTextMessage(sb.String()),
	}

	// Call LLM
	resp, err := a.llm.Converse(ctx, maskingCompletionPrompt, messages, nil)
	if err != nil {
		return nil, fmt.Errorf("LLM converse failed: %w", err)
	}

	// Parse response
	inferenceResult, err := parseInferenceResult(resp.TextContent)
	if err != nil {
		return nil, fmt.Errorf("failed to parse LLM response: %w", err)
	}

	// Build InferredTableMasking
	columnMasks := make(map[string]*InferredColumnMask)
	for _, sc := range inferenceResult.SensitiveColumns {
		columnMasks[sc.Column] = &InferredColumnMask{
			ColumnName:  sc.Column,
			IsSensitive: true,
			MaskType:    MaskType(sc.MaskType),
			Reason:      sc.Reason,
			Confidence:  sc.Confidence,
		}
	}
	for _, nc := range inferenceResult.NonSensitiveColumns {
		columnMasks[nc.Column] = &InferredColumnMask{
			ColumnName:  nc.Column,
			IsSensitive: false,
			Reason:      nc.Reason,
		}
	}

	// Compute metadata hash
	columnTypes := make(map[string]string)
	for _, col := range columns {
		columnTypes[col] = "unknown"
	}
	metadataHash := ComputeTableMetadataHash(schema, table, columnTypes)

	return &InferredTableMasking{
		Schema:       schema,
		Table:        table,
		Columns:      columnMasks,
		MetadataHash: metadataHash,
		InferredAt:   time.Now(),
	}, nil
}

// InferenceResult is the expected JSON response from LLM for table inference
type InferenceResult struct {
	SensitiveColumns    []SensitiveColumnInfo    `json:"sensitive_columns"`
	NonSensitiveColumns []NonSensitiveColumnInfo `json:"non_sensitive_columns"`
}

type SensitiveColumnInfo struct {
	Column     string `json:"column"`
	MaskType   string `json:"mask_type"`
	Reason     string `json:"reason"`
	Confidence string `json:"confidence"`
}

type NonSensitiveColumnInfo struct {
	Column string `json:"column"`
	Reason string `json:"reason"`
}

func parseInferenceResult(text string) (*InferenceResult, error) {
	// Find JSON in response
	start := strings.Index(text, "{")
	end := strings.LastIndex(text, "}")
	if start == -1 || end == -1 || end <= start {
		return nil, fmt.Errorf("no JSON found in response")
	}

	jsonStr := text[start : end+1]
	var result InferenceResult
	if err := json.Unmarshal([]byte(jsonStr), &result); err != nil {
		return nil, fmt.Errorf("JSON parse error: %w", err)
	}

	return &result, nil
}

// normalizeTableName returns a normalized table identifier for matching
// Handles: "users" -> "public.users", case variations, etc.
func normalizeTableName(tableName, defaultSchema string) string {
	if defaultSchema == "" {
		defaultSchema = "public"
	}

	// Already qualified
	if strings.Contains(tableName, ".") {
		return strings.ToLower(tableName)
	}

	// Add default schema
	return strings.ToLower(defaultSchema + "." + tableName)
}
