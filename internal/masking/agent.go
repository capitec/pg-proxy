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

	pg_query "github.com/pganalyze/pg_query_go/v6"

	"pgproxy/internal/agent"
	"pgproxy/internal/config"
	"pgproxy/internal/redact"
)

// MaskingAgent handles query rewriting using hybrid deterministic + LLM approach
type MaskingAgent struct {
	llm            agent.Converser
	db             *sql.DB
	metadata       *MaskingMetadata
	inferenceCache InferredMaskingCache // Cache for LLM-inferred masking decisions
	dbName         string               // Database name for cache keys

	// columnLookup returns a table's column names; nil means getTableColumns.
	columnLookup func(ctx context.Context, schema, table string) ([]string, error)

	// sendRawQuery puts the query in the prompt verbatim
	// (LLM_SEND_RAW_QUERY=true); by default it is normalized.
	sendRawQuery bool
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
		inferenceCache: inferenceCache,
		dbName:         dbName,
		sendRawQuery:   cfg.LLMSendRawQuery,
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

// agentOutcome is the result of completing masking for unknown tables.
type agentOutcome struct {
	Query    string // query to forward
	Verified bool   // true when every table was masked from a known classification
	Reason   string // reason code when not verified
}

// CompleteMasking masks a query that reads tables missing from the masking
// config. result is the deterministic rewrite of query (known tables already
// masked). The classification of each unknown table comes from the inference
// cache or, failing that, from the LLM, and is then applied deterministically
// by the AST rewriter, exactly as for configured tables.
//
// It never returns an error: an LLM failure yields an unverified outcome that
// forwards the deterministic result, so a read never fails because of the AI.
func (a *MaskingAgent) CompleteMasking(ctx context.Context, query string, result *RewriteResult) agentOutcome {
	fallback := func(reason string) agentOutcome {
		return agentOutcome{Query: result.RewrittenQuery, Reason: reason}
	}
	if len(result.UnknownTables) == 0 {
		return fallback("no_unknown_tables")
	}

	slog.Debug("completing masking for unknown tables",
		"unknown_tables", len(result.UnknownTables),
		"has_cache", a.inferenceCache != nil,
	)

	// Get column info for unknown tables
	unknownTablesWithColumns, enrichOK := a.enrichUnknownTables(ctx, result.UnknownTables)

	// Try cached inference decisions first
	if a.inferenceCache != nil && a.dbName != "" && enrichOK {
		cached, allCached := a.lookupCachedInference(ctx, unknownTablesWithColumns)
		if allCached {
			if out, ok := a.applyInference(query, unknownTablesWithColumns, cached); ok {
				slog.Debug("all unknown tables resolved from inference cache",
					"tables", len(unknownTablesWithColumns),
				)
				return out
			}
		}
	}

	if !enrichOK {
		// Without the column list neither the cache key nor a complete
		// classification can be built.
		return fallback("unknown_table_columns_unavailable")
	}

	// The query as the LLM may see it. By default its constants are replaced
	// by $n placeholders (LLM_SEND_RAW_QUERY=true sends it verbatim). If it
	// cannot be normalized nothing is sent: that is an LLM failure.
	promptQuery := result.RewrittenQuery
	if !a.sendRawQuery {
		n, err := redact.NormalizeQuery(result.RewrittenQuery)
		if err != nil {
			slog.Warn("query could not be normalized for the LLM, nothing sent", "masking_unverified", true)
			return fallback("llm_failure")
		}
		promptQuery = n
	}

	// Build LLM context
	llmContext := a.metadata.FormatPartialMaskingContext(
		result.OriginalQuery,
		promptQuery,
		result.MaskedColumns,
		unknownTablesWithColumns,
	)

	llmResult, inferred, err := a.completeMaskingWithLLM(ctx, llmContext, unknownTablesWithColumns)
	if err != nil {
		slog.Warn("LLM masking failed", "masking_unverified", true, "error", err)
		return fallback("llm_failure")
	}

	// Prefer applying the LLM's per-table classification deterministically:
	// it is the same path later (cached) executions take.
	if out, ok := a.applyInference(query, unknownTablesWithColumns, inferred); ok {
		return out
	}

	// The SQL the LLM wrote is based on the normalized query it was shown:
	// its $n placeholders have no values, so it cannot be forwarded.
	if !a.sendRawQuery {
		return fallback("llm_classification_incomplete")
	}

	// The classification did not cover every table: fall back to the SQL the
	// LLM wrote, but only if it is a single plain SELECT.
	if err := validateLLMQuery(llmResult.RewrittenQuery); err != nil {
		slog.Warn("LLM returned unusable SQL", "masking_unverified", true, "error", err)
		return fallback("llm_invalid_sql")
	}
	return agentOutcome{Query: llmResult.RewrittenQuery, Verified: true}
}

// validateLLMQuery checks that SQL produced by the LLM is exactly one SELECT
// statement and nothing else (no extra statements, no data-modifying CTEs).
func validateLLMQuery(sql string) error {
	parsed, err := pg_query.Parse(sql)
	if err != nil {
		return fmt.Errorf("does not parse: %w", err)
	}
	if len(parsed.Stmts) != 1 {
		return fmt.Errorf("expected 1 statement, got %d", len(parsed.Stmts))
	}
	sel := parsed.Stmts[0].Stmt.GetSelectStmt()
	if sel == nil {
		return fmt.Errorf("not a SELECT statement")
	}
	if sel.IntoClause != nil {
		return fmt.Errorf("SELECT INTO is not allowed")
	}
	bad := false
	walkNode(parsed.Stmts[0].Stmt, func(n *pg_query.Node) bool {
		if cte := n.GetCommonTableExpr(); cte != nil && cte.Ctequery.GetSelectStmt() == nil {
			bad = true
		}
		if fc := n.GetFuncCall(); fc != nil {
			if name, _ := funcName(fc); dynamicSQLFunctions[name] {
				bad = true
			}
		}
		return !bad
	})
	if bad {
		return fmt.Errorf("contains a data-modifying CTE or dynamic SQL function")
	}
	return nil
}

// applyInference rewrites query with the known tables plus the inferred
// classification of every unknown table. ok is false when some table has no
// classification or the result is still not fully masked.
func (a *MaskingAgent) applyInference(query string, unknownTables []UnknownTableInfo, inferred map[string]*InferredTableMasking) (agentOutcome, bool) {
	overlay := a.metadata.withInferredTables(unknownTables, inferred)
	if overlay == nil {
		return agentOutcome{}, false
	}
	res := NewASTRewriter(overlay).Rewrite(query)
	if res.Error != nil || !res.FullyMasked {
		slog.Debug("inferred masking did not fully mask query",
			"error", res.Error,
			"unknown_tables", len(res.UnknownTables),
			"unverified_reasons", res.UnverifiedReasons,
		)
		return agentOutcome{}, false
	}
	return agentOutcome{Query: res.RewrittenQuery, Verified: true}, true
}

// withInferredTables returns a copy of the metadata in which every unknown
// table is known, using its inferred classification. A column the
// classification does not mention is treated as sensitive (full mask): the
// LLM was shown it and said nothing, and silence is not proof it is safe.
// Returns nil if any unknown table lacks a classification or a column list.
func (m *MaskingMetadata) withInferredTables(unknownTables []UnknownTableInfo, inferred map[string]*InferredTableMasking) *MaskingMetadata {
	known := make(map[string]*TableMaskingInfo, len(m.KnownTables)+len(unknownTables))
	for k, v := range m.KnownTables {
		known[k] = v
	}
	for _, ut := range unknownTables {
		inf := inferred[ut.Schema+"."+ut.Name]
		if inf == nil || len(ut.Columns) == 0 {
			return nil
		}
		info := &TableMaskingInfo{
			Schema:     ut.Schema,
			Name:       ut.Name,
			Columns:    make(map[string]*ColumnMaskingInfo, len(ut.Columns)),
			AllColumns: append([]string{}, ut.Columns...),
		}
		for _, col := range ut.Columns {
			ci := &ColumnMaskingInfo{Name: col, Sensitive: true, MaskType: MaskFull}
			if ic := inf.Columns[col]; ic != nil {
				ci.Sensitive = ic.IsSensitive
				ci.MaskType = ic.MaskType
				if ci.Sensitive && !knownMaskTypes[ci.MaskType] {
					ci.MaskType = MaskFull
				}
				// Inferred parameters are LLM output.
				ci.Params = SanitizeMaskParams(ci.MaskType, ic.Params)
			}
			info.Columns[col] = ci
		}
		known[ut.Schema+"."+ut.Name] = info
	}
	return &MaskingMetadata{
		KnownTables:          known,
		InferencePatterns:    m.InferencePatterns,
		UnknownTableBehavior: m.UnknownTableBehavior,
	}
}

// enrichUnknownTables fetches column info for unknown tables. ok is false if
// the columns of any table could not be read.
func (a *MaskingAgent) enrichUnknownTables(ctx context.Context, tables []UnknownTableInfo) ([]UnknownTableInfo, bool) {
	result := make([]UnknownTableInfo, len(tables))
	copy(result, tables)

	lookup := a.columnLookup
	if lookup == nil {
		lookup = a.getTableColumns
	}

	ok := true
	for i := range result {
		columns, err := lookup(ctx, result[i].Schema, result[i].Name)
		if err != nil || len(columns) == 0 {
			slog.Debug("failed to get columns for table",
				"table", result[i].Schema+"."+result[i].Name,
				"error", err,
			)
			ok = false
			continue
		}
		result[i].Columns = columns
	}

	return result, ok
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

// lookupCachedInference fetches the cached classification of every unknown
// table. allCached is true only when there is at least one table and every
// one of them was found.
func (a *MaskingAgent) lookupCachedInference(ctx context.Context, unknownTables []UnknownTableInfo) (map[string]*InferredTableMasking, bool) {
	cachedMaskings := make(map[string]*InferredTableMasking)
	allCached := len(unknownTables) > 0

	for _, utable := range unknownTables {
		// Compute metadata hash for this table - MUST match the hash used when caching
		columnTypes := make(map[string]string)
		for _, colName := range utable.Columns {
			// We only have column names, not types - use placeholder for hash
			columnTypes[colName] = "unknown"
		}
		metadataHash := ComputeTableMetadataHash(utable.Schema, utable.Name, columnTypes)

		slog.Debug("checking inference cache",
			"table", utable.Schema+"."+utable.Name,
			"metadata_hash", metadataHash[:16]+"...",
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

	return cachedMaskings, allCached
}

// completeMaskingWithLLM uses the LLM to complete masking for unknown tables,
// returning its answer and the per-table classification derived from it, and
// caches that classification for future queries.
func (a *MaskingAgent) completeMaskingWithLLM(ctx context.Context, context string, unknownTables []UnknownTableInfo) (*LLMCompletionResult, map[string]*InferredTableMasking, error) {
	messages := []agent.ConversationMessage{
		agent.GetUserTextMessage(context),
	}

	resp, err := a.llm.Converse(ctx, maskingCompletionPrompt, messages, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("LLM converse failed: %w", err)
	}

	// Parse the response
	result, err := parseLLMCompletionResult(resp.TextContent)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to parse LLM response: %w", err)
	}

	// Log what LLM did
	if len(result.NewlyMaskedColumns) > 0 {
		slog.Info("LLM masked additional columns",
			"count", len(result.NewlyMaskedColumns),
			"columns", formatLLMMaskedColumns(result.NewlyMaskedColumns),
		)
	}

	// Derive (and cache) the inference decisions for each unknown table
	inferred := a.cacheInferenceResults(ctx, result, unknownTables)

	return result, inferred, nil
}

// cacheInferenceResults turns LLM decisions into per-table classifications,
// keyed "schema.table", and stores them in the inference cache when one is
// configured.
func (a *MaskingAgent) cacheInferenceResults(ctx context.Context, result *LLMCompletionResult, unknownTables []UnknownTableInfo) map[string]*InferredTableMasking {
	inferred := make(map[string]*InferredTableMasking)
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
		llmTableName = unquoteLLMName(llmTableName)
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

		tableInferences[key].columns[unquoteLLMName(mc.Column)] = &InferredColumnMask{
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

		tableInferences[key].columns[unquoteLLMName(uc.Column)] = &InferredColumnMask{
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
		inferred[key] = inference

		if a.inferenceCache == nil || a.dbName == "" {
			continue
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
	return inferred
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
	fmt.Fprintf(&sb, "Table: %s.%s\n", catalogName(schema), catalogName(table))
	sb.WriteString("Columns:\n")
	for _, col := range columns {
		fmt.Fprintf(&sb, "  - %s\n", catalogName(col))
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
		columnMasks[unquoteLLMName(sc.Column)] = &InferredColumnMask{
			ColumnName:  sc.Column,
			IsSensitive: true,
			MaskType:    MaskType(sc.MaskType),
			Reason:      sc.Reason,
			Confidence:  sc.Confidence,
		}
	}
	for _, nc := range inferenceResult.NonSensitiveColumns {
		columnMasks[unquoteLLMName(nc.Column)] = &InferredColumnMask{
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
