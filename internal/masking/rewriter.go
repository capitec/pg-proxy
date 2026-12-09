// Package masking provides data obfuscation via SQL query rewriting.
package masking

import (
	"fmt"
	"log/slog"
	"strings"
)

// Rewriter transforms SELECT queries using the MaskingMetadata
type Rewriter struct {
	metadata *MaskingMetadata
	parser   *Parser
}

// NewRewriter creates a new query rewriter with metadata
func NewRewriter(metadata *MaskingMetadata) *Rewriter {
	return &Rewriter{
		metadata: metadata,
		parser:   NewParser(),
	}
}

// RewriteResult contains the result of a query rewrite
type RewriteResult struct {
	OriginalQuery  string
	RewrittenQuery string
	WasRewritten   bool

	// Columns that were masked deterministically
	MaskedColumns []MaskedColumnInfo

	// Tables that are not in config (need LLM)
	UnknownTables []UnknownTableInfo

	// True if all tables were known and fully masked
	FullyMasked bool

	// UnverifiedReasons lists stable reason codes for parts of the query the
	// rewriter could not prove safe (set by ASTRewriter only). When non-empty,
	// FullyMasked is false and the query must go through the unverified path.
	UnverifiedReasons []string

	// Error during rewriting (nil = success)
	Error error
}

// Rewrite transforms a query, masking known tables deterministically
// Returns info about unknown tables for potential LLM handling
func (r *Rewriter) Rewrite(sql string) *RewriteResult {
	result := &RewriteResult{
		OriginalQuery:  sql,
		RewrittenQuery: sql,
	}

	// Only rewrite SELECT queries
	if !r.parser.IsSelectQuery(sql) {
		result.FullyMasked = true // Non-SELECT doesn't need masking
		return result
	}

	// Parse the query
	parsed, err := r.parser.ParseSelect(sql)
	if err != nil {
		result.Error = fmt.Errorf("parse error: %w", err)
		return result
	}

	// Check for complex queries that we can't handle deterministically
	if parsed.IsCTE || parsed.IsComplex {
		result.Error = fmt.Errorf("complex query (CTE/UNION) requires LLM")
		return result
	}

	// Debug: log parsed tables
	var tableNames []string
	for _, tbl := range parsed.Tables {
		tableNames = append(tableNames, fmt.Sprintf("%s.%s", tbl.Schema, tbl.Table))
	}
	slog.Debug("parsed tables from query", "tables", tableNames, "count", len(parsed.Tables))

	// Categorize tables as known or unknown
	knownTables := make(map[string]*TableMaskingInfo)
	var unknownTables []UnknownTableInfo

	for _, tbl := range parsed.Tables {
		if tbl.Table == "(subquery)" {
			// Subqueries in FROM clause - need LLM
			result.Error = fmt.Errorf("subquery in FROM clause requires LLM")
			return result
		}

		schema := tbl.Schema
		if schema == "" {
			schema = "public"
		}

		tableInfo := r.metadata.GetTableInfo(schema, tbl.Table)
		if tableInfo != nil {
			key := schema + "." + tbl.Table
			knownTables[key] = tableInfo
			// Also map by table name alone (for resolved alias lookups)
			knownTables[tbl.Table] = tableInfo
			// Also map by alias if present
			if tbl.Alias != "" {
				knownTables[tbl.Alias] = tableInfo
			}
		} else {
			unknownTables = append(unknownTables, UnknownTableInfo{
				Schema: schema,
				Name:   tbl.Table,
				// Columns will be filled later if needed
			})
		}
	}

	result.UnknownTables = unknownTables

	// Handle SELECT * - expand to explicit columns
	if parsed.HasStar {
		expanded, err := r.expandStar(sql, parsed, knownTables)
		if err != nil {
			result.Error = fmt.Errorf("star expansion error: %w", err)
			return result
		}
		sql = expanded
		// Re-parse the expanded query
		parsed, err = r.parser.ParseSelect(sql)
		if err != nil {
			result.Error = fmt.Errorf("re-parse error: %w", err)
			return result
		}
	}

	// Build masking plan for known columns
	var maskPlan []columnMaskPlan
	for i, col := range parsed.Columns {
		// Skip expressions - they're already transformed
		if col.Column == "(expression)" || col.Column == "(subquery)" {
			continue
		}

		// Resolve table for this column
		tableKey := r.resolveColumnTable(col, parsed.Tables, knownTables)
		if tableKey == "" {
			slog.Warn("unable to resolve table for column, skipping masking", "column", col.Column, "table_ref", col.Table)
			continue
		}

		tableInfo := knownTables[tableKey]
		if tableInfo == nil {
			continue
		}

		colInfo := tableInfo.Columns[col.Column]
		if colInfo != nil && colInfo.Sensitive {
			maskPlan = append(maskPlan, columnMaskPlan{
				position: i,
				col:      col,
				colInfo:  colInfo,
				table:    tableInfo,
			})
			result.MaskedColumns = append(result.MaskedColumns, MaskedColumnInfo{
				Schema:   tableInfo.Schema,
				Table:    tableInfo.Name,
				Column:   col.Column,
				MaskType: colInfo.MaskType,
			})
		}
	}

	// If no unknown tables and we have a mask plan, we're fully deterministic
	if len(unknownTables) == 0 {
		result.FullyMasked = true
	}

	// Apply masking if needed
	if len(maskPlan) > 0 {
		rewritten, err := r.applyMaskPlan(sql, parsed, maskPlan)
		if err != nil {
			result.Error = err
			return result
		}
		result.RewrittenQuery = rewritten
		result.WasRewritten = true
	}

	return result
}

// columnMaskPlan holds masking info for a column
type columnMaskPlan struct {
	position int
	col      ColumnRef
	colInfo  *ColumnMaskingInfo
	table    *TableMaskingInfo
}

// resolveColumnTable finds which table a column belongs to
func (r *Rewriter) resolveColumnTable(col ColumnRef, tables []TableRef, knownTables map[string]*TableMaskingInfo) string {
	// If column has explicit table reference
	if col.Table != "" {
		// Check if it's an alias
		if info, ok := knownTables[col.Table]; ok {
			return info.Schema + "." + info.Name
		}
		// Check as schema.table
		if col.Schema != "" {
			key := col.Schema + "." + col.Table
			if _, ok := knownTables[key]; ok {
				return key
			}
		}
		// Check as public.table
		key := "public." + col.Table
		if _, ok := knownTables[key]; ok {
			return key
		}
		return ""
	}

	// Unqualified column - try to find in known tables
	// If only one table has this column, use it
	var foundIn string
	var foundCount int
	for key, info := range knownTables {
		// Skip aliases (they point to same table)
		if !strings.Contains(key, ".") {
			continue
		}
		if _, ok := info.Columns[col.Column]; ok {
			foundIn = key
			foundCount++
		}
	}

	if foundCount == 1 {
		return foundIn
	}

	// Ambiguous or not found
	return ""
}

// expandStar expands SELECT * to explicit column list
func (r *Rewriter) expandStar(sql string, parsed *ParsedSelect, knownTables map[string]*TableMaskingInfo) (string, error) {
	var expandedCols []string

	for _, col := range parsed.Columns {
		if !col.IsStar {
			// Keep non-star columns as-is
			if col.Alias != "" {
				expandedCols = append(expandedCols, fmt.Sprintf("%s AS %s", formatColumnRef(col), quoteIdentifier(col.Alias)))
			} else {
				expandedCols = append(expandedCols, formatColumnRef(col))
			}
			continue
		}

		// Expand star
		tableName := col.Table
		if tableName == "" {
			// Unqualified * - expand all tables
			for _, tbl := range parsed.Tables {
				if tbl.Table == "(subquery)" {
					return "", fmt.Errorf("cannot expand * with subquery")
				}

				schema := tbl.Schema
				if schema == "" {
					schema = "public"
				}
				key := schema + "." + tbl.Table

				tableInfo := knownTables[key]
				if tableInfo == nil {
					// Unknown table - can't expand
					return "", fmt.Errorf("cannot expand * for unknown table %s", key)
				}

				prefix := tbl.Table
				if tbl.Alias != "" {
					prefix = tbl.Alias
				}

				for _, colName := range tableInfo.AllColumns {
					expandedCols = append(expandedCols, fmt.Sprintf("%s.%s", quoteIdentifier(prefix), quoteIdentifier(colName)))
				}
			}
		} else {
			// Qualified table.* - expand just that table
			// Find the table info
			var tableInfo *TableMaskingInfo
			var prefix string

			for _, tbl := range parsed.Tables {
				if tbl.Table == tableName || tbl.Alias == tableName {
					schema := tbl.Schema
					if schema == "" {
						schema = "public"
					}
					key := schema + "." + tbl.Table
					tableInfo = knownTables[key]
					prefix = tableName
					break
				}
			}

			if tableInfo == nil {
				return "", fmt.Errorf("cannot expand %s.* for unknown table", tableName)
			}

			for _, colName := range tableInfo.AllColumns {
				expandedCols = append(expandedCols, fmt.Sprintf("%s.%s", quoteIdentifier(prefix), quoteIdentifier(colName)))
			}
		}
	}

	if len(expandedCols) == 0 {
		return "", fmt.Errorf("no columns found for expansion")
	}

	// Replace the SELECT list in the query
	return r.replaceSelectList(sql, expandedCols)
}

// replaceSelectList replaces the SELECT list with new columns
func (r *Rewriter) replaceSelectList(sql string, cols []string) (string, error) {
	// Find FROM keyword position to know where SELECT list ends
	upperSQL := strings.ToUpper(sql)
	fromIdx := strings.Index(upperSQL, " FROM ")
	if fromIdx == -1 {
		return "", fmt.Errorf("FROM clause not found")
	}

	// Find SELECT keyword position
	selectIdx := strings.Index(upperSQL, "SELECT")
	if selectIdx == -1 {
		return "", fmt.Errorf("SELECT keyword not found")
	}

	// Check for DISTINCT
	selectEnd := selectIdx + 6 // After "SELECT"
	remaining := strings.TrimSpace(upperSQL[selectEnd:fromIdx])
	if strings.HasPrefix(remaining, "DISTINCT") {
		selectEnd = selectIdx + 6 + strings.Index(upperSQL[selectEnd:], "DISTINCT") + 8
	}

	// Build new query
	newSelectList := strings.Join(cols, ", ")
	newSQL := sql[:selectEnd] + " " + newSelectList + sql[fromIdx:]

	return newSQL, nil
}

// applyMaskPlan applies masking expressions to the query
func (r *Rewriter) applyMaskPlan(sql string, parsed *ParsedSelect, plan []columnMaskPlan) (string, error) {
	if len(plan) == 0 {
		return sql, nil
	}

	// Build new SELECT list with masked columns
	var newCols []string

	// Create a map for quick lookup
	planMap := make(map[int]*columnMaskPlan)
	for i := range plan {
		planMap[plan[i].position] = &plan[i]
	}

	for i, col := range parsed.Columns {
		p := planMap[i]

		if p == nil {
			// No masking - keep original
			if col.Alias != "" {
				newCols = append(newCols, fmt.Sprintf("%s AS %s", formatColumnRef(col), quoteIdentifier(col.Alias)))
			} else if col.Column == "(expression)" || col.Column == "(subquery)" {
				// Expression - need to preserve original SQL
				// This is tricky - for now just mark it
				newCols = append(newCols, formatColumnRef(col))
			} else {
				newCols = append(newCols, formatColumnRef(col))
			}
		} else {
			// Apply masking
			colExpr := formatColumnRef(col)
			alias := col.Alias
			if alias == "" {
				alias = col.Column // Preserve original column name as alias
			}

			maskedExpr := GenerateMaskExpressionWithAlias(colExpr, alias, p.colInfo.MaskType, p.colInfo.Params)
			newCols = append(newCols, maskedExpr)
		}
	}

	// Build new query
	return r.replaceSelectList(sql, newCols)
}

// AllTablesKnown returns true if all tables in the query are in config
func (r *RewriteResult) AllTablesKnown() bool {
	return len(r.UnknownTables) == 0
}

// NeedsLLM returns true if LLM inference is needed
func (r *RewriteResult) NeedsLLM() bool {
	return len(r.UnknownTables) > 0 || r.Error != nil
}

// formatColumnRef formats a column reference back to SQL
// Uses TableAlias (the original alias from SQL) instead of Table (resolved name) for proper SQL generation
func formatColumnRef(col ColumnRef) string {
	// Use TableAlias if available (preserves original alias), otherwise fall back to Table
	tableRef := col.TableAlias
	if tableRef == "" {
		tableRef = col.Table
	}

	if col.Schema != "" {
		return fmt.Sprintf("%s.%s.%s", quoteIdentifier(col.Schema), quoteIdentifier(tableRef), quoteIdentifier(col.Column))
	}
	if tableRef != "" {
		return fmt.Sprintf("%s.%s", quoteIdentifier(tableRef), quoteIdentifier(col.Column))
	}
	return quoteIdentifier(col.Column)
}
