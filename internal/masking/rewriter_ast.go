// Package masking provides data obfuscation via SQL query rewriting.
package masking

import (
	"fmt"

	pg_query "github.com/pganalyze/pg_query_go/v6"
)

// ASTRewriter transforms SELECT queries by walking and modifying the AST
type ASTRewriter struct {
	metadata *MaskingMetadata
}

// NewASTRewriter creates a new AST-based query rewriter
func NewASTRewriter(metadata *MaskingMetadata) *ASTRewriter {
	return &ASTRewriter{
		metadata: metadata,
	}
}

// Rewrite transforms a query using AST manipulation
func (r *ASTRewriter) Rewrite(sql string) *RewriteResult {
	result := &RewriteResult{
		OriginalQuery:  sql,
		RewrittenQuery: sql,
	}

	// Parse the query into AST
	parseResult, err := pg_query.Parse(sql)
	if err != nil {
		result.Error = fmt.Errorf("parse error: %w", err)
		return result
	}

	if len(parseResult.Stmts) == 0 {
		result.FullyMasked = true
		return result
	}

	// Only handle single statements
	if len(parseResult.Stmts) > 1 {
		result.Error = fmt.Errorf("multiple statements not supported")
		return result
	}

	stmt := parseResult.Stmts[0].Stmt
	selectStmt := stmt.GetSelectStmt()
	if selectStmt == nil {
		// Not a SELECT - pass through
		result.FullyMasked = true
		return result
	}

	// Check for UNION/INTERSECT/EXCEPT in the main query (not CTE body)
	if selectStmt.Op != pg_query.SetOperation_SETOP_NONE {
		result.Error = fmt.Errorf("UNION/INTERSECT/EXCEPT requires LLM")
		return result
	}

	// Build sensitivity environment - this tracks which columns are sensitive
	// through CTEs, subqueries, and table references
	env := NewSensitivityEnv(r.metadata)

	// Analyze CTEs to build sensitivity info (but DON'T modify them)
	if ctes := selectStmt.WithClause.GetCtes(); len(ctes) > 0 {
		analyzer := NewCTEAnalyzer(r.metadata)
		if err := analyzer.AnalyzeCTEs(ctes, env); err != nil {
			result.Error = err
			return result
		}
	}

	// Register tables from FROM clause
	hasSubquery := r.registerTablesInEnv(selectStmt.FromClause, env)
	if hasSubquery {
		result.Error = fmt.Errorf("subquery in FROM requires LLM")
		return result
	}

	// Check for unknown tables (tables not in metadata and not CTEs)
	unknownTables := r.checkUnknownTables(selectStmt.FromClause, env)
	if len(unknownTables) > 0 {
		result.UnknownTables = unknownTables
		return result
	}

	// Build table map for star expansion (legacy approach, kept for compatibility)
	tableMap := r.buildTableMapFromEnv(selectStmt, env)

	// Process the SELECT list - walk and transform each target
	modified := false
	for _, target := range selectStmt.TargetList {
		resTarget := target.GetResTarget()
		if resTarget == nil {
			continue
		}

		// Check if this is a star expansion needed
		if r.isStarTarget(resTarget) {
			// Expand star in-place
			expanded, err := r.expandStarAST(selectStmt, resTarget, tableMap)
			if err != nil {
				result.Error = fmt.Errorf("star expansion error: %w", err)
				return result
			}
			if expanded {
				modified = true
			}
		}
	}

	// Re-process after star expansion
	if modified {
		// Re-deparse and re-parse to get clean AST
		newSQL, err := pg_query.Deparse(parseResult)
		if err != nil {
			result.Error = fmt.Errorf("deparse after star expansion: %w", err)
			return result
		}
		parseResult, err = pg_query.Parse(newSQL)
		if err != nil {
			result.Error = fmt.Errorf("re-parse after star expansion: %w", err)
			return result
		}
		selectStmt = parseResult.Stmts[0].Stmt.GetSelectStmt()
	}

	// Now apply masking transformations to the FINAL SELECT only
	// Use the sensitivity environment to determine what needs masking
	walker := NewExpressionWalker(env)

	for i, target := range selectStmt.TargetList {
		resTarget := target.GetResTarget()
		if resTarget == nil {
			continue
		}

		// Walk the expression to determine if it's sensitive
		sens := walker.WalkNode(resTarget.Val)
		if sens != nil && sens.IsSensitive {
			// Get the output column name for the alias
			outputName := resTarget.Name
			if outputName == "" {
				// Infer from expression
				if colRef := resTarget.Val.GetColumnRef(); colRef != nil {
					for _, field := range colRef.Fields {
						if str := field.GetString_(); str != nil {
							outputName = str.Sval
						}
					}
				}
			}

			// Create masked node
			maskInfo := &columnMaskInfo{
				schema:   sens.SourceSchema,
				table:    sens.SourceTable,
				column:   outputName,
				maskType: sens.MaskType,
				params:   sens.Params,
			}

			newVal := r.createMaskedNode(resTarget, maskInfo)
			if newVal != nil {
				selectStmt.TargetList[i] = newVal
				result.WasRewritten = true
				result.MaskedColumns = append(result.MaskedColumns, MaskedColumnInfo{
					Schema:   maskInfo.schema,
					Table:    maskInfo.table,
					Column:   maskInfo.column,
					MaskType: maskInfo.maskType,
				})
			}
		}
	}

	if result.WasRewritten {
		// Deparse back to SQL
		newSQL, err := pg_query.Deparse(parseResult)
		if err != nil {
			result.Error = fmt.Errorf("deparse error: %w", err)
			return result
		}
		result.RewrittenQuery = newSQL
	}

	result.FullyMasked = len(result.UnknownTables) == 0
	return result
}

// registerTablesInEnv registers tables from FROM clause into the sensitivity environment
func (r *ASTRewriter) registerTablesInEnv(fromClause []*pg_query.Node, env *SensitivityEnv) bool {
	hasSubquery := false
	for _, fromItem := range fromClause {
		if r.registerTableNodeInEnv(fromItem, env) {
			hasSubquery = true
		}
	}
	return hasSubquery
}

// registerTableNodeInEnv recursively registers tables from a FROM clause node
func (r *ASTRewriter) registerTableNodeInEnv(node *pg_query.Node, env *SensitivityEnv) bool {
	if node == nil {
		return false
	}

	switch n := node.Node.(type) {
	case *pg_query.Node_RangeVar:
		rv := n.RangeVar
		tableName := rv.Relname

		// Check if this is a CTE reference (already in env)
		if env.GetTableColumns(tableName) != nil {
			// Already registered as CTE - just add alias if needed
			if rv.Alias != nil && rv.Alias.Aliasname != "" {
				alias := rv.Alias.Aliasname
				if cols := env.GetTableColumns(tableName); cols != nil {
					env.scopes[alias] = cols
				}
			}
			return false
		}

		// Regular table - register from metadata
		schema := rv.Schemaname
		alias := ""
		if rv.Alias != nil {
			alias = rv.Alias.Aliasname
		}
		env.RegisterTable(schema, tableName, alias)
		return false

	case *pg_query.Node_JoinExpr:
		left := r.registerTableNodeInEnv(n.JoinExpr.Larg, env)
		right := r.registerTableNodeInEnv(n.JoinExpr.Rarg, env)
		return left || right

	case *pg_query.Node_RangeSubselect:
		return true // Subquery in FROM
	}

	return false
}

// checkUnknownTables checks for tables not in metadata and not CTEs
func (r *ASTRewriter) checkUnknownTables(fromClause []*pg_query.Node, env *SensitivityEnv) []UnknownTableInfo {
	var unknowns []UnknownTableInfo
	for _, fromItem := range fromClause {
		unknowns = append(unknowns, r.checkUnknownTablesInNode(fromItem, env)...)
	}
	return unknowns
}

// checkUnknownTablesInNode recursively checks for unknown tables
func (r *ASTRewriter) checkUnknownTablesInNode(node *pg_query.Node, env *SensitivityEnv) []UnknownTableInfo {
	if node == nil {
		return nil
	}

	var unknowns []UnknownTableInfo

	switch n := node.Node.(type) {
	case *pg_query.Node_RangeVar:
		rv := n.RangeVar
		tableName := rv.Relname

		// Check if it's a CTE (already in env from CTE analysis)
		if env.GetTableColumns(tableName) != nil {
			return nil // It's a CTE, not unknown
		}

		// Check if table exists in metadata
		schema := rv.Schemaname
		if schema == "" {
			schema = "public"
		}
		if r.metadata.GetTableInfo(schema, tableName) == nil {
			unknowns = append(unknowns, UnknownTableInfo{
				Schema: schema,
				Name:   tableName,
			})
		}

	case *pg_query.Node_JoinExpr:
		unknowns = append(unknowns, r.checkUnknownTablesInNode(n.JoinExpr.Larg, env)...)
		unknowns = append(unknowns, r.checkUnknownTablesInNode(n.JoinExpr.Rarg, env)...)
	}

	return unknowns
}

// buildTableMapFromEnv builds a tableMapInfo from the sensitivity environment
// This is used for star expansion which still needs the old format
func (r *ASTRewriter) buildTableMapFromEnv(selectStmt *pg_query.SelectStmt, env *SensitivityEnv) *tableMapInfo {
	tm := &tableMapInfo{
		tables: make(map[string]*tableEntry),
		ctes:   make(map[string]*cteInfo),
	}

	for _, fromItem := range selectStmt.FromClause {
		r.buildTableMapFromNodeWithEnv(fromItem, tm, env)
	}

	return tm
}

// buildTableMapFromNodeWithEnv builds table map entries from a FROM clause node
func (r *ASTRewriter) buildTableMapFromNodeWithEnv(node *pg_query.Node, tm *tableMapInfo, env *SensitivityEnv) {
	if node == nil {
		return
	}

	switch n := node.Node.(type) {
	case *pg_query.Node_RangeVar:
		rv := n.RangeVar
		tableName := rv.Relname

		// Check if this is a CTE reference
		if cteCols := env.GetTableColumns(tableName); cteCols != nil {
			// Build cteInfo from sensitivity info
			cte := &cteInfo{
				name:    tableName,
				columns: make([]string, 0),
			}
			for colName := range cteCols {
				cte.columns = append(cte.columns, colName)
			}
			tm.ctes[tableName] = cte

			entry := &tableEntry{
				name:    tableName,
				isCTE:   true,
				cteInfo: cte,
			}
			if rv.Alias != nil {
				entry.alias = rv.Alias.Aliasname
				tm.tables[entry.alias] = entry
			}
			tm.tables[tableName] = entry
			return
		}

		// Regular table
		schema := rv.Schemaname
		if schema == "" {
			schema = "public"
		}

		entry := &tableEntry{
			schema: schema,
			name:   tableName,
		}
		if rv.Alias != nil {
			entry.alias = rv.Alias.Aliasname
		}

		entry.info = r.metadata.GetTableInfo(schema, tableName)

		if entry.alias != "" {
			tm.tables[entry.alias] = entry
		}
		tm.tables[entry.name] = entry
		tm.tables[schema+"."+entry.name] = entry

	case *pg_query.Node_JoinExpr:
		r.buildTableMapFromNodeWithEnv(n.JoinExpr.Larg, tm, env)
		r.buildTableMapFromNodeWithEnv(n.JoinExpr.Rarg, tm, env)

	case *pg_query.Node_RangeSubselect:
		tm.hasSubquery = true
	}
}

// tableEntry holds info about a table in the FROM clause
type tableEntry struct {
	schema  string
	name    string
	alias   string
	info    *TableMaskingInfo
	isCTE   bool     // True if this is a CTE reference
	cteInfo *cteInfo // CTE-specific info (if isCTE is true)
}

// cteInfo holds information about a CTE for masking purposes
type cteInfo struct {
	name    string
	columns []string // Output column names
}

// tableMapInfo holds the mapping of tables and aliases
type tableMapInfo struct {
	tables      map[string]*tableEntry // keyed by alias or name
	hasSubquery bool
	ctes        map[string]*cteInfo // CTE definitions by name
}

// isStarTarget checks if a ResTarget is a SELECT * or table.*
func (r *ASTRewriter) isStarTarget(resTarget *pg_query.ResTarget) bool {
	if resTarget.Val == nil {
		return false
	}
	colRef := resTarget.Val.GetColumnRef()
	if colRef == nil {
		return false
	}
	for _, field := range colRef.Fields {
		if field.GetAStar() != nil {
			return true
		}
	}
	return false
}

// expandStarAST expands SELECT * in the AST (returns true if expansion happened)
func (r *ASTRewriter) expandStarAST(selectStmt *pg_query.SelectStmt, resTarget *pg_query.ResTarget, tm *tableMapInfo) (bool, error) {
	colRef := resTarget.Val.GetColumnRef()
	if colRef == nil {
		return false, nil
	}

	// Determine if this is "SELECT *" or "SELECT table.*"
	var tablePrefix string
	for _, field := range colRef.Fields {
		if str := field.GetString_(); str != nil {
			tablePrefix = str.Sval
		}
	}

	// Build list of new target nodes to replace the star
	var newTargets []*pg_query.Node

	if tablePrefix != "" {
		// table.* - expand only that table's columns
		entry := tm.tables[tablePrefix]
		if entry == nil {
			return false, fmt.Errorf("unknown table for star expansion: %s", tablePrefix)
		}

		// Handle CTE reference
		if entry.isCTE && entry.cteInfo != nil {
			for _, colName := range entry.cteInfo.columns {
				node := r.createColumnRefNode(tablePrefix, colName)
				newTargets = append(newTargets, node)
			}
		} else if entry.info != nil {
			// Regular table
			for _, colName := range entry.info.AllColumns {
				node := r.createColumnRefNode(tablePrefix, colName)
				newTargets = append(newTargets, node)
			}
		} else {
			return false, fmt.Errorf("unknown table for star expansion: %s", tablePrefix)
		}
	} else {
		// SELECT * - expand all tables' columns
		// Need to iterate in a consistent order, so collect tables first
		seen := make(map[string]bool)
		for _, entry := range tm.tables {
			// Avoid duplicates (same table may be keyed by name and alias)
			key := entry.schema + "." + entry.name
			if entry.isCTE {
				key = "cte:" + entry.name
			}
			if seen[key] {
				continue
			}
			seen[key] = true

			// Use alias if present, otherwise table name
			prefix := entry.name
			if entry.alias != "" {
				prefix = entry.alias
			}

			// Handle CTE reference
			if entry.isCTE && entry.cteInfo != nil {
				for _, colName := range entry.cteInfo.columns {
					node := r.createColumnRefNode(prefix, colName)
					newTargets = append(newTargets, node)
				}
			} else if entry.info != nil {
				// Regular table
				for _, colName := range entry.info.AllColumns {
					node := r.createColumnRefNode(prefix, colName)
					newTargets = append(newTargets, node)
				}
			}
		}
	}

	if len(newTargets) == 0 {
		return false, nil
	}

	// Find and replace the star target in the target list
	for i, target := range selectStmt.TargetList {
		if target.GetResTarget() == resTarget {
			// Replace this single star with expanded columns
			newList := make([]*pg_query.Node, 0, len(selectStmt.TargetList)-1+len(newTargets))
			newList = append(newList, selectStmt.TargetList[:i]...)
			newList = append(newList, newTargets...)
			newList = append(newList, selectStmt.TargetList[i+1:]...)
			selectStmt.TargetList = newList
			return true, nil
		}
	}

	return false, nil
}

// createColumnRefNode creates an AST node for a column reference (table.column)
func (r *ASTRewriter) createColumnRefNode(tablePrefix, columnName string) *pg_query.Node {
	// Build: SELECT table.column
	// We parse a simple SELECT to get a proper AST node
	sql := fmt.Sprintf("SELECT %s.%s", quoteIdentifier(tablePrefix), quoteIdentifier(columnName))
	parsed, err := pg_query.Parse(sql)
	if err != nil || len(parsed.Stmts) == 0 {
		return nil
	}
	selectStmt := parsed.Stmts[0].Stmt.GetSelectStmt()
	if selectStmt == nil || len(selectStmt.TargetList) == 0 {
		return nil
	}
	return selectStmt.TargetList[0]
}

// columnMaskInfo holds masking info for a column
type columnMaskInfo struct {
	schema   string
	table    string
	column   string
	maskType MaskType
	params   map[string]any
}

// createMaskedNode creates a new AST node with the masking function applied
func (r *ASTRewriter) createMaskedNode(resTarget *pg_query.ResTarget, maskInfo *columnMaskInfo) *pg_query.Node {
	// Get the masking SQL expression
	colRef := resTarget.Val.GetColumnRef()
	if colRef == nil {
		return nil
	}

	// Build column reference string
	var colExpr string
	for i, field := range colRef.Fields {
		if str := field.GetString_(); str != nil {
			if i > 0 {
				colExpr += "."
			}
			colExpr += quoteIdentifier(str.Sval)
		}
	}

	// Determine alias
	alias := resTarget.Name
	if alias == "" {
		alias = maskInfo.column
	}

	// Generate the masking expression SQL
	maskExpr := GenerateMaskExpression(colExpr, maskInfo.maskType, maskInfo.params)

	// Parse the mask expression into an AST node
	exprSQL := fmt.Sprintf("SELECT %s AS %s", maskExpr, quoteIdentifier(alias))
	exprParsed, err := pg_query.Parse(exprSQL)
	if err != nil {
		return nil
	}

	if len(exprParsed.Stmts) == 0 {
		return nil
	}

	exprSelect := exprParsed.Stmts[0].Stmt.GetSelectStmt()
	if exprSelect == nil || len(exprSelect.TargetList) == 0 {
		return nil
	}

	// Return the new target node
	return exprSelect.TargetList[0]
}
