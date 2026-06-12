// Package masking provides data obfuscation via SQL query rewriting.
package masking

import (
	pg_query "github.com/pganalyze/pg_query_go/v6"
)

// ColumnSensitivity tracks sensitivity information for a column
type ColumnSensitivity struct {
	IsSensitive  bool
	SourceSchema string   // Original source schema (for tracking lineage)
	SourceTable  string   // Original source table
	SourceColumn string   // Original source column
	MaskType     MaskType // How to mask this column
	Params       map[string]any
}

// SensitivityEnv tracks column sensitivities across scopes (tables, CTEs, subqueries)
type SensitivityEnv struct {
	// scopes maps scope name (table/CTE/alias) to column sensitivities
	// e.g., "users" -> {"email": {sensitive: true, ...}}
	// e.g., "active_users" (CTE) -> {"email": {sensitive: true, ...}}
	scopes map[string]map[string]*ColumnSensitivity

	// metadata provides base table sensitivity info
	metadata *MaskingMetadata
}

// NewSensitivityEnv creates a new sensitivity environment
func NewSensitivityEnv(metadata *MaskingMetadata) *SensitivityEnv {
	return &SensitivityEnv{
		scopes:   make(map[string]map[string]*ColumnSensitivity),
		metadata: metadata,
	}
}

// RegisterTable registers a real database table in the environment
func (env *SensitivityEnv) RegisterTable(schema, table, alias string) {
	if schema == "" {
		schema = "public"
	}

	// Get table info from metadata
	tableInfo := env.metadata.GetTableInfo(schema, table)

	// Only register tables that exist in metadata (known tables)
	// Unknown tables should be detected by checkUnknownTables() instead
	if tableInfo == nil {
		return
	}

	cols := make(map[string]*ColumnSensitivity)
	for colName, colInfo := range tableInfo.Columns {
		cols[colName] = &ColumnSensitivity{
			IsSensitive:  colInfo.Sensitive,
			SourceSchema: schema,
			SourceTable:  table,
			SourceColumn: colName,
			MaskType:     colInfo.MaskType,
			Params:       colInfo.Params,
		}
	}

	// Register under both table name and alias
	env.scopes[table] = cols
	if schema != "" {
		env.scopes[schema+"."+table] = cols
	}
	if alias != "" && alias != table {
		env.scopes[alias] = cols
	}
}

// RegisterCTE registers a CTE's output columns in the environment
func (env *SensitivityEnv) RegisterCTE(cteName string, columns map[string]*ColumnSensitivity) {
	env.scopes[cteName] = columns
}

// LookupColumn looks up sensitivity for a column, optionally qualified by table/alias
func (env *SensitivityEnv) LookupColumn(tableOrAlias, column string) *ColumnSensitivity {
	if tableOrAlias != "" {
		if scope, ok := env.scopes[tableOrAlias]; ok {
			if sens, ok := scope[column]; ok {
				return sens
			}
		}
		return nil
	}

	// Unqualified column - search all scopes
	for _, scope := range env.scopes {
		if sens, ok := scope[column]; ok {
			return sens
		}
	}
	return nil
}

// GetTableColumns returns all columns for a table/CTE (for SELECT * expansion)
func (env *SensitivityEnv) GetTableColumns(tableOrAlias string) map[string]*ColumnSensitivity {
	if scope, ok := env.scopes[tableOrAlias]; ok {
		return scope
	}
	return nil
}

// GetAllColumns returns all columns from all registered tables/CTEs
// Used for unqualified SELECT *
func (env *SensitivityEnv) GetAllColumns() map[string]*ColumnSensitivity {
	result := make(map[string]*ColumnSensitivity)
	seen := make(map[string]bool)

	for _, scope := range env.scopes {
		for colName, sens := range scope {
			// Avoid duplicates (same column from same source)
			key := sens.SourceTable + "." + sens.SourceColumn
			if sens.SourceTable == "" {
				key = colName // For expressions/derived columns
			}
			if !seen[key] {
				seen[key] = true
				result[colName] = sens
			}
		}
	}
	return result
}

// ExpressionWalker determines sensitivity of SQL expressions
type ExpressionWalker struct {
	env *SensitivityEnv
}

// NewExpressionWalker creates a new expression walker
func NewExpressionWalker(env *SensitivityEnv) *ExpressionWalker {
	return &ExpressionWalker{env: env}
}

// WalkNode determines if a node/expression is sensitive
// Returns sensitivity info if sensitive, nil if not
func (w *ExpressionWalker) WalkNode(node *pg_query.Node) *ColumnSensitivity {
	if node == nil {
		return nil
	}

	switch n := node.Node.(type) {
	case *pg_query.Node_ColumnRef:
		return w.walkColumnRef(n.ColumnRef)

	case *pg_query.Node_AExpr:
		// Binary/unary expression - sensitive if any operand is sensitive
		return w.walkAExpr(n.AExpr)

	case *pg_query.Node_FuncCall:
		// Function call - sensitive if any argument is sensitive (with exceptions)
		return w.walkFuncCall(n.FuncCall)

	case *pg_query.Node_TypeCast:
		// Type cast - inherit sensitivity from argument
		return w.WalkNode(n.TypeCast.Arg)

	case *pg_query.Node_CoalesceExpr:
		// COALESCE - sensitive if any argument is sensitive
		return w.walkCoalesce(n.CoalesceExpr)

	case *pg_query.Node_CaseExpr:
		// CASE - sensitive if any result expression is sensitive
		return w.walkCase(n.CaseExpr)

	case *pg_query.Node_NullTest:
		// IS NULL / IS NOT NULL - not sensitive (boolean result)
		return nil

	case *pg_query.Node_BoolExpr:
		// AND/OR/NOT - not sensitive (boolean result)
		return nil

	case *pg_query.Node_AConst:
		// Constant - not sensitive
		return nil

	case *pg_query.Node_SubLink:
		// Subquery - for now, treat as potentially sensitive
		// TODO: Could walk the subquery
		return &ColumnSensitivity{IsSensitive: true, MaskType: MaskFull}

	default:
		// Unknown node type - be conservative, treat as not sensitive
		return nil
	}
}

// walkColumnRef handles column references
func (w *ExpressionWalker) walkColumnRef(colRef *pg_query.ColumnRef) *ColumnSensitivity {
	var tableOrAlias, column string

	for i, field := range colRef.Fields {
		switch f := field.Node.(type) {
		case *pg_query.Node_String_:
			if i == len(colRef.Fields)-1 {
				column = f.String_.Sval
			} else {
				tableOrAlias = f.String_.Sval
			}
		case *pg_query.Node_AStar:
			// SELECT * - handled separately
			return nil
		}
	}

	return w.env.LookupColumn(tableOrAlias, column)
}

// walkAExpr handles arithmetic/comparison expressions
func (w *ExpressionWalker) walkAExpr(expr *pg_query.A_Expr) *ColumnSensitivity {
	leftSens := w.WalkNode(expr.Lexpr)
	rightSens := w.WalkNode(expr.Rexpr)

	// If either operand is sensitive, result is sensitive
	if leftSens != nil && leftSens.IsSensitive {
		return &ColumnSensitivity{
			IsSensitive:  true,
			SourceTable:  leftSens.SourceTable,
			SourceColumn: leftSens.SourceColumn,
			MaskType:     MaskFull, // Expressions get full mask
		}
	}
	if rightSens != nil && rightSens.IsSensitive {
		return &ColumnSensitivity{
			IsSensitive:  true,
			SourceTable:  rightSens.SourceTable,
			SourceColumn: rightSens.SourceColumn,
			MaskType:     MaskFull,
		}
	}

	return nil
}

// walkFuncCall handles function calls
func (w *ExpressionWalker) walkFuncCall(funcCall *pg_query.FuncCall) *ColumnSensitivity {
	// Get function name
	var funcName string
	for _, name := range funcCall.Funcname {
		if s := name.GetString_(); s != nil {
			funcName = s.Sval
		}
	}

	// Aggregate functions that don't expose sensitive data
	nonSensitiveAggregates := map[string]bool{
		"count":    true,
		"sum":      true,
		"avg":      true,
		"min":      true, // Could argue these expose data
		"max":      true,
		"stddev":   true,
		"variance": true,
	}

	if nonSensitiveAggregates[funcName] {
		return nil
	}

	// Check if any argument is sensitive
	for _, arg := range funcCall.Args {
		sens := w.WalkNode(arg)
		if sens != nil && sens.IsSensitive {
			return &ColumnSensitivity{
				IsSensitive:  true,
				SourceTable:  sens.SourceTable,
				SourceColumn: sens.SourceColumn,
				MaskType:     MaskFull, // Function output gets full mask
			}
		}
	}

	return nil
}

// walkCoalesce handles COALESCE expressions
func (w *ExpressionWalker) walkCoalesce(expr *pg_query.CoalesceExpr) *ColumnSensitivity {
	for _, arg := range expr.Args {
		sens := w.WalkNode(arg)
		if sens != nil && sens.IsSensitive {
			return &ColumnSensitivity{
				IsSensitive:  true,
				SourceTable:  sens.SourceTable,
				SourceColumn: sens.SourceColumn,
				MaskType:     sens.MaskType, // Preserve mask type from source
				Params:       sens.Params,
			}
		}
	}
	return nil
}

// walkCase handles CASE expressions
func (w *ExpressionWalker) walkCase(expr *pg_query.CaseExpr) *ColumnSensitivity {
	// Check the result expressions (THEN clauses)
	for _, when := range expr.Args {
		caseWhen := when.GetCaseWhen()
		if caseWhen != nil {
			sens := w.WalkNode(caseWhen.Result)
			if sens != nil && sens.IsSensitive {
				return &ColumnSensitivity{
					IsSensitive:  true,
					SourceTable:  sens.SourceTable,
					SourceColumn: sens.SourceColumn,
					MaskType:     MaskFull, // CASE gets full mask
				}
			}
		}
	}

	// Check ELSE clause
	if expr.Defresult != nil {
		sens := w.WalkNode(expr.Defresult)
		if sens != nil && sens.IsSensitive {
			return &ColumnSensitivity{
				IsSensitive:  true,
				SourceTable:  sens.SourceTable,
				SourceColumn: sens.SourceColumn,
				MaskType:     MaskFull,
			}
		}
	}

	return nil
}

// CTEAnalyzer processes CTEs to build the sensitivity environment
type CTEAnalyzer struct {
	metadata *MaskingMetadata
}

// NewCTEAnalyzer creates a new CTE analyzer
func NewCTEAnalyzer(metadata *MaskingMetadata) *CTEAnalyzer {
	return &CTEAnalyzer{metadata: metadata}
}

// AnalyzeCTEs processes all CTEs and returns a sensitivity environment
// This does NOT modify the CTEs - it only builds the environment for later use
func (a *CTEAnalyzer) AnalyzeCTEs(ctes []*pg_query.Node, env *SensitivityEnv) error {
	for _, cteNode := range ctes {
		cte := cteNode.GetCommonTableExpr()
		if cte == nil {
			continue
		}

		cteQuery := cte.Ctequery.GetSelectStmt()
		if cteQuery == nil {
			continue
		}

		// Analyze the CTE body and register its columns in the environment
		if err := a.analyzeCTEBody(cte.Ctename, cteQuery, env); err != nil {
			return err
		}
	}
	return nil
}

// analyzeCTEBody analyzes a CTE's SELECT statement and registers its output columns
func (a *CTEAnalyzer) analyzeCTEBody(cteName string, selectStmt *pg_query.SelectStmt, env *SensitivityEnv) error {
	// Handle UNION/INTERSECT/EXCEPT - analyze the left side for column structure
	if selectStmt.Op != pg_query.SetOperation_SETOP_NONE {
		return a.analyzeSetOperation(cteName, selectStmt, env)
	}

	// Create a temporary env for this CTE's scope
	cteEnv := NewSensitivityEnv(a.metadata)

	// Register tables from FROM clause
	for _, fromItem := range selectStmt.FromClause {
		a.registerTablesFromNode(fromItem, cteEnv, env)
	}

	// Analyze each column in the SELECT list
	cteColumns := make(map[string]*ColumnSensitivity)
	walker := NewExpressionWalker(cteEnv)

	for _, target := range selectStmt.TargetList {
		resTarget := target.GetResTarget()
		if resTarget == nil {
			continue
		}

		// Get the output column name (alias or inferred)
		outputName := a.getOutputColumnName(resTarget)
		if outputName == "" {
			continue
		}

		// Walk the expression to determine sensitivity
		sens := walker.WalkNode(resTarget.Val)
		if sens != nil && sens.IsSensitive {
			cteColumns[outputName] = &ColumnSensitivity{
				IsSensitive:  true,
				SourceSchema: sens.SourceSchema,
				SourceTable:  sens.SourceTable,
				SourceColumn: sens.SourceColumn,
				MaskType:     sens.MaskType,
				Params:       sens.Params,
			}
		} else {
			// Non-sensitive column
			cteColumns[outputName] = &ColumnSensitivity{
				IsSensitive: false,
			}
		}
	}

	// Register the CTE in the main environment
	env.RegisterCTE(cteName, cteColumns)
	return nil
}

// analyzeSetOperation handles UNION/INTERSECT/EXCEPT in CTEs
func (a *CTEAnalyzer) analyzeSetOperation(cteName string, selectStmt *pg_query.SelectStmt, env *SensitivityEnv) error {
	// For UNION, we need to analyze both sides and merge sensitivity info
	// A column is sensitive if it's sensitive in ANY branch of the UNION

	leftCols := make(map[string]*ColumnSensitivity)
	rightCols := make(map[string]*ColumnSensitivity)

	if selectStmt.Larg != nil {
		// Create temporary env for left side
		tempEnv := NewSensitivityEnv(a.metadata)
		if err := a.analyzeCTEBody("__temp_left__", selectStmt.Larg, tempEnv); err != nil {
			return err
		}
		leftCols = tempEnv.GetTableColumns("__temp_left__")
	}

	if selectStmt.Rarg != nil {
		// Create temporary env for right side
		tempEnv := NewSensitivityEnv(a.metadata)
		if err := a.analyzeCTEBody("__temp_right__", selectStmt.Rarg, tempEnv); err != nil {
			return err
		}
		rightCols = tempEnv.GetTableColumns("__temp_right__")
	}

	// Merge: column is sensitive if sensitive in EITHER branch
	mergedCols := make(map[string]*ColumnSensitivity)
	for colName, leftSens := range leftCols {
		mergedCols[colName] = leftSens
		if rightSens, ok := rightCols[colName]; ok {
			if rightSens.IsSensitive && !leftSens.IsSensitive {
				mergedCols[colName] = rightSens
			}
		}
	}
	// Add any columns only in right side
	for colName, rightSens := range rightCols {
		if _, ok := mergedCols[colName]; !ok {
			mergedCols[colName] = rightSens
		}
	}

	env.RegisterCTE(cteName, mergedCols)
	return nil
}

// registerTablesFromNode extracts tables from FROM clause and registers them
func (a *CTEAnalyzer) registerTablesFromNode(node *pg_query.Node, cteEnv, parentEnv *SensitivityEnv) {
	if node == nil {
		return
	}

	switch n := node.Node.(type) {
	case *pg_query.Node_RangeVar:
		rv := n.RangeVar
		tableName := rv.Relname
		alias := ""
		if rv.Alias != nil {
			alias = rv.Alias.Aliasname
		}

		// Check if this is a CTE reference from parent environment
		if parentEnv != nil {
			if cteCols := parentEnv.GetTableColumns(tableName); cteCols != nil {
				// It's a CTE reference - copy the columns to cteEnv
				cteEnv.scopes[tableName] = cteCols
				if alias != "" && alias != tableName {
					cteEnv.scopes[alias] = cteCols
				}
				return
			}
		}

		// Regular table - register from metadata
		schema := rv.Schemaname
		cteEnv.RegisterTable(schema, tableName, alias)

	case *pg_query.Node_JoinExpr:
		a.registerTablesFromNode(n.JoinExpr.Larg, cteEnv, parentEnv)
		a.registerTablesFromNode(n.JoinExpr.Rarg, cteEnv, parentEnv)

	case *pg_query.Node_RangeSubselect:
		// Subquery - for now, treat all its output as potentially sensitive
		// TODO: Could analyze the subquery recursively
		if n.RangeSubselect.Alias != nil {
			alias := n.RangeSubselect.Alias.Aliasname
			cteEnv.scopes[alias] = make(map[string]*ColumnSensitivity)
		}
	}
}

// getOutputColumnName gets the output name for a column in the SELECT list
func (a *CTEAnalyzer) getOutputColumnName(resTarget *pg_query.ResTarget) string {
	// If there's an alias (AS name), use it
	if resTarget.Name != "" {
		return resTarget.Name
	}

	// Otherwise, try to infer from the expression
	if resTarget.Val == nil {
		return ""
	}

	// For column references, use the column name (last element)
	colRef := resTarget.Val.GetColumnRef()
	if colRef != nil {
		var lastName string
		for _, field := range colRef.Fields {
			if str := field.GetString_(); str != nil {
				lastName = str.Sval // Keep tracking - last one will be the column name
			}
		}
		return lastName
	}

	// For other expressions, we need an alias to use them
	return ""
}
