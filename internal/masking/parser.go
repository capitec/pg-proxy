// Package masking provides data obfuscation via SQL query rewriting.
package masking

import (
	"fmt"
	"strings"

	pg_query "github.com/pganalyze/pg_query_go/v6"
)

// ColumnRef represents a column reference found in a query
type ColumnRef struct {
	Schema     string // Schema name (may be empty)
	Table      string // Table name or alias (may be empty)
	Column     string // Column name or "*"
	Alias      string // AS alias (may be empty)
	IsStar     bool   // True if this is SELECT *
	Position   int    // Position in SELECT list (0-based)
	TableAlias string // The alias used for the table in FROM clause
}

// TableRef represents a table reference in the FROM clause
type TableRef struct {
	Schema string // Schema name (may be empty)
	Table  string // Table name
	Alias  string // Table alias (may be empty)
}

// CTEDef represents a Common Table Expression definition
type CTEDef struct {
	Name        string            // CTE name (e.g., "active_users")
	Columns     []ColumnRef       // Output columns of the CTE
	SourceCols  []CTESourceColumn // Maps output columns to their source table/column
	IsRecursive bool              // True if this is a recursive CTE
}

// CTESourceColumn tracks where a CTE column originates from
type CTESourceColumn struct {
	Column      string // Output column name in CTE
	SourceTable string // Source table name (empty if expression)
	SourceCol   string // Source column name (empty if expression)
}

// ParsedSelect contains the parsed components of a SELECT statement
type ParsedSelect struct {
	Columns   []ColumnRef // Columns in SELECT list
	Tables    []TableRef  // Tables in FROM clause
	HasStar   bool        // True if any SELECT * found
	IsCTE     bool        // True if query uses WITH clause
	IsComplex bool        // True if query has subqueries, unions, etc.
	CTEs      []CTEDef    // CTE definitions (WITH clause)
}

// Parser handles SQL parsing for masking analysis
type Parser struct{}

// NewParser creates a new SQL parser
func NewParser() *Parser {
	return &Parser{}
}

// ParseSelect parses a SELECT statement and extracts column and table references.
// Returns nil if the query is not a SELECT or cannot be parsed.
func (p *Parser) ParseSelect(sql string) (*ParsedSelect, error) {
	result, err := pg_query.Parse(sql)
	if err != nil {
		return nil, fmt.Errorf("failed to parse SQL: %w", err)
	}

	if len(result.Stmts) == 0 {
		return nil, fmt.Errorf("no statements found")
	}

	// Only handle single SELECT statements
	if len(result.Stmts) > 1 {
		return nil, fmt.Errorf("multiple statements not supported")
	}

	stmt := result.Stmts[0].Stmt
	if stmt.GetSelectStmt() == nil {
		return nil, fmt.Errorf("not a SELECT statement")
	}

	selectStmt := stmt.GetSelectStmt()
	parsed := &ParsedSelect{}

	// Check for CTE (WITH clause) and extract CTE definitions
	if ctes := selectStmt.WithClause.GetCtes(); len(ctes) > 0 {
		parsed.IsCTE = true
		parsed.CTEs = p.extractCTEs(ctes)
	}

	// Check for UNION/INTERSECT/EXCEPT
	if selectStmt.Op != pg_query.SetOperation_SETOP_NONE {
		parsed.IsComplex = true
	}

	// Extract tables from FROM clause
	if selectStmt.FromClause != nil {
		for _, fromItem := range selectStmt.FromClause {
			tables := p.extractTables(fromItem)
			parsed.Tables = append(parsed.Tables, tables...)
		}
	}

	// Extract columns from SELECT list
	for i, target := range selectStmt.TargetList {
		resTarget := target.GetResTarget()
		if resTarget == nil {
			continue
		}

		col := p.extractColumnRef(resTarget, i)
		if col != nil {
			if col.IsStar {
				parsed.HasStar = true
			}
			// Preserve original table reference (alias) for SQL generation
			col.TableAlias = col.Table
			// Resolve to actual table name for metadata lookup
			col.Table = p.resolveTableAlias(col.Table, parsed.Tables)
			parsed.Columns = append(parsed.Columns, *col)
		}
	}

	return parsed, nil
}

// extractTables extracts table references from a FROM clause item
func (p *Parser) extractTables(node *pg_query.Node) []TableRef {
	var tables []TableRef

	if node == nil {
		return tables
	}

	switch n := node.Node.(type) {
	case *pg_query.Node_RangeVar:
		rv := n.RangeVar
		table := TableRef{
			Table: rv.Relname,
		}
		if rv.Schemaname != "" {
			table.Schema = rv.Schemaname
		}
		if rv.Alias != nil {
			table.Alias = rv.Alias.Aliasname
		}
		tables = append(tables, table)

	case *pg_query.Node_JoinExpr:
		// Recursively extract from both sides of JOIN
		tables = append(tables, p.extractTables(n.JoinExpr.Larg)...)
		tables = append(tables, p.extractTables(n.JoinExpr.Rarg)...)

	case *pg_query.Node_RangeSubselect:
		// Subquery in FROM - mark as complex
		// The subquery has its own scope, so we don't extract its tables here
		if n.RangeSubselect.Alias != nil {
			tables = append(tables, TableRef{
				Table: "(subquery)",
				Alias: n.RangeSubselect.Alias.Aliasname,
			})
		}
	}

	return tables
}

// extractColumnRef extracts column information from a target list item
func (p *Parser) extractColumnRef(resTarget *pg_query.ResTarget, position int) *ColumnRef {
	col := &ColumnRef{
		Position: position,
		Alias:    resTarget.Name, // The AS alias, if any
	}

	if resTarget.Val == nil {
		return nil
	}

	switch v := resTarget.Val.Node.(type) {
	case *pg_query.Node_ColumnRef:
		fields := v.ColumnRef.Fields
		for i, field := range fields {
			switch f := field.Node.(type) {
			case *pg_query.Node_String_:
				if i == len(fields)-1 {
					// Last element is the column name
					col.Column = f.String_.Sval
				} else if i == len(fields)-2 {
					// Second to last is the table
					col.Table = f.String_.Sval
				} else if i == len(fields)-3 {
					// Third to last is the schema
					col.Schema = f.String_.Sval
				}
			case *pg_query.Node_AStar:
				col.IsStar = true
				col.Column = "*"
				// The table prefix for * is already set from previous iterations
			}
		}
		return col

	case *pg_query.Node_FuncCall:
		// Function call - we'll need the alias to name it
		// For now, mark it with a special column name
		col.Column = "(expression)"
		return col

	case *pg_query.Node_AExpr:
		// Expression (e.g., a + b)
		col.Column = "(expression)"
		return col

	case *pg_query.Node_TypeCast:
		// Type cast - try to extract the underlying column
		if v.TypeCast.Arg != nil {
			if inner := v.TypeCast.Arg.GetColumnRef(); inner != nil {
				fields := inner.Fields
				for i, field := range fields {
					if str := field.GetString_(); str != nil {
						if i == len(fields)-1 {
							col.Column = str.Sval
						} else {
							col.Table = str.Sval
						}
					}
				}
				return col
			}
		}
		col.Column = "(expression)"
		return col

	case *pg_query.Node_SubLink:
		// Subquery as column
		col.Column = "(subquery)"
		return col

	case *pg_query.Node_CaseExpr:
		col.Column = "(expression)"
		return col

	case *pg_query.Node_CoalesceExpr:
		col.Column = "(expression)"
		return col

	default:
		// Other expression types - treat as expression
		col.Column = "(expression)"
		return col
	}
}

// resolveTableAlias maps a table alias back to the actual table name
func (p *Parser) resolveTableAlias(alias string, tables []TableRef) string {
	if alias == "" {
		return alias
	}
	for _, t := range tables {
		if t.Alias == alias {
			return t.Table
		}
	}
	// Not an alias, might be the actual table name
	return alias
}

// Deparse converts a parse tree back to SQL string
func (p *Parser) Deparse(sql string) (string, error) {
	result, err := pg_query.Parse(sql)
	if err != nil {
		return "", err
	}
	return pg_query.Deparse(result)
}

// extractCTEs parses CTE definitions from the WITH clause
func (p *Parser) extractCTEs(cteNodes []*pg_query.Node) []CTEDef {
	var defs []CTEDef

	for _, node := range cteNodes {
		cte := node.GetCommonTableExpr()
		if cte == nil {
			continue
		}

		def := CTEDef{
			Name:        cte.Ctename,
			IsRecursive: cte.Cterecursive,
		}

		// Extract columns from the CTE query
		cteQuery := cte.Ctequery.GetSelectStmt()
		if cteQuery != nil {
			def.Columns, def.SourceCols = p.extractCTEColumns(cteQuery)
		}

		defs = append(defs, def)
	}

	return defs
}

// extractCTEColumns extracts the output columns from a CTE's SELECT statement
func (p *Parser) extractCTEColumns(selectStmt *pg_query.SelectStmt) ([]ColumnRef, []CTESourceColumn) {
	var cols []ColumnRef
	var sources []CTESourceColumn

	// Handle UNION/INTERSECT/EXCEPT - get columns from the left side
	if selectStmt.Op != pg_query.SetOperation_SETOP_NONE {
		if selectStmt.Larg != nil {
			return p.extractCTEColumns(selectStmt.Larg)
		}
		return cols, sources
	}

	// Build table map for resolving column sources
	var tables []TableRef
	for _, fromItem := range selectStmt.FromClause {
		tables = append(tables, p.extractTables(fromItem)...)
	}

	// Extract columns from target list
	for i, target := range selectStmt.TargetList {
		resTarget := target.GetResTarget()
		if resTarget == nil {
			continue
		}

		col := p.extractColumnRef(resTarget, i)
		if col == nil {
			continue
		}

		// Determine the output column name (alias or column name)
		outputName := col.Alias
		if outputName == "" {
			outputName = col.Column
		}

		// Track source information for masking inheritance
		source := CTESourceColumn{
			Column: outputName,
		}

		// If it's a direct column reference, track the source
		if col.Column != "(expression)" && col.Column != "(subquery)" && col.Column != "*" {
			source.SourceCol = col.Column
			// Resolve table alias to actual table name
			if col.Table != "" {
				source.SourceTable = p.resolveTableAlias(col.Table, tables)
			} else {
				// Try to find which table this column belongs to
				for _, t := range tables {
					if t.Table != "(subquery)" {
						source.SourceTable = t.Table
						break
					}
				}
			}
		}

		cols = append(cols, *col)
		sources = append(sources, source)
	}

	return cols, sources
}

// IsSelectQuery checks if the SQL is a SELECT query (not INSERT/UPDATE/DELETE/DDL)
func (p *Parser) IsSelectQuery(sql string) bool {
	// Quick check before parsing
	trimmed := strings.TrimSpace(strings.ToUpper(sql))
	if !strings.HasPrefix(trimmed, "SELECT") && !strings.HasPrefix(trimmed, "WITH") {
		return false
	}

	result, err := pg_query.Parse(sql)
	if err != nil {
		return false
	}

	if len(result.Stmts) != 1 {
		return false
	}

	return result.Stmts[0].Stmt.GetSelectStmt() != nil
}
