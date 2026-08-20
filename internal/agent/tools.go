package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"

	"pgproxy/internal/metadata"
)

// PostgreSQLTools provides PostgreSQL-specific analysis tools for the agent
type PostgreSQLTools struct {
	db    *sql.DB
	cache *metadata.Cache
	// pinnedQuery is the trusted original SQL under analysis. When set,
	// explain_query always runs this text, regardless of what the model
	// supplies: the model only ever sees a literal-redacted version of the
	// query (see internal/sqlnorm), so it cannot reproduce the original,
	// and pinning also prevents the model from EXPLAINing arbitrary SQL.
	pinnedQuery string
}

// NewPostgreSQLTools creates a new PostgreSQLTools instance.
// db and cache may be nil (e.g. in unit tests that don't exercise metadata lookups);
// individual tool calls will return a clear error if a connection is required but absent.
func NewPostgreSQLTools(db *sql.DB, cache *metadata.Cache) (*PostgreSQLTools, error) {
	return &PostgreSQLTools{
		db:    db,
		cache: cache,
	}, nil
}

// PinQuery sets the trusted original query for this analysis session.
func (t *PostgreSQLTools) PinQuery(query string) {
	t.pinnedQuery = query
}

// ToolDefinition represents a tool that can be called by the agent
type ToolDefinition struct {
	Name        string
	Description string
	Parameters  map[string]ParameterDef
	Required    []string
}

// ParameterDef defines a tool parameter
type ParameterDef struct {
	Type        string
	Description string
}

// GetToolDefinitions returns all available tool definitions
func (t *PostgreSQLTools) GetToolDefinitions() []ToolDefinition {
	return []ToolDefinition{
		{
			Name:        "get_schema",
			Description: "Get the schema (columns, types, constraints) for one or more tables. Returns all tables if no table specified.",
			Parameters: map[string]ParameterDef{
				"table": {
					Type:        "string",
					Description: "Table name in format 'schema.table' or just 'table' (assumes public schema). Leave empty for all tables.",
				},
			},
			Required: []string{},
		},
		{
			Name:        "get_indexes",
			Description: "Get all indexes for a table, including columns, uniqueness, and definition.",
			Parameters: map[string]ParameterDef{
				"table": {
					Type:        "string",
					Description: "Table name in format 'schema.table' or just 'table' (assumes public schema). Leave empty for all indexes.",
				},
			},
			Required: []string{},
		},
		{
			Name:        "get_table_stats",
			Description: "Get table statistics including row count, size, dead tuples, and vacuum/analyze timestamps.",
			Parameters: map[string]ParameterDef{
				"table": {
					Type:        "string",
					Description: "Table name in format 'schema.table' or just 'table'. Leave empty for all tables.",
				},
			},
			Required: []string{},
		},
		{
			Name:        "get_column_stats",
			Description: "Get column statistics including null fraction, distinct values, and most common values.",
			Parameters: map[string]ParameterDef{
				"table": {
					Type:        "string",
					Description: "Table name in format 'schema.table' or just 'table'.",
				},
				"column": {
					Type:        "string",
					Description: "Column name. Leave empty for all columns in the table.",
				},
			},
			Required: []string{"table"},
		},
		{
			Name:        "get_pg_settings",
			Description: "Get PostgreSQL configuration settings relevant to query planning (work_mem, costs, parallelism, etc.).",
			Parameters:  map[string]ParameterDef{},
			Required:    []string{},
		},
		{
			Name:        "explain_query",
			Description: "Run EXPLAIN (FORMAT JSON) on the query under analysis to get the execution plan. The proxy supplies the real query text server-side. Never executes the query.",
			Parameters: map[string]ParameterDef{
				"query": {
					Type:        "string",
					Description: "The SQL query to explain.",
				},
			},
			Required: []string{"query"},
		},
	}
}

// CallTool executes a tool and returns the result
func (t *PostgreSQLTools) CallTool(ctx context.Context, name string, args map[string]any) (string, error) {
	switch name {
	case "get_schema":
		table, _ := args["table"].(string)
		return t.getSchema(table)
	case "get_indexes":
		table, _ := args["table"].(string)
		return t.getIndexes(table)
	case "get_table_stats":
		table, _ := args["table"].(string)
		return t.getTableStats(table)
	case "get_column_stats":
		table, _ := args["table"].(string)
		column, _ := args["column"].(string)
		return t.getColumnStats(table, column)
	case "get_pg_settings":
		if t.db == nil {
			return "", fmt.Errorf("no database connection available")
		}
		return t.getPGSettings()
	case "explain_query":
		if t.db == nil {
			return "", fmt.Errorf("no database connection available")
		}
		query, _ := args["query"].(string)
		if t.pinnedQuery != "" {
			// Literals are redacted before the model sees the query, so the
			// model cannot supply the real text; always explain the original.
			query = t.pinnedQuery
		}
		return t.explainQuery(ctx, query)
	default:
		return "", fmt.Errorf("unknown tool: %s", name)
	}
}

func (t *PostgreSQLTools) normalizeTableKey(table string) string {
	if table == "" {
		return ""
	}
	if !strings.Contains(table, ".") {
		return "public." + table
	}
	return table
}

func (t *PostgreSQLTools) getSchema(table string) (string, error) {
	if t.cache == nil {
		return "", fmt.Errorf("metadata cache not available")
	}

	if table == "" {
		// Return all tables
		tables := t.cache.GetAllTables()
		result := make([]map[string]any, 0, len(tables))
		for _, tbl := range tables {
			result = append(result, t.tableToMap(tbl))
		}
		return toJSON(result)
	}

	key := t.normalizeTableKey(table)
	tbl := t.cache.GetTable(key)
	if tbl == nil {
		return "", fmt.Errorf("table not found: %s", table)
	}

	return toJSON(t.tableToMap(tbl))
}

func (t *PostgreSQLTools) tableToMap(tbl *metadata.Table) map[string]any {
	cols := make([]map[string]any, len(tbl.Columns))
	for i, col := range tbl.Columns {
		cols[i] = map[string]any{
			"name":     col.Name,
			"type":     col.DataType,
			"nullable": col.IsNullable,
			"position": col.Position,
		}
		if col.Default != nil {
			cols[i]["default"] = *col.Default
		}
	}
	return map[string]any{
		"schema":  tbl.Schema,
		"table":   tbl.Name,
		"columns": cols,
	}
}

func (t *PostgreSQLTools) getIndexes(table string) (string, error) {
	if t.cache == nil {
		return "", fmt.Errorf("metadata cache not available")
	}

	if table == "" {
		// Return all indexes
		result := make([]map[string]any, 0)
		for _, idxs := range t.cache.Indexes {
			for _, idx := range idxs {
				result = append(result, t.indexToMap(idx))
			}
		}
		return toJSON(result)
	}

	key := t.normalizeTableKey(table)
	indexes := t.cache.GetIndexes(key)
	if indexes == nil {
		return "[]", nil
	}

	result := make([]map[string]any, len(indexes))
	for i, idx := range indexes {
		result[i] = t.indexToMap(idx)
	}
	return toJSON(result)
}

func (t *PostgreSQLTools) indexToMap(idx *metadata.Index) map[string]any {
	return map[string]any{
		"schema":     idx.Schema,
		"table":      idx.Table,
		"name":       idx.Name,
		"columns":    idx.Columns,
		"is_unique":  idx.IsUnique,
		"is_primary": idx.IsPrimary,
		"definition": idx.Definition,
	}
}

func (t *PostgreSQLTools) getTableStats(table string) (string, error) {
	if t.cache == nil {
		return "", fmt.Errorf("metadata cache not available")
	}

	if table == "" {
		// Return all table stats
		result := make([]map[string]any, 0)
		for _, stats := range t.cache.TableStats {
			result = append(result, t.statsToMap(stats))
		}
		return toJSON(result)
	}

	key := t.normalizeTableKey(table)
	stats := t.cache.GetTableStats(key)
	if stats == nil {
		return "", fmt.Errorf("table stats not found: %s", table)
	}

	return toJSON(t.statsToMap(stats))
}

func (t *PostgreSQLTools) statsToMap(stats *metadata.TableStats) map[string]any {
	result := map[string]any{
		"schema":       stats.Schema,
		"table":        stats.Table,
		"row_estimate": stats.RowEstimate,
		"total_bytes":  stats.TotalBytes,
		"index_bytes":  stats.IndexBytes,
		"dead_tuples":  stats.DeadTuples,
	}
	if stats.LastVacuum != nil {
		result["last_vacuum"] = *stats.LastVacuum
	}
	if stats.LastAnalyze != nil {
		result["last_analyze"] = *stats.LastAnalyze
	}
	return result
}

func (t *PostgreSQLTools) getColumnStats(table, column string) (string, error) {
	if t.cache == nil {
		return "", fmt.Errorf("metadata cache not available")
	}

	key := t.normalizeTableKey(table)

	if column == "" {
		// Return all columns for this table
		result := make([]map[string]any, 0)
		prefix := key + "."
		for colKey, stats := range t.cache.ColumnStats {
			if strings.HasPrefix(colKey, prefix) {
				result = append(result, t.colStatsToMap(stats))
			}
		}
		return toJSON(result)
	}

	colKey := key + "." + column
	stats := t.cache.GetColumnStats(colKey)
	if stats == nil {
		return "", fmt.Errorf("column stats not found: %s.%s", table, column)
	}

	return toJSON(t.colStatsToMap(stats))
}

func (t *PostgreSQLTools) colStatsToMap(stats *metadata.ColumnStats) map[string]any {
	return map[string]any{
		"schema":          stats.Schema,
		"table":           stats.Table,
		"column":          stats.Column,
		"null_fraction":   stats.NullFraction,
		"distinct_values": stats.DistinctValues,
	}
}

func (t *PostgreSQLTools) getPGSettings() (string, error) {
	if t.cache == nil {
		return "", fmt.Errorf("metadata cache not available")
	}

	settings := t.cache.GetAllSettings()
	result := make([]map[string]any, 0, len(settings))
	for _, s := range settings {
		m := map[string]any{
			"name":    s.Name,
			"value":   s.Value,
			"context": s.Context,
		}
		if s.Unit != nil {
			m["unit"] = *s.Unit
		}
		result = append(result, m)
	}
	return toJSON(result)
}

func (t *PostgreSQLTools) explainQuery(ctx context.Context, query string) (string, error) {
	if t.db == nil {
		return "", fmt.Errorf("database connection not available")
	}

	// Run inside an aborted read-only transaction so no side effects can persist,
	// including volatile functions evaluated at plan time (IPT-001, IPT-017).
	tx, err := t.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return "", fmt.Errorf("explain: begin transaction failed: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, "SET LOCAL statement_timeout = '5s'"); err != nil {
		return "", fmt.Errorf("explain: set timeout failed: %w", err)
	}

	var planJSON string
	err = tx.QueryRowContext(ctx, "EXPLAIN (FORMAT JSON) "+query).Scan(&planJSON)
	if err != nil {
		return "", fmt.Errorf("explain failed: %w", err)
	}

	return planJSON, nil
}

func toJSON(v any) (string, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b), nil
}
