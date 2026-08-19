package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
)

// TSQLTools provides SQL Server analysis tools backed by DMVs and
// SHOWPLAN (docs/multiprotocol-design.md §7). All tools are read-only.
type TSQLTools struct {
	db *sql.DB
	// pinnedQuery is the trusted original SQL under analysis; the model
	// only sees a literal-redacted shape, so explain always runs this.
	pinnedQuery string
}

// NewTSQLTools creates SQL Server tools over a go-mssqldb pool.
func NewTSQLTools(db *sql.DB) *TSQLTools {
	return &TSQLTools{db: db}
}

// PinQuery sets the trusted original query for this analysis session.
func (t *TSQLTools) PinQuery(query string) { t.pinnedQuery = query }

// GetToolDefinitions lists the tools offered to the model.
func (t *TSQLTools) GetToolDefinitions() []ToolDefinition {
	return []ToolDefinition{
		{
			Name:        "get_schema",
			Description: "Get columns and types for a table (sys.columns). Pass empty table to list all user tables.",
			Parameters: map[string]ParameterDef{
				"table": {Type: "string", Description: "Table name, optionally schema-qualified. Empty lists all tables."},
			},
			Required: []string{},
		},
		{
			Name:        "get_indexes",
			Description: "Get indexes for a table with usage statistics (sys.indexes + sys.dm_db_index_usage_stats).",
			Parameters: map[string]ParameterDef{
				"table": {Type: "string", Description: "Table name, optionally schema-qualified."},
			},
			Required: []string{"table"},
		},
		{
			Name:        "get_table_stats",
			Description: "Get approximate row count and size for a table (sys.dm_db_partition_stats).",
			Parameters: map[string]ParameterDef{
				"table": {Type: "string", Description: "Table name, optionally schema-qualified."},
			},
			Required: []string{"table"},
		},
		{
			Name:        "explain_query",
			Description: "Get the estimated execution plan (SHOWPLAN_XML) for the query under analysis. The proxy supplies the real query text server-side. Never executes the query.",
			Parameters:  map[string]ParameterDef{},
			Required:    []string{},
		},
	}
}

// CallTool dispatches a tool call.
func (t *TSQLTools) CallTool(ctx context.Context, name string, args map[string]any) (string, error) {
	if t.db == nil {
		return "", fmt.Errorf("no database connection available")
	}
	table, _ := args["table"].(string)
	switch name {
	case "get_schema":
		return t.getSchema(ctx, table)
	case "get_indexes":
		return t.getIndexes(ctx, table)
	case "get_table_stats":
		return t.getTableStats(ctx, table)
	case "explain_query":
		return t.explainQuery(ctx)
	default:
		return "", fmt.Errorf("unknown tool: %s", name)
	}
}

// splitTable returns (schema, name) with a dbo default.
func splitTable(table string) (string, string) {
	if i := strings.IndexByte(table, '.'); i >= 0 {
		return table[:i], table[i+1:]
	}
	return "dbo", table
}

func rowsToJSON(rows *sql.Rows) (string, error) {
	cols, err := rows.Columns()
	if err != nil {
		return "", err
	}
	var out []map[string]any
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return "", err
		}
		m := make(map[string]any, len(cols))
		for i, c := range cols {
			if b, ok := vals[i].([]byte); ok {
				m[c] = string(b)
			} else {
				m[c] = vals[i]
			}
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	b, err := json.Marshal(out)
	return string(b), err
}

func (t *TSQLTools) getSchema(ctx context.Context, table string) (string, error) {
	if table == "" {
		rows, err := t.db.QueryContext(ctx, `
			SELECT s.name AS [schema], t.name AS [table]
			FROM sys.tables t JOIN sys.schemas s ON t.schema_id = s.schema_id
			ORDER BY s.name, t.name`)
		if err != nil {
			return "", err
		}
		defer rows.Close()
		return rowsToJSON(rows)
	}
	schema, name := splitTable(table)
	rows, err := t.db.QueryContext(ctx, `
		SELECT c.name AS [column], ty.name AS [type], c.max_length, c.is_nullable
		FROM sys.columns c
		JOIN sys.types ty ON c.user_type_id = ty.user_type_id
		JOIN sys.tables t ON c.object_id = t.object_id
		JOIN sys.schemas s ON t.schema_id = s.schema_id
		WHERE s.name = @p1 AND t.name = @p2
		ORDER BY c.column_id`, schema, name)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	return rowsToJSON(rows)
}

func (t *TSQLTools) getIndexes(ctx context.Context, table string) (string, error) {
	schema, name := splitTable(table)
	rows, err := t.db.QueryContext(ctx, `
		SELECT i.name AS [index], i.type_desc, i.is_unique,
		       us.user_seeks, us.user_scans, us.user_lookups
		FROM sys.indexes i
		JOIN sys.tables t ON i.object_id = t.object_id
		JOIN sys.schemas s ON t.schema_id = s.schema_id
		LEFT JOIN sys.dm_db_index_usage_stats us
		  ON us.object_id = i.object_id AND us.index_id = i.index_id
		  AND us.database_id = DB_ID()
		WHERE s.name = @p1 AND t.name = @p2`, schema, name)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	return rowsToJSON(rows)
}

func (t *TSQLTools) getTableStats(ctx context.Context, table string) (string, error) {
	schema, name := splitTable(table)
	rows, err := t.db.QueryContext(ctx, `
		SELECT SUM(ps.row_count) AS row_count,
		       SUM(ps.used_page_count) * 8 AS used_kb
		FROM sys.dm_db_partition_stats ps
		JOIN sys.tables t ON ps.object_id = t.object_id
		JOIN sys.schemas s ON t.schema_id = s.schema_id
		WHERE s.name = @p1 AND t.name = @p2 AND ps.index_id IN (0, 1)`, schema, name)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	return rowsToJSON(rows)
}

// explainQuery returns the estimated plan for the pinned query using a
// dedicated session: SHOWPLAN_XML is session-sticky, so it must never
// run on a pooled connection shared with real traffic.
func (t *TSQLTools) explainQuery(ctx context.Context) (string, error) {
	if t.pinnedQuery == "" {
		return "", fmt.Errorf("no query pinned for analysis")
	}
	conn, err := t.db.Conn(ctx)
	if err != nil {
		return "", err
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, "SET SHOWPLAN_XML ON"); err != nil {
		return "", fmt.Errorf("SHOWPLAN_XML ON: %w", err)
	}
	// Under SHOWPLAN the statement is compiled, not executed; the plan
	// XML comes back as a single-column result set.
	rows, err := conn.QueryContext(ctx, t.pinnedQuery)
	if err != nil {
		conn.ExecContext(ctx, "SET SHOWPLAN_XML OFF")
		return "", fmt.Errorf("showplan compile: %w", err)
	}
	var plan strings.Builder
	for rows.Next() {
		var chunk string
		if err := rows.Scan(&chunk); err != nil {
			rows.Close()
			conn.ExecContext(ctx, "SET SHOWPLAN_XML OFF")
			return "", err
		}
		plan.WriteString(chunk)
	}
	rows.Close()
	if _, err := conn.ExecContext(ctx, "SET SHOWPLAN_XML OFF"); err != nil {
		slog.Warn("SHOWPLAN_XML OFF failed; discarding session", "error", err)
	}
	const maxPlan = 30000
	out := plan.String()
	if len(out) > maxPlan {
		out = out[:maxPlan] + "\n<!-- plan truncated -->"
	}
	return out, nil
}
