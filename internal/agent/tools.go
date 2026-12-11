package agent

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"pgproxy/internal/metadata"
	"pgproxy/internal/redact"
)

// PostgreSQLTools provides PostgreSQL-specific analysis tools for the agent
type PostgreSQLTools struct {
	db    *sql.DB
	cache *metadata.Cache

	// redact removes constants from everything returned to the LLM: EXPLAIN
	// output, column defaults, partial-index predicates and error text. It
	// is set unless LLM_SEND_RAW_QUERY is enabled.
	redact bool
	// original is the client's query under review. The LLM only sees its
	// normalized form; when it asks to explain a query of the same shape,
	// the original is explained instead and the plan is redacted.
	original string
	// access, when set, limits every tool to relations and columns the
	// client's database role may SELECT (see privileges.go).
	access *relationAccess
}

// maxListedObjects caps tool results that list the whole catalog (a table
// argument left empty), so one call cannot send every table to the LLM.
const maxListedObjects = 50

// listResult wraps a capped catalog listing.
func listResult(items []map[string]any, total int) (string, error) {
	out := map[string]any{"items": items, "total": total}
	if total > len(items) {
		out["truncated"] = true
		out["note"] = fmt.Sprintf("only the first %d of %d are listed; call the tool again with a specific table", len(items), total)
	}
	return toJSON(out)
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
			Description: "Run EXPLAIN (FORMAT JSON) on a query to get the execution plan. Never executes the query — runs inside an aborted read-only transaction.",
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

// stringArg returns m[key] when it is a string, and "" otherwise: a tool
// argument the model left out or gave the wrong type, or an absent field of
// a parse tree.
func stringArg(m map[string]any, key string) string {
	s, ok := m[key].(string)
	if !ok {
		return ""
	}
	return s
}

// CallTool executes a tool and returns the result
func (t *PostgreSQLTools) CallTool(ctx context.Context, name string, args map[string]any) (string, error) {
	switch name {
	case "get_schema":
		table := stringArg(args, "table")
		return t.getSchema(ctx, table)
	case "get_indexes":
		table := stringArg(args, "table")
		return t.getIndexes(ctx, table)
	case "get_table_stats":
		table := stringArg(args, "table")
		return t.getTableStats(ctx, table)
	case "get_column_stats":
		table := stringArg(args, "table")
		column := stringArg(args, "column")
		return t.getColumnStats(ctx, table, column)
	case "get_pg_settings":
		if t.db == nil {
			return "", fmt.Errorf("no database connection available")
		}
		return t.getPGSettings()
	case "explain_query":
		if t.db == nil {
			return "", fmt.Errorf("no database connection available")
		}
		query := stringArg(args, "query")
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

// visibleRels reports which relations (regclass text, see relName) the
// client's role may read. Relations are named by the schema and table of the
// cached object, never by its "schema.table" key: a key is ambiguous when a
// name contains a dot, and the object shown must be the one checked. With no
// access check configured every relation is visible.
func (t *PostgreSQLTools) visibleRels(ctx context.Context, rels []string) (map[string]bool, error) {
	if t.access == nil {
		out := make(map[string]bool, len(rels))
		for _, r := range rels {
			out[r] = true
		}
		return out, nil
	}
	return t.access.tablesVisible(ctx, rels)
}

// relVisible reports whether one relation is visible to the client's role.
func (t *PostgreSQLTools) relVisible(ctx context.Context, schema, table string) bool {
	return t.access == nil || t.access.tableVisible(ctx, relName(schema, table))
}

func (t *PostgreSQLTools) getSchema(ctx context.Context, table string) (string, error) {
	if t.cache == nil {
		return "", fmt.Errorf("metadata cache not available")
	}

	if table == "" {
		// List table names only, capped: a full catalog dump is neither
		// needed nor acceptable to send to the LLM.
		tables := t.cache.GetAllTables()
		if t.access != nil {
			keys := make([]string, len(tables))
			for i, tbl := range tables {
				keys[i] = relName(tbl.Schema, tbl.Name)
			}
			vis, err := t.visibleRels(ctx, keys)
			if err != nil {
				return "", err
			}
			kept := tables[:0:0]
			for i, tbl := range tables {
				if vis[keys[i]] {
					kept = append(kept, tbl)
				}
			}
			tables = kept
		}
		sort.Slice(tables, func(i, j int) bool {
			return tables[i].Schema+"."+tables[i].Name < tables[j].Schema+"."+tables[j].Name
		})
		result := make([]map[string]any, 0, min(len(tables), maxListedObjects))
		for _, tbl := range tables[:min(len(tables), maxListedObjects)] {
			result = append(result, map[string]any{
				"schema":       catalogIdent(tbl.Schema),
				"table":        catalogIdent(tbl.Name),
				"column_count": len(tbl.Columns),
			})
		}
		return listResult(result, len(tables))
	}

	key := t.normalizeTableKey(table)
	tbl := t.cache.GetTable(key)
	if tbl == nil || !t.relVisible(ctx, tbl.Schema, tbl.Name) {
		return "", fmt.Errorf("table not found: %s", table)
	}

	m := t.tableToMap(tbl)
	if t.access != nil {
		// Drop columns the role may not read.
		names := make([]string, len(tbl.Columns))
		for i, c := range tbl.Columns {
			names[i] = c.Name
		}
		vis, err := t.access.columnsVisible(ctx, relName(tbl.Schema, tbl.Name), names)
		if err != nil {
			return "", err
		}
		if cols, ok := m["columns"].([]map[string]any); ok {
			kept := make([]map[string]any, 0, len(cols))
			for i, c := range cols {
				if i < len(names) && vis[names[i]] {
					kept = append(kept, c)
				}
			}
			m["columns"] = kept
		}
	}
	return toJSON(m)
}

func (t *PostgreSQLTools) tableToMap(tbl *metadata.Table) map[string]any {
	cols := make([]map[string]any, len(tbl.Columns))
	for i, col := range tbl.Columns {
		cols[i] = map[string]any{
			"name":     catalogIdent(col.Name),
			"type":     cleanText(col.DataType),
			"nullable": col.IsNullable,
			"position": col.Position,
		}
		if col.Default != nil {
			cols[i]["default"] = t.catalogExpr(*col.Default)
		}
	}
	return map[string]any{
		"schema":  catalogIdent(tbl.Schema),
		"table":   catalogIdent(tbl.Name),
		"columns": cols,
	}
}

// catalogExpr renders a catalog expression (column default, index
// definition with its partial-index predicate). The model needs its shape
// (nextval(...), a WHERE clause on status), not the constants in it.
func (t *PostgreSQLTools) catalogExpr(expr string) string {
	if t.redact {
		expr = redact.Literals(expr)
	}
	return cleanText(expr)
}

func (t *PostgreSQLTools) getIndexes(ctx context.Context, table string) (string, error) {
	if t.cache == nil {
		return "", fmt.Errorf("metadata cache not available")
	}

	if table == "" {
		var all []*metadata.Index
		for _, idxs := range t.cache.Snapshot().Indexes {
			all = append(all, idxs...)
		}
		if t.access != nil {
			keys := make([]string, len(all))
			for i, idx := range all {
				keys[i] = relName(idx.Schema, idx.Table)
			}
			vis, err := t.visibleRels(ctx, keys)
			if err != nil {
				return "", err
			}
			kept := all[:0:0]
			for i, idx := range all {
				if vis[keys[i]] {
					kept = append(kept, idx)
				}
			}
			all = kept
		}
		sort.Slice(all, func(i, j int) bool {
			return all[i].Schema+"."+all[i].Table+"."+all[i].Name < all[j].Schema+"."+all[j].Table+"."+all[j].Name
		})
		result := make([]map[string]any, 0, min(len(all), maxListedObjects))
		for _, idx := range all[:min(len(all), maxListedObjects)] {
			result = append(result, t.indexToMap(idx))
		}
		return listResult(result, len(all))
	}

	key := t.normalizeTableKey(table)
	indexes := t.cache.GetIndexes(key)
	if len(indexes) == 0 || !t.relVisible(ctx, indexes[0].Schema, indexes[0].Table) {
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
		"schema":     catalogIdent(idx.Schema),
		"table":      catalogIdent(idx.Table),
		"name":       catalogIdent(idx.Name),
		"columns":    catalogIdents(idx.Columns),
		"is_unique":  idx.IsUnique,
		"is_primary": idx.IsPrimary,
		"definition": t.catalogExpr(idx.Definition),
	}
}

func (t *PostgreSQLTools) getTableStats(ctx context.Context, table string) (string, error) {
	if t.cache == nil {
		return "", fmt.Errorf("metadata cache not available")
	}

	if table == "" {
		// Largest tables first, capped.
		var all []*metadata.TableStats
		for _, stats := range t.cache.Snapshot().TableStats {
			all = append(all, stats)
		}
		if t.access != nil {
			keys := make([]string, len(all))
			for i, st := range all {
				keys[i] = relName(st.Schema, st.Table)
			}
			vis, err := t.visibleRels(ctx, keys)
			if err != nil {
				return "", err
			}
			kept := all[:0:0]
			for i, st := range all {
				if vis[keys[i]] {
					kept = append(kept, st)
				}
			}
			all = kept
		}
		sort.Slice(all, func(i, j int) bool { return all[i].RowEstimate > all[j].RowEstimate })
		result := make([]map[string]any, 0, min(len(all), maxListedObjects))
		for _, stats := range all[:min(len(all), maxListedObjects)] {
			result = append(result, t.statsToMap(stats))
		}
		return listResult(result, len(all))
	}

	key := t.normalizeTableKey(table)
	stats := t.cache.GetTableStats(key)
	if stats == nil || !t.relVisible(ctx, stats.Schema, stats.Table) {
		return "", fmt.Errorf("table stats not found: %s", table)
	}

	return toJSON(t.statsToMap(stats))
}

func (t *PostgreSQLTools) statsToMap(stats *metadata.TableStats) map[string]any {
	result := map[string]any{
		"schema":       catalogIdent(stats.Schema),
		"table":        catalogIdent(stats.Table),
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

func (t *PostgreSQLTools) getColumnStats(ctx context.Context, table, column string) (string, error) {
	if t.cache == nil {
		return "", fmt.Errorf("metadata cache not available")
	}

	// Name the table by its cached parts when it is known: the key is
	// ambiguous when a name contains a dot.
	key := t.normalizeTableKey(table)
	schema, name, _ := strings.Cut(key, ".")
	if tbl := t.cache.GetTable(key); tbl != nil {
		schema, name = tbl.Schema, tbl.Name
	}
	if !t.relVisible(ctx, schema, name) {
		return "", fmt.Errorf("column stats not found: %s", table)
	}

	var stats []*metadata.ColumnStats
	for _, st := range t.cache.ColumnStatsForTable(schema, name) {
		if column == "" || st.Column == column {
			stats = append(stats, st)
		}
	}
	if t.access != nil && len(stats) > 0 {
		// One privilege query for all the columns, not one per column.
		names := make([]string, len(stats))
		for i, st := range stats {
			names[i] = st.Column
		}
		vis, err := t.access.columnsVisible(ctx, relName(schema, name), names)
		if err != nil {
			return "", err
		}
		kept := stats[:0:0]
		for _, st := range stats {
			if vis[st.Column] {
				kept = append(kept, st)
			}
		}
		stats = kept
	}

	if column != "" {
		if len(stats) == 0 {
			return "", fmt.Errorf("column stats not found: %s.%s", table, column)
		}
		return toJSON(t.colStatsToMap(stats[0]))
	}
	result := make([]map[string]any, 0, len(stats))
	for _, st := range stats {
		result = append(result, t.colStatsToMap(st))
	}
	return toJSON(result)
}

func (t *PostgreSQLTools) colStatsToMap(stats *metadata.ColumnStats) map[string]any {
	return map[string]any{
		"schema":          catalogIdent(stats.Schema),
		"table":           catalogIdent(stats.Table),
		"column":          catalogIdent(stats.Column),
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

	// The statement to explain. The LLM usually knows only the normalized
	// query, with $n placeholders; when it asks about the query under
	// review, the original is explained instead, so the plan reflects the
	// real constants (redacted from the plan below). A query with $n
	// parameters, which the original itself has when it came through the
	// extended protocol, is explained as a generic plan.
	maxParam, err := parseSingleStatement(query)
	if err != nil {
		return "", fmt.Errorf("explain: %w", err)
	}
	target, targetMax := query, maxParam
	if t.redact && t.original != "" && sameQueryShape(query, t.original) {
		if targetMax, err = parseSingleStatement(t.original); err != nil {
			return "", fmt.Errorf("explain: %w", err)
		}
		target = t.original
	}

	// Checks run before a connection is taken for EXPLAIN: they need a
	// connection of their own, and the per-database pool is small, so
	// holding one while waiting for another deadlocks concurrent analyses.
	if t.access != nil {
		// EXPLAIN only what the client's role could read itself, and only
		// when planning it runs no code the client could have written.
		// The original query is checked too, since it may be explained
		// instead.
		checks := []string{query}
		if t.original != "" && t.original != query && sameQueryShape(query, t.original) {
			checks = append(checks, t.original)
		}
		for _, q := range checks {
			if err = t.access.queryVisible(ctx, q); err != nil {
				return "", fmt.Errorf("explain: %w", err)
			}
			if err = t.access.codeTrusted(ctx, q); err != nil {
				return "", fmt.Errorf("explain: %w", err)
			}
		}
	}

	// A connection of its own, so that one left with session state it should
	// not keep (see explainGeneric) can be dropped instead of pooled.
	conn, err := t.db.Conn(ctx)
	if err != nil {
		return "", fmt.Errorf("explain: get connection failed: %w", err)
	}
	dirty := false
	defer func() {
		if dirty {
			discardConn(conn)
		}
		if cerr := conn.Close(); cerr != nil && !errors.Is(cerr, sql.ErrConnDone) {
			slog.Warn("explain: release connection failed", "error", cerr)
		}
	}()

	// Run inside an aborted read-only transaction so no side effects can persist,
	// including volatile functions evaluated at plan time (IPT-001, IPT-017).
	tx, err := conn.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return "", fmt.Errorf("explain: begin transaction failed: %w", err)
	}
	defer func() {
		if rerr := tx.Rollback(); rerr != nil && !errors.Is(rerr, sql.ErrTxDone) {
			slog.Warn("explain: rollback failed", "error", rerr)
		}
	}()

	if _, err = tx.ExecContext(ctx, "SET LOCAL statement_timeout = '5s'"); err != nil {
		return "", fmt.Errorf("explain: set timeout failed: %w", err)
	}

	var planJSON string
	if targetMax > 0 {
		planJSON, dirty, err = explainGeneric(ctx, tx, target, targetMax)
	} else {
		err = tx.QueryRowContext(ctx, "EXPLAIN (FORMAT JSON) "+target).Scan(&planJSON) //nolint:gosec // G701: explaining the client's own query is the purpose; parsed as one statement above, in a read-only transaction that is rolled back
	}
	if err != nil {
		return "", fmt.Errorf("explain failed: %w", err)
	}
	if !t.redact {
		return planJSON, nil
	}
	return redactPlanJSON(planJSON), nil
}

// explainGeneric explains a query with $n parameters as a generic plan. It
// uses EXPLAIN (GENERIC_PLAN) on PostgreSQL 16 and later, and otherwise
// PREPARE with plan_cache_mode = force_generic_plan and EXPLAIN EXECUTE with
// NULL arguments (the generic plan does not depend on their values). The
// simple protocol is used so the driver does not try to bind $n itself;
// query was checked to be a single statement.
//
// A prepared statement belongs to the session and survives the transaction's
// rollback. dirty reports that it could not be removed, so the caller must
// not return the connection to the pool.
func explainGeneric(ctx context.Context, tx *sql.Tx, query string, maxParam int) (planJSON string, dirty bool, err error) {
	simple := pgx.QueryExecModeSimpleProtocol

	if _, err = tx.ExecContext(ctx, "SAVEPOINT pgproxy_explain", simple); err != nil {
		return "", false, err
	}
	err = tx.QueryRowContext(ctx, "EXPLAIN (GENERIC_PLAN, FORMAT JSON) "+query, simple).Scan(&planJSON) //nolint:gosec // G701: the client's own query, checked to be one statement, explained in a read-only transaction that is rolled back
	if err == nil {
		return planJSON, false, nil
	}
	// Before PostgreSQL 16 GENERIC_PLAN is unknown; the failure aborted the
	// subtransaction only.
	if _, rbErr := tx.ExecContext(ctx, "ROLLBACK TO SAVEPOINT pgproxy_explain", simple); rbErr != nil {
		return "", false, err
	}

	name := fmt.Sprintf("pgproxy_explain_%d", time.Now().UnixNano())
	if _, err := tx.ExecContext(ctx, "SET LOCAL plan_cache_mode = force_generic_plan", simple); err != nil {
		return "", false, err
	}
	if _, err := tx.ExecContext(ctx, "PREPARE "+name+" AS "+query, simple); err != nil { //nolint:gosec // G701: the client's own query, checked to be one statement, explained in a read-only transaction that is rolled back
		// A PREPARE that failed (or whose outcome is unknown, e.g. on a
		// timeout) may still have left the statement behind.
		return "", true, err
	}
	// Remove it before the connection goes back to the pool. The cleanup
	// gets its own time budget: when ctx has expired, the statements would
	// otherwise fail without reaching the server.
	defer func() {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), explainCleanupTimeout)
		defer cancel()
		if _, err := tx.ExecContext(cctx, "ROLLBACK TO SAVEPOINT pgproxy_explain", simple); err != nil {
			slog.Warn("explain: rollback to savepoint failed; dropping the connection", "error", err)
			dirty = true
			return
		}
		if _, err := tx.ExecContext(cctx, "DEALLOCATE "+name, simple); err != nil {
			slog.Warn("explain: deallocate failed; dropping the connection", "statement", name, "error", err)
			dirty = true
		}
	}()
	args := strings.TrimSuffix(strings.Repeat("NULL,", maxParam), ",")
	if err := tx.QueryRowContext(ctx, "EXPLAIN (FORMAT JSON) EXECUTE "+name+"("+args+")", simple).Scan(&planJSON); err != nil { //nolint:gosec // G701: the client's own query, checked to be one statement, explained in a read-only transaction that is rolled back
		return "", false, err
	}
	return planJSON, false, nil
}

// explainCleanupTimeout bounds removing explainGeneric's prepared statement.
const explainCleanupTimeout = 5 * time.Second

// discardConn makes database/sql close conn instead of returning it to the
// pool.
func discardConn(conn *sql.Conn) {
	err := conn.Raw(func(any) error { return driver.ErrBadConn })
	if err != nil && !errors.Is(err, driver.ErrBadConn) {
		slog.Warn("explain: could not discard connection", "error", err)
	}
}

func toJSON(v any) (string, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b), nil
}
