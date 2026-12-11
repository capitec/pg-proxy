package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"sort"
	"strings"

	pg_query "github.com/pganalyze/pg_query_go/v6"

	"pgproxy/internal/metadata"
	"pgproxy/internal/redact"
)

// tableRefRe extracts table names following FROM or JOIN keywords.
// Matches optional schema-qualified names (schema.table or table).
var tableRefRe = regexp.MustCompile(`(?i)(?:FROM|JOIN)\s+([a-zA-Z_][a-zA-Z0-9_]*(?:\.[a-zA-Z_][a-zA-Z0-9_]*)?)`)

// RedshiftTools provides Redshift-specific analysis tools for the agent
type RedshiftTools struct {
	db    *sql.DB
	cache *metadata.RedshiftCache

	// redact and original: see PostgreSQLTools. Set only on the per-query
	// copy made by forQuery.
	redact   bool
	original string

	// access, when set, limits every tool to tables and columns the
	// client's user may SELECT; see redshiftAccess. Set only on the
	// per-query copy.
	access *redshiftAccess
}

// forQuery returns a copy of the tools for analysing one query. The shared
// instance is used concurrently and is never modified.
func (t *RedshiftTools) forQuery(original string, redact bool) *RedshiftTools {
	c := *t
	c.original = original
	c.redact = redact
	return &c
}

// tableVisible reports whether the client may read schema.table. With no
// access check configured everything is visible; a table the metadata cache
// does not know is not.
func (t *RedshiftTools) tableVisible(ctx context.Context, schema, table string) bool {
	if t.access == nil {
		return true
	}
	return t.access.tableVisible(ctx, t.cache.GetTable(schema+"."+table))
}

// visibleColumns keeps the columns of schema.table the client may read.
func (t *RedshiftTools) visibleColumns(ctx context.Context, schema, table string, cols []string) []string {
	if t.access == nil {
		return cols
	}
	out := make([]string, 0, len(cols))
	for _, c := range cols {
		if t.access.columnVisible(ctx, schema, table, c) {
			out = append(out, c)
		}
	}
	return out
}

// visibleTableColumns keeps tbl's columns the client may read.
func (t *RedshiftTools) visibleTableColumns(ctx context.Context, tbl *metadata.RedshiftTable) []metadata.RedshiftColumn {
	if t.access == nil {
		return tbl.Columns
	}
	out := make([]metadata.RedshiftColumn, 0, len(tbl.Columns))
	for _, c := range tbl.Columns {
		if t.access.columnVisible(ctx, tbl.Schema, tbl.Name, c.Name) {
			out = append(out, c)
		}
	}
	return out
}

// capList sorts items by their table key and keeps at most maxListedObjects.
func capList(items []map[string]any) (string, error) {
	sort.Slice(items, func(i, j int) bool {
		return fmt.Sprint(items[i]["schema"], ".", items[i]["table"]) < fmt.Sprint(items[j]["schema"], ".", items[j]["table"])
	})
	total := len(items)
	return listResult(items[:min(total, maxListedObjects)], total)
}

// NewRedshiftTools creates a new RedshiftTools instance
func NewRedshiftTools(db *sql.DB, cache *metadata.RedshiftCache) *RedshiftTools {
	return &RedshiftTools{
		db:    db,
		cache: cache,
	}
}

// GetToolDefinitions returns all available Redshift-specific tool definitions
func (t *RedshiftTools) GetToolDefinitions() []ToolDefinition {
	return []ToolDefinition{
		{
			Name:        "get_schema",
			Description: "Get the schema (columns, types, encoding, dist/sort key markers) for one or more Redshift tables.",
			Parameters: map[string]ParameterDef{
				"table": {
					Type:        "string",
					Description: "Table name in format 'schema.table' or just 'table' (assumes public schema). Leave empty for all tables.",
				},
			},
			Required: []string{},
		},
		{
			Name:        "get_distribution_keys",
			Description: "Get distribution style (EVEN/KEY/ALL) and distribution key columns for tables. Critical for understanding data movement in joins.",
			Parameters: map[string]ParameterDef{
				"table": {
					Type:        "string",
					Description: "Table name in format 'schema.table' or just 'table'. Leave empty for all tables.",
				},
			},
			Required: []string{},
		},
		{
			Name:        "get_sort_keys",
			Description: "Get sort key configuration (COMPOUND/INTERLEAVED) and sort key columns. Essential for zone map pruning analysis.",
			Parameters: map[string]ParameterDef{
				"table": {
					Type:        "string",
					Description: "Table name in format 'schema.table' or just 'table'. Leave empty for all tables.",
				},
			},
			Required: []string{},
		},
		{
			Name:        "get_table_skew",
			Description: "Get data distribution skew across slices. High skew (ratio >2.0) indicates poor distribution causing hotspots.",
			Parameters: map[string]ParameterDef{
				"table": {
					Type:        "string",
					Description: "Table name in format 'schema.table' or just 'table'. Leave empty for all tables.",
				},
			},
			Required: []string{},
		},
		{
			Name:        "get_table_stats",
			Description: "Get basic table statistics including row counts, size, and encoding.",
			Parameters: map[string]ParameterDef{
				"table": {
					Type:        "string",
					Description: "Table name in format 'schema.table' or just 'table'. Leave empty for all tables.",
				},
			},
			Required: []string{},
		},
		{
			Name:        "explain_query",
			Description: "Run EXPLAIN on a query to get the Redshift execution plan. Shows XN nodes, DS distribution operations, and costs.",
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

// CallTool executes a Redshift tool and returns the result
func (t *RedshiftTools) CallTool(ctx context.Context, name string, args map[string]any) (string, error) {
	switch name {
	case "get_schema":
		return t.getSchema(ctx, stringArg(args, "table"))
	case "get_distribution_keys":
		return t.getDistributionKeys(ctx, stringArg(args, "table"))
	case "get_sort_keys":
		return t.getSortKeys(ctx, stringArg(args, "table"))
	case "get_table_skew":
		return t.getTableSkew(ctx, stringArg(args, "table"))
	case "get_table_stats":
		return t.getTableStats(ctx, stringArg(args, "table"))
	case "explain_query":
		query := stringArg(args, "query")
		return t.explainQuery(ctx, query)
	default:
		return "", fmt.Errorf("unknown tool: %s", name)
	}
}

func (t *RedshiftTools) normalizeTableKey(table string) string {
	if table == "" {
		return ""
	}
	if !strings.Contains(table, ".") {
		return "public." + table
	}
	return table
}

// BuildSchemaContext extracts the tables referenced in query, looks them up in
// the in-memory cache, and returns a compact schema/dist/sort summary to embed
// in the initial LLM message. This avoids a round-trip tool call for basic
// metadata that is always needed.
func (t *RedshiftTools) BuildSchemaContext(ctx context.Context, query string) string {
	matches := tableRefRe.FindAllStringSubmatch(query, -1)
	if len(matches) == 0 {
		return ""
	}

	// The context is JSON so that catalog names, which database users
	// choose, are encoded as data and cannot break out into the prompt.
	seen := make(map[string]bool)
	var tables []map[string]any

	for _, m := range matches {
		raw := m[1]
		key := t.normalizeTableKey(raw)
		if seen[key] {
			continue
		}
		seen[key] = true

		tbl := t.cache.GetTable(key)
		if tbl == nil || !t.tableVisible(ctx, tbl.Schema, tbl.Name) {
			continue
		}

		entry := map[string]any{
			"schema": catalogIdent(tbl.Schema),
			"table":  catalogIdent(tbl.Name),
		}
		if dist := t.cache.GetDistributionInfo(key); dist != nil {
			entry["dist_style"] = cleanText(dist.DistStyle)
			if cols := t.visibleColumns(ctx, tbl.Schema, tbl.Name, dist.DistKeyColumns); len(cols) > 0 {
				entry["dist_key_columns"] = catalogIdents(cols)
			}
		}
		if sk := t.cache.GetSortKeyInfo(key); sk != nil {
			if cols := t.visibleColumns(ctx, tbl.Schema, tbl.Name, sk.SortColumns); len(cols) > 0 {
				entry["sort_style"] = cleanText(sk.SortStyle)
				entry["sort_columns"] = catalogIdents(cols)
			}
		}
		if stats := t.cache.GetTableStats(key); stats != nil && stats.RowCount > 0 {
			entry["row_count"] = stats.RowCount
			entry["size_mb"] = stats.SizeMB
		}
		visible := t.visibleTableColumns(ctx, tbl)
		cols := make([]map[string]any, 0, len(visible))
		for _, col := range visible {
			c := map[string]any{"name": catalogIdent(col.Name), "type": cleanText(col.DataType)}
			if col.DistKey {
				c["dist_key"] = true
			}
			if col.SortKeyOrder > 0 {
				c["sort_key_order"] = col.SortKeyOrder
			}
			cols = append(cols, c)
		}
		entry["columns"] = cols
		tables = append(tables, entry)
	}

	if len(tables) == 0 {
		return ""
	}
	body, err := json.MarshalIndent(tables, "", "  ")
	if err != nil {
		return ""
	}
	return "## Referenced Table Metadata (JSON data from the catalog)\n" + string(body) + "\n"
}

func (t *RedshiftTools) getSchema(ctx context.Context, table string) (string, error) {
	if table == "" {
		// Table names only, capped: never the whole catalog.
		result := make([]map[string]any, 0, len(t.cache.Tables))
		for _, tbl := range t.cache.Tables {
			if !t.tableVisible(ctx, tbl.Schema, tbl.Name) {
				continue
			}
			result = append(result, map[string]any{
				"schema":       catalogIdent(tbl.Schema),
				"table":        catalogIdent(tbl.Name),
				"column_count": len(t.visibleTableColumns(ctx, tbl)),
			})
		}
		return capList(result)
	}

	key := t.normalizeTableKey(table)
	tbl := t.cache.GetTable(key)
	if tbl == nil || !t.tableVisible(ctx, tbl.Schema, tbl.Name) {
		return "", fmt.Errorf("table not found: %s", table)
	}

	return toJSON(t.tableToMap(ctx, tbl))
}

func (t *RedshiftTools) tableToMap(ctx context.Context, tbl *metadata.RedshiftTable) map[string]any {
	visible := t.visibleTableColumns(ctx, tbl)
	cols := make([]map[string]any, len(visible))
	for i, col := range visible {
		cols[i] = map[string]any{
			"name":           catalogIdent(col.Name),
			"type":           cleanText(col.DataType),
			"nullable":       col.IsNullable,
			"encoding":       cleanText(col.Encoding),
			"is_dist_key":    col.DistKey,
			"sort_key_order": col.SortKeyOrder,
		}
	}
	return map[string]any{
		"schema":  catalogIdent(tbl.Schema),
		"table":   catalogIdent(tbl.Name),
		"columns": cols,
	}
}

func distToMap(dist *metadata.DistributionInfo, cols []string) map[string]any {
	return map[string]any{
		"schema":           catalogIdent(dist.Schema),
		"table":            catalogIdent(dist.Table),
		"dist_style":       cleanText(dist.DistStyle),
		"dist_key_columns": catalogIdents(cols),
	}
}

func (t *RedshiftTools) getDistributionKeys(ctx context.Context, table string) (string, error) {
	if table == "" {
		result := make([]map[string]any, 0)
		for _, dist := range t.cache.DistributionKeys {
			if t.tableVisible(ctx, dist.Schema, dist.Table) {
				result = append(result, distToMap(dist, t.visibleColumns(ctx, dist.Schema, dist.Table, dist.DistKeyColumns)))
			}
		}
		return capList(result)
	}

	key := t.normalizeTableKey(table)
	dist := t.cache.GetDistributionInfo(key)
	if dist == nil || !t.tableVisible(ctx, dist.Schema, dist.Table) {
		return "", fmt.Errorf("distribution info not found: %s", table)
	}

	return toJSON(distToMap(dist, t.visibleColumns(ctx, dist.Schema, dist.Table, dist.DistKeyColumns)))
}

func sortKeyToMap(sk *metadata.SortKeyInfo, cols []string) map[string]any {
	return map[string]any{
		"schema":       catalogIdent(sk.Schema),
		"table":        catalogIdent(sk.Table),
		"sort_style":   cleanText(sk.SortStyle),
		"sort_columns": catalogIdents(cols),
	}
}

func (t *RedshiftTools) getSortKeys(ctx context.Context, table string) (string, error) {
	if table == "" {
		result := make([]map[string]any, 0)
		for _, sk := range t.cache.SortKeys {
			if len(sk.SortColumns) > 0 && t.tableVisible(ctx, sk.Schema, sk.Table) {
				result = append(result, sortKeyToMap(sk, t.visibleColumns(ctx, sk.Schema, sk.Table, sk.SortColumns)))
			}
		}
		return capList(result)
	}

	key := t.normalizeTableKey(table)
	sk := t.cache.GetSortKeyInfo(key)
	if sk == nil || !t.tableVisible(ctx, sk.Schema, sk.Table) {
		return "", fmt.Errorf("sort key info not found: %s", table)
	}

	return toJSON(sortKeyToMap(sk, t.visibleColumns(ctx, sk.Schema, sk.Table, sk.SortColumns)))
}

func skewToMap(skew *metadata.TableSkewInfo) map[string]any {
	return map[string]any{
		"schema":     catalogIdent(skew.Schema),
		"table":      catalogIdent(skew.Table),
		"row_count":  skew.RowCount,
		"skew_ratio": fmt.Sprintf("%.2f", skew.SkewRatio),
		"assessment": assessSkew(skew.SkewRatio),
	}
}

func (t *RedshiftTools) getTableSkew(ctx context.Context, table string) (string, error) {
	if table == "" {
		result := make([]map[string]any, 0)
		for _, skew := range t.cache.TableSkew {
			if t.tableVisible(ctx, skew.Schema, skew.Table) {
				result = append(result, skewToMap(skew))
			}
		}
		return capList(result)
	}

	key := t.normalizeTableKey(table)
	skew := t.cache.GetTableSkew(key)
	if skew == nil || !t.tableVisible(ctx, skew.Schema, skew.Table) {
		return "", fmt.Errorf("table skew info not found: %s", table)
	}

	return toJSON(skewToMap(skew))
}

func assessSkew(ratio float64) string {
	if ratio < 1.2 {
		return "excellent - well distributed"
	} else if ratio < 2.0 {
		return "acceptable - minor imbalance"
	} else if ratio < 4.0 {
		return "poor - significant hotspots"
	}
	return "critical - severe data skew"
}

func (t *RedshiftTools) getTableStats(ctx context.Context, table string) (string, error) {
	if table == "" {
		result := make([]map[string]any, 0, len(t.cache.TableStats))
		for _, stats := range t.cache.TableStats {
			if t.tableVisible(ctx, stats.Schema, stats.Table) {
				result = append(result, rsStatsToMap(stats))
			}
		}
		return capList(result)
	}

	key := t.normalizeTableKey(table)
	stats := t.cache.GetTableStats(key)
	if stats == nil || !t.tableVisible(ctx, stats.Schema, stats.Table) {
		return "", fmt.Errorf("table stats not found: %s", table)
	}

	return toJSON(rsStatsToMap(stats))
}

func rsStatsToMap(stats *metadata.TableStatsInfo) map[string]any {
	return map[string]any{
		"schema":    catalogIdent(stats.Schema),
		"table":     catalogIdent(stats.Table),
		"size_mb":   stats.SizeMB,
		"row_count": stats.RowCount,
		"skew_rows": stats.SkewRows,
	}
}

func (t *RedshiftTools) explainQuery(ctx context.Context, query string) (string, error) {
	target := t.explainTarget(query)
	if err := redshiftSingleStatement(target); err != nil {
		return "", fmt.Errorf("explain: %w", err)
	}
	if t.access != nil {
		// EXPLAIN only what the client's user could read itself, checking
		// the query actually explained.
		if err := t.access.queryVisible(ctx, target, t.cache); err != nil {
			return "", fmt.Errorf("explain: %w", err)
		}
		if err := t.access.codeTrusted(ctx, target); err != nil {
			return "", fmt.Errorf("explain: %w", err)
		}
	}
	plan, err := t.runExplain(ctx, target)
	if err != nil {
		return "", err
	}
	if t.redact {
		// Filter lines repeat the query's constants.
		plan = cleanText(redact.Literals(plan))
	}
	return plan, nil
}

// redshiftSingleStatement requires q to be one statement. Redshift syntax
// (TOP, Redshift-only functions) does not always parse as PostgreSQL, so the
// statements are split with pg_query's scanner, which tolerates it, rather
// than its parser. The scanner follows PostgreSQL's quoting; where Redshift
// reads a literal differently (backslash escapes), the scanner ends the
// literal early, so it sees more statements, not fewer, and refuses. The
// driver's own refusal of multiple statements remains a second check.
func redshiftSingleStatement(q string) error {
	stmts, err := pg_query.SplitWithScanner(q, true)
	if err != nil {
		return errors.New("query does not scan")
	}
	if len(stmts) != 1 {
		return fmt.Errorf("exactly one statement is required, got %d", len(stmts))
	}
	return nil
}

// explainTarget picks the SQL to explain. In redacting mode the LLM knows
// only the normalized query; when it asks for a query of the same shape as
// the one under review, the original is explained (and the plan redacted).
// Redshift has no generic-plan EXPLAIN, so other parameterized queries are
// passed through and fail with the database's error.
func (t *RedshiftTools) explainTarget(query string) string {
	if t.redact && t.original != "" && sameQueryShape(query, t.original) {
		return t.original
	}
	return query
}

func (t *RedshiftTools) runExplain(ctx context.Context, query string) (string, error) {
	// Redshift EXPLAIN never executes the query — no read-only transaction wrapper needed.
	// Redshift does not support BEGIN READ ONLY.
	explainSQL := "EXPLAIN " + query //nolint:gosec // G202: explaining the query under review is the purpose; EXPLAIN does not execute it on Redshift

	rows, err := t.db.QueryContext(ctx, explainSQL)
	if err != nil {
		return "", fmt.Errorf("explain failed: %w", err)
	}
	defer func() {
		if err := rows.Close(); err != nil {
			slog.Warn("failed to close rows", "error", err)
		}
	}()

	var planLines []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			return "", err
		}
		planLines = append(planLines, line)
	}

	if err := rows.Err(); err != nil {
		return "", fmt.Errorf("rows iteration error: %w", err)
	}

	return strings.Join(planLines, "\n"), nil
}
