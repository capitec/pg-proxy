package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"regexp"
	"sort"
	"strings"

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
}

// forQuery returns a copy of the tools for analysing one query. The shared
// instance is used concurrently and is never modified.
func (t *RedshiftTools) forQuery(original string, redact bool) *RedshiftTools {
	c := *t
	c.original = original
	c.redact = redact
	return &c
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
		table := stringArg(args, "table")
		return t.getSchema(table)
	case "get_distribution_keys":
		table := stringArg(args, "table")
		return t.getDistributionKeys(table)
	case "get_sort_keys":
		table := stringArg(args, "table")
		return t.getSortKeys(table)
	case "get_table_skew":
		table := stringArg(args, "table")
		return t.getTableSkew(table)
	case "get_table_stats":
		table := stringArg(args, "table")
		return t.getTableStats(table)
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
func (t *RedshiftTools) BuildSchemaContext(query string) string {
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
		if tbl == nil {
			continue
		}

		entry := map[string]any{
			"schema": catalogIdent(tbl.Schema),
			"table":  catalogIdent(tbl.Name),
		}
		if dist := t.cache.GetDistributionInfo(key); dist != nil {
			entry["dist_style"] = cleanText(dist.DistStyle)
			if len(dist.DistKeyColumns) > 0 {
				entry["dist_key_columns"] = catalogIdents(dist.DistKeyColumns)
			}
		}
		if sk := t.cache.GetSortKeyInfo(key); sk != nil && len(sk.SortColumns) > 0 {
			entry["sort_style"] = cleanText(sk.SortStyle)
			entry["sort_columns"] = catalogIdents(sk.SortColumns)
		}
		if stats := t.cache.GetTableStats(key); stats != nil && stats.RowCount > 0 {
			entry["row_count"] = stats.RowCount
			entry["size_mb"] = stats.SizeMB
		}
		cols := make([]map[string]any, 0, len(tbl.Columns))
		for _, col := range tbl.Columns {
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

func (t *RedshiftTools) getSchema(table string) (string, error) {
	if table == "" {
		// Table names only, capped: never the whole catalog.
		result := make([]map[string]any, 0, len(t.cache.Tables))
		for _, tbl := range t.cache.Tables {
			result = append(result, map[string]any{
				"schema":       catalogIdent(tbl.Schema),
				"table":        catalogIdent(tbl.Name),
				"column_count": len(tbl.Columns),
			})
		}
		return capList(result)
	}

	key := t.normalizeTableKey(table)
	tbl := t.cache.GetTable(key)
	if tbl == nil {
		return "", fmt.Errorf("table not found: %s", table)
	}

	return toJSON(t.tableToMap(tbl))
}

func (t *RedshiftTools) tableToMap(tbl *metadata.RedshiftTable) map[string]any {
	cols := make([]map[string]any, len(tbl.Columns))
	for i, col := range tbl.Columns {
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

func distToMap(dist *metadata.DistributionInfo) map[string]any {
	return map[string]any{
		"schema":           catalogIdent(dist.Schema),
		"table":            catalogIdent(dist.Table),
		"dist_style":       cleanText(dist.DistStyle),
		"dist_key_columns": catalogIdents(dist.DistKeyColumns),
	}
}

func (t *RedshiftTools) getDistributionKeys(table string) (string, error) {
	if table == "" {
		result := make([]map[string]any, 0)
		for _, dist := range t.cache.DistributionKeys {
			result = append(result, distToMap(dist))
		}
		return capList(result)
	}

	key := t.normalizeTableKey(table)
	dist := t.cache.GetDistributionInfo(key)
	if dist == nil {
		return "", fmt.Errorf("distribution info not found: %s", table)
	}

	return toJSON(distToMap(dist))
}

func sortKeyToMap(sk *metadata.SortKeyInfo) map[string]any {
	return map[string]any{
		"schema":       catalogIdent(sk.Schema),
		"table":        catalogIdent(sk.Table),
		"sort_style":   cleanText(sk.SortStyle),
		"sort_columns": catalogIdents(sk.SortColumns),
	}
}

func (t *RedshiftTools) getSortKeys(table string) (string, error) {
	if table == "" {
		result := make([]map[string]any, 0)
		for _, sk := range t.cache.SortKeys {
			if len(sk.SortColumns) > 0 {
				result = append(result, sortKeyToMap(sk))
			}
		}
		return capList(result)
	}

	key := t.normalizeTableKey(table)
	sk := t.cache.GetSortKeyInfo(key)
	if sk == nil {
		return "", fmt.Errorf("sort key info not found: %s", table)
	}

	return toJSON(sortKeyToMap(sk))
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

func (t *RedshiftTools) getTableSkew(table string) (string, error) {
	if table == "" {
		result := make([]map[string]any, 0)
		for _, skew := range t.cache.TableSkew {
			result = append(result, skewToMap(skew))
		}
		return capList(result)
	}

	key := t.normalizeTableKey(table)
	skew := t.cache.GetTableSkew(key)
	if skew == nil {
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

func (t *RedshiftTools) getTableStats(table string) (string, error) {
	if table == "" {
		result := make([]map[string]any, 0, len(t.cache.TableStats))
		for _, stats := range t.cache.TableStats {
			result = append(result, rsStatsToMap(stats))
		}
		return capList(result)
	}

	key := t.normalizeTableKey(table)
	stats := t.cache.GetTableStats(key)
	if stats == nil {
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
	plan, err := t.runExplain(ctx, t.explainTarget(query))
	if err != nil {
		return "", err
	}
	if t.redact {
		// Filter lines repeat the query's constants.
		plan = cleanText(redact.Literals(plan))
	}
	return plan, nil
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
