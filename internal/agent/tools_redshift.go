package agent

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"regexp"
	"strings"

	"pgproxy/internal/metadata"
)

// tableRefRe extracts table names following FROM or JOIN keywords.
// Matches optional schema-qualified names (schema.table or table).
var tableRefRe = regexp.MustCompile(`(?i)(?:FROM|JOIN)\s+([a-zA-Z_][a-zA-Z0-9_]*(?:\.[a-zA-Z_][a-zA-Z0-9_]*)?)`)

// RedshiftTools provides Redshift-specific analysis tools for the agent
type RedshiftTools struct {
	pinnedQuery string
	db          *sql.DB
	cache       *metadata.RedshiftCache
}

// NewRedshiftTools creates a new RedshiftTools instance
func NewRedshiftTools(db *sql.DB, cache *metadata.RedshiftCache) *RedshiftTools {
	return &RedshiftTools{
		db:    db,
		cache: cache,
	}
}

// PinQuery sets the trusted original query for this analysis session.
func (t *RedshiftTools) PinQuery(query string) {
	t.pinnedQuery = query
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
		table, _ := args["table"].(string)
		return t.getSchema(table)
	case "get_distribution_keys":
		table, _ := args["table"].(string)
		return t.getDistributionKeys(table)
	case "get_sort_keys":
		table, _ := args["table"].(string)
		return t.getSortKeys(table)
	case "get_table_skew":
		table, _ := args["table"].(string)
		return t.getTableSkew(table)
	case "get_table_stats":
		table, _ := args["table"].(string)
		return t.getTableStats(table)
	case "explain_query":
		query, _ := args["query"].(string)
		if t.pinnedQuery != "" {
			query = t.pinnedQuery
		}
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

	seen := make(map[string]bool)
	var sb strings.Builder
	sb.WriteString("## Referenced Table Metadata\n")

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

		dist := t.cache.GetDistributionInfo(key)
		sort := t.cache.GetSortKeyInfo(key)
		stats := t.cache.GetTableStats(key)

		sb.WriteString("\n### ")
		sb.WriteString(key)

		// Distribution
		if dist != nil {
			sb.WriteString("  DIST=")
			sb.WriteString(dist.DistStyle)
			if len(dist.DistKeyColumns) > 0 {
				sb.WriteString("(")
				sb.WriteString(strings.Join(dist.DistKeyColumns, ", "))
				sb.WriteString(")")
			}
		}

		// Sort keys
		if sort != nil && len(sort.SortColumns) > 0 {
			sb.WriteString("  SORT=")
			sb.WriteString(sort.SortStyle)
			sb.WriteString("(")
			sb.WriteString(strings.Join(sort.SortColumns, ", "))
			sb.WriteString(")")
		}

		// Row count / size
		if stats != nil && stats.RowCount > 0 {
			fmt.Fprintf(&sb, "  rows≈%d  size≈%dMB", stats.RowCount, stats.SizeMB)
		}

		sb.WriteString("\n")

		// Columns
		for _, col := range tbl.Columns {
			fmt.Fprintf(&sb, "  %-30s %s", col.Name, col.DataType)
			if col.DistKey {
				sb.WriteString("  [DISTKEY]")
			}
			if col.SortKeyOrder > 0 {
				fmt.Fprintf(&sb, "  [SORTKEY %d]", col.SortKeyOrder)
			}
			sb.WriteString("\n")
		}
	}

	return sb.String()
}

func (t *RedshiftTools) getSchema(table string) (string, error) {
	if table == "" {
		// Return all tables
		result := make([]map[string]any, 0, len(t.cache.Tables))
		for _, tbl := range t.cache.Tables {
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

func (t *RedshiftTools) tableToMap(tbl *metadata.RedshiftTable) map[string]any {
	cols := make([]map[string]any, len(tbl.Columns))
	for i, col := range tbl.Columns {
		cols[i] = map[string]any{
			"name":           col.Name,
			"type":           col.DataType,
			"nullable":       col.IsNullable,
			"encoding":       col.Encoding,
			"is_dist_key":    col.DistKey,
			"sort_key_order": col.SortKeyOrder,
		}
	}
	return map[string]any{
		"schema":  tbl.Schema,
		"table":   tbl.Name,
		"columns": cols,
	}
}

func (t *RedshiftTools) getDistributionKeys(table string) (string, error) {
	if table == "" {
		// Return all distribution info
		result := make([]map[string]any, 0)
		for _, dist := range t.cache.DistributionKeys {
			result = append(result, map[string]any{
				"schema":           dist.Schema,
				"table":            dist.Table,
				"dist_style":       dist.DistStyle,
				"dist_key_columns": dist.DistKeyColumns,
			})
		}
		return toJSON(result)
	}

	key := t.normalizeTableKey(table)
	dist := t.cache.GetDistributionInfo(key)
	if dist == nil {
		return "", fmt.Errorf("distribution info not found: %s", table)
	}

	return toJSON(map[string]any{
		"schema":           dist.Schema,
		"table":            dist.Table,
		"dist_style":       dist.DistStyle,
		"dist_key_columns": dist.DistKeyColumns,
	})
}

func (t *RedshiftTools) getSortKeys(table string) (string, error) {
	if table == "" {
		// Return all sort key info
		result := make([]map[string]any, 0)
		for _, sort := range t.cache.SortKeys {
			if len(sort.SortColumns) > 0 {
				result = append(result, map[string]any{
					"schema":       sort.Schema,
					"table":        sort.Table,
					"sort_style":   sort.SortStyle,
					"sort_columns": sort.SortColumns,
				})
			}
		}
		return toJSON(result)
	}

	key := t.normalizeTableKey(table)
	sort := t.cache.GetSortKeyInfo(key)
	if sort == nil {
		return "", fmt.Errorf("sort key info not found: %s", table)
	}

	return toJSON(map[string]any{
		"schema":       sort.Schema,
		"table":        sort.Table,
		"sort_style":   sort.SortStyle,
		"sort_columns": sort.SortColumns,
	})
}

func (t *RedshiftTools) getTableSkew(table string) (string, error) {
	if table == "" {
		// Return all skew info
		result := make([]map[string]any, 0)
		for _, skew := range t.cache.TableSkew {
			result = append(result, map[string]any{
				"schema":     skew.Schema,
				"table":      skew.Table,
				"row_count":  skew.RowCount,
				"skew_ratio": fmt.Sprintf("%.2f", skew.SkewRatio),
				"assessment": assessSkew(skew.SkewRatio),
			})
		}
		return toJSON(result)
	}

	key := t.normalizeTableKey(table)
	skew := t.cache.GetTableSkew(key)
	if skew == nil {
		return "", fmt.Errorf("table skew info not found: %s", table)
	}

	return toJSON(map[string]any{
		"schema":     skew.Schema,
		"table":      skew.Table,
		"row_count":  skew.RowCount,
		"skew_ratio": fmt.Sprintf("%.2f", skew.SkewRatio),
		"assessment": assessSkew(skew.SkewRatio),
	})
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
		// Return all table stats from cache
		result := make([]map[string]any, 0, len(t.cache.TableStats))
		for _, stats := range t.cache.TableStats {
			result = append(result, map[string]any{
				"schema":    stats.Schema,
				"table":     stats.Table,
				"size_mb":   stats.SizeMB,
				"row_count": stats.RowCount,
				"skew_rows": stats.SkewRows,
			})
		}
		return toJSON(result)
	}

	key := t.normalizeTableKey(table)
	stats := t.cache.GetTableStats(key)
	if stats == nil {
		return "", fmt.Errorf("table stats not found: %s", table)
	}

	return toJSON(map[string]any{
		"schema":    stats.Schema,
		"table":     stats.Table,
		"size_mb":   stats.SizeMB,
		"row_count": stats.RowCount,
		"skew_rows": stats.SkewRows,
	})
}

func (t *RedshiftTools) explainQuery(ctx context.Context, query string) (string, error) {
	// Redshift EXPLAIN never executes the query — no read-only transaction wrapper needed.
	// Redshift does not support BEGIN READ ONLY.
	explainSQL := "EXPLAIN " + query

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
