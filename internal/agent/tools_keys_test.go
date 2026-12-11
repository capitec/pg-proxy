package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"pgproxy/internal/metadata"
)

// "schema.table" keys are ambiguous when a name contains a dot. The column
// stats of table "t" must not include those of table "t.x" (item 11).
func TestGetColumnStats_DottedTableNameIsNotAPrefixMatch(t *testing.T) {
	cache := &metadata.Cache{ColumnStats: map[string]*metadata.ColumnStats{
		"public.t.id":   {Schema: "public", Table: "t", Column: "id"},
		"public.t.x.ss": {Schema: "public", Table: "t.x", Column: "ss"},
	}}
	tools, _ := NewPostgreSQLTools(nil, cache)
	out, err := tools.getColumnStats(context.Background(), "public.t", "")
	if err != nil {
		t.Fatal(err)
	}
	var cols []map[string]any
	if err := json.Unmarshal([]byte(out), &cols); err != nil {
		t.Fatal(err)
	}
	if len(cols) != 1 || cols[0]["column"] != "id" {
		t.Errorf("stats of public.t = %s", out)
	}
}

// The privilege check names the relation the tool shows, by its cached
// schema and table, not by splitting the key at its first dot (item 11).
func TestToolsCheckTheCachedRelationNotTheKey(t *testing.T) {
	db := privilegeDB(t)
	ctx := context.Background()
	setup := []string{
		`DROP SCHEMA IF EXISTS "pp_a.b" CASCADE`,
		`DROP SCHEMA IF EXISTS pp_a CASCADE`,
		`CREATE SCHEMA pp_a`,
		`CREATE SCHEMA "pp_a.b"`,
		`CREATE TABLE pp_a."b.c" (id int)`,         // readable by the role
		`CREATE TABLE "pp_a.b".c (secret_col int)`, // not readable
		`GRANT USAGE ON SCHEMA pp_a, "pp_a.b" TO pgproxy_priv_reader`,
		`GRANT SELECT ON pp_a."b.c" TO pgproxy_priv_reader`,
	}
	for _, s := range setup {
		if _, err := db.ExecContext(ctx, s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), `DROP SCHEMA IF EXISTS "pp_a.b", pp_a CASCADE`)
	})

	hidden := &metadata.Table{Schema: "pp_a.b", Name: "c", Columns: []metadata.Column{{Name: "secret_col", DataType: "integer"}}}
	cache := &metadata.Cache{
		Tables: map[string]*metadata.Table{"pp_a.b.c": hidden},
		ColumnStats: map[string]*metadata.ColumnStats{
			"pp_a.b.c.secret_col": {Schema: "pp_a.b", Table: "c", Column: "secret_col"},
		},
	}
	tools, _ := NewPostgreSQLTools(db, cache)
	tools.access = newRelationAccess(db, "pgproxy_priv_reader")
	for _, tool := range []string{"get_schema", "get_column_stats"} {
		out, err := tools.CallTool(ctx, tool, map[string]any{"table": "pp_a.b.c"})
		if err == nil || strings.Contains(out, "secret_col") {
			t.Errorf("%s showed a relation the role may not read: %s (err %v)", tool, out, err)
		}
	}
}

// Column stats for a whole table are filtered by the role's column grants in
// one privilege query (item 10).
func TestGetColumnStats_FiltersColumnsByGrant(t *testing.T) {
	db := privilegeDB(t)
	cache := &metadata.Cache{
		Tables: map[string]*metadata.Table{"public.pp_partial": {Schema: "public", Name: "pp_partial"}},
		ColumnStats: map[string]*metadata.ColumnStats{
			"public.pp_partial.id":  {Schema: "public", Table: "pp_partial", Column: "id"},
			"public.pp_partial.ssn": {Schema: "public", Table: "pp_partial", Column: "ssn"},
		},
	}
	tools, _ := NewPostgreSQLTools(db, cache)
	tools.access = newRelationAccess(db, "pgproxy_priv_reader")
	out, err := tools.CallTool(context.Background(), "get_column_stats", map[string]any{"table": "pp_partial"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, `"id"`) || strings.Contains(out, "ssn") {
		t.Errorf("column stats = %s", out)
	}
}
