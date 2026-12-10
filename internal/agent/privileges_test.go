package agent

import (
	"context"
	"database/sql"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/bedrockruntime/types"
	_ "github.com/jackc/pgx/v5/stdlib"

	"pgproxy/internal/metadata"
)

func TestQueryRelations(t *testing.T) {
	cases := []struct {
		q        string
		rels     []string
		shadowed []string
	}{
		{"SELECT * FROM orders", []string{`"orders"`}, nil},
		{"SELECT * FROM sales.orders o JOIN customers c ON c.id = o.cid", []string{`"sales"."orders"`, `"customers"`}, nil},
		{"WITH recent AS (SELECT * FROM orders) SELECT * FROM recent", []string{`"orders"`}, []string{`"recent"`}},
		{`SELECT * FROM "Mixed"."Case"`, []string{`"Mixed"."Case"`}, nil},
		{"SELECT (SELECT max(x) FROM secrets) FROM orders", []string{`"secrets"`, `"orders"`}, nil},
		{"SELECT 1", nil, nil},
	}
	for _, c := range cases {
		rels, shadowed, err := queryRelations(c.q)
		if err != nil {
			t.Fatalf("%s: %v", c.q, err)
		}
		sort.Strings(rels)
		want := append([]string{}, c.rels...)
		sort.Strings(want)
		if len(rels) != 0 || len(want) != 0 {
			if !reflect.DeepEqual(rels, want) {
				t.Errorf("%s: relations %v, want %v", c.q, rels, want)
			}
		}
		if len(shadowed) != 0 || len(c.shadowed) != 0 {
			if !reflect.DeepEqual(shadowed, c.shadowed) {
				t.Errorf("%s: shadowed %v, want %v", c.q, shadowed, c.shadowed)
			}
		}
	}
	if _, _, err := queryRelations("SELEC nope"); err == nil {
		t.Error("a parse error must be returned")
	}
}

func TestKeyRelName(t *testing.T) {
	if got := keyRelName("public.orders"); got != `"public"."orders"` {
		t.Errorf("got %s", got)
	}
	if got := keyRelName("orders"); got != `"public"."orders"` {
		t.Errorf("got %s", got)
	}
	if got := keyRelName(`we"ird.t`); got != `"we""ird"."t"` {
		t.Errorf("got %s", got)
	}
}

func TestClientRoleContext(t *testing.T) {
	ctx := context.Background()
	if WithClientRole(ctx, "") != ctx || ClientRole(ctx) != "" {
		t.Error("an empty role must leave the context unchanged")
	}
	if ClientRole(WithClientRole(ctx, "alice")) != "alice" {
		t.Error("role not carried")
	}
}

func TestRelationAccessWithoutDBDenies(t *testing.T) {
	a := newRelationAccess(nil, "alice")
	if a.tableVisible(context.Background(), `"orders"`) {
		t.Error("no connection must deny")
	}
	if _, err := a.columnsVisible(context.Background(), `"orders"`, []string{"id"}); err == nil {
		t.Error("no connection must fail")
	}
	if err := a.queryVisible(context.Background(), "SELECT * FROM orders"); err == nil {
		t.Error("no connection must fail")
	}
	if err := a.queryVisible(context.Background(), "SELECT 1"); err != nil {
		t.Errorf("a query without relations needs no check: %v", err)
	}
}

// privilegeDB returns a connection to a real PostgreSQL server as a superuser
// (the service account), with a restricted role "pgproxy_priv_reader" that may
// read public.visible and the id column of public.partial, and nothing of
// public.hidden. It skips unless PGPROXY_TEST_PG_URL is set, for example
// postgres://testuser:testpass@127.0.0.1:5433/testdb?sslmode=disable with the
// repository's docker compose.
func privilegeDB(t *testing.T) *sql.DB {
	t.Helper()
	url := os.Getenv("PGPROXY_TEST_PG_URL")
	if url == "" {
		t.Skip("PGPROXY_TEST_PG_URL not set")
	}
	db, err := sql.Open("pgx", url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	setup := []string{
		`DROP TABLE IF EXISTS public.pp_visible, public.pp_hidden, public.pp_partial`,
		`DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pgproxy_priv_reader') THEN CREATE ROLE pgproxy_priv_reader; END IF; END $$`,
		`CREATE TABLE public.pp_visible (id int, note text)`,
		`CREATE TABLE public.pp_hidden (id int, secret text)`,
		`CREATE TABLE public.pp_partial (id int, ssn text)`,
		`CREATE INDEX pp_hidden_secret ON public.pp_hidden (secret)`,
		`CREATE INDEX pp_visible_note ON public.pp_visible (note)`,
		`GRANT SELECT ON public.pp_visible TO pgproxy_priv_reader`,
		`GRANT SELECT (id) ON public.pp_partial TO pgproxy_priv_reader`,
		`ANALYZE public.pp_visible, public.pp_hidden, public.pp_partial`,
	}
	for _, s := range setup {
		if _, err := db.ExecContext(t.Context(), s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	t.Cleanup(func() {
		// t.Context() is already cancelled when cleanups run.
		_, _ = db.ExecContext(context.Background(), `DROP TABLE IF EXISTS public.pp_visible, public.pp_hidden, public.pp_partial`)
	})
	return db
}

func TestRelationAccessAgainstPostgres(t *testing.T) {
	db := privilegeDB(t)
	ctx := context.Background()
	a := newRelationAccess(db, "pgproxy_priv_reader")

	vis, err := a.tablesVisible(ctx, []string{`"public"."pp_visible"`, `"public"."pp_hidden"`, `"public"."pp_partial"`, `"public"."no_such"`})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{`"public"."pp_visible"`: true, `"public"."pp_hidden"`: false, `"public"."pp_partial"`: true, `"public"."no_such"`: false}
	if !reflect.DeepEqual(vis, want) {
		t.Errorf("tables %v, want %v", vis, want)
	}

	cols, err := a.columnsVisible(ctx, `"public"."pp_partial"`, []string{"id", "ssn", "nope"})
	if err != nil {
		t.Fatal(err)
	}
	if !cols["id"] || cols["ssn"] || cols["nope"] {
		t.Errorf("columns %v", cols)
	}

	for q, ok := range map[string]bool{
		"SELECT * FROM pp_visible":  true,
		"SELECT id FROM pp_partial": false, // column grants only: no EXPLAIN (row estimates are an oracle)
		"SELECT * FROM pp_hidden":   false,
		"SELECT * FROM pp_visible v WHERE EXISTS (SELECT 1 FROM pp_hidden)": false,
		"WITH x AS (SELECT * FROM pp_visible) SELECT * FROM x":              true,
		"WITH pp_hidden AS (SELECT 1) SELECT * FROM pp_hidden":              false, // a real relation of that name exists
		"WITH cte_only AS (SELECT 1) SELECT * FROM cte_only":                true,
	} {
		err := a.queryVisible(ctx, q)
		if (err == nil) != ok {
			t.Errorf("%s: visible=%v, want %v (%v)", q, err == nil, ok, err)
		}
	}

	if _, err := newRelationAccess(db, "no_such_role_xyz").tablesVisible(ctx, []string{`"public"."pp_visible"`}); err == nil {
		t.Error("an unknown role must fail the check")
	}
}

func TestToolsLimitedToClientRole(t *testing.T) {
	db := privilegeDB(t)
	ctx := context.Background()
	cache, err := metadata.NewCache(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	tools, _ := NewPostgreSQLTools(db, cache)
	tools.redact = true
	tools.access = newRelationAccess(db, "pgproxy_priv_reader")

	for _, tc := range []struct {
		tool  string
		args  map[string]any
		ok    bool
		leaks []string
	}{
		{"get_schema", map[string]any{"table": "pp_visible"}, true, nil},
		{"get_schema", map[string]any{"table": "pp_hidden"}, false, nil},
		{"get_schema", map[string]any{"table": "pp_partial"}, true, []string{"ssn"}},
		{"get_schema", map[string]any{}, true, []string{"pp_hidden"}},
		{"get_indexes", map[string]any{"table": "pp_hidden"}, true, []string{"pp_hidden_secret"}},
		{"get_indexes", map[string]any{}, true, []string{"pp_hidden"}},
		{"get_table_stats", map[string]any{"table": "pp_hidden"}, false, nil},
		{"get_table_stats", map[string]any{}, true, []string{"pp_hidden"}},
		{"get_column_stats", map[string]any{"table": "pp_hidden"}, false, nil},
		{"get_column_stats", map[string]any{"table": "pp_partial", "column": "ssn"}, false, nil},
		{"explain_query", map[string]any{"query": "SELECT * FROM pp_visible"}, true, nil},
		{"explain_query", map[string]any{"query": "SELECT * FROM pp_hidden"}, false, nil},
	} {
		out, err := tools.CallTool(ctx, tc.tool, tc.args)
		if (err == nil) != tc.ok {
			t.Errorf("%s %v: err=%v, want ok=%v", tc.tool, tc.args, err, tc.ok)
		}
		for _, l := range tc.leaks {
			if strings.Contains(out, l) {
				t.Errorf("%s %v leaked %q: %s", tc.tool, tc.args, l, out)
			}
		}
		if err != nil && strings.Contains(err.Error(), "permission") {
			t.Errorf("%s: error should read as not found: %v", tc.tool, err)
		}
	}

	// Without the role check the service account sees everything.
	tools.access = nil
	if out, err := tools.CallTool(ctx, "get_indexes", map[string]any{"table": "pp_hidden"}); err != nil || !strings.Contains(out, "pp_hidden_secret") {
		t.Errorf("unfiltered tools should see the hidden index: %v %s", err, out)
	}
}

// AnalyzeQuery limits the tools to the role carried by the context, and
// WithClientPrivileges(false) turns the limit off.
func TestAnalyzeQueryUsesClientRole(t *testing.T) {
	db := privilegeDB(t)
	run := func(a *PostgreSQLAgent, ctx context.Context) string {
		m := &mockConverser{responses: []*ConverseResponse{
			{ToolCalls: []ToolCall{{ID: "c1", Name: "get_indexes", Input: map[string]any{"table": "pp_hidden"}}}},
			{TextContent: `{"approved": true, "reason": "ok"}`},
		}}
		a.llm = m
		if _, err := a.AnalyzeQuery(ctx, "testdb", "SELECT * FROM pp_visible"); err != nil {
			t.Fatal(err)
		}
		var b strings.Builder
		for _, msg := range m.calls[len(m.calls)-1].Messages {
			for _, c := range msg.Content {
				if tr, ok := c.(*types.ContentBlockMemberToolResult); ok {
					for _, tc := range tr.Value.Content {
						if txt, ok := tc.(*types.ToolResultContentBlockMemberText); ok {
							b.WriteString(txt.Value)
						}
					}
				}
			}
		}
		if b.Len() == 0 {
			t.Fatal("no tool result was sent to the LLM")
		}
		return b.String()
	}
	pool := metadata.NewCachePool(os.Getenv("PGPROXY_TEST_PG_URL"), nil)
	t.Cleanup(func() { _ = pool.Close() })
	a := NewPostgreSQLAgentWithDeps(nil, db, pool)
	ctx := WithClientRole(context.Background(), "pgproxy_priv_reader")
	if out := run(a, ctx); strings.Contains(out, "pp_hidden_secret") {
		t.Errorf("tool result for the client role leaked a hidden index: %s", out)
	}
	if out := run(a, context.Background()); !strings.Contains(out, "pp_hidden_secret") {
		t.Errorf("service-account analysis should see the index: %s", out)
	}
	if out := run(a.WithClientPrivileges(false), ctx); !strings.Contains(out, "pp_hidden_secret") {
		t.Errorf("with the check off the index should be visible: %s", out)
	}
}
