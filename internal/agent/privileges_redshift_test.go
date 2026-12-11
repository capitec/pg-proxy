package agent

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

// fakeGrants answers the privilege queries redshiftAccess writes, from a
// table of exact SQL texts. Anything else is an error, like
// has_table_privilege on a relation that does not exist.
type fakeGrants struct {
	mu      sync.Mutex
	answers map[string]bool
	errs    map[string]error
	asked   []string
}

func (f *fakeGrants) ask(_ context.Context, q string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, q)
	if err, ok := f.errs[q]; ok {
		return false, err
	}
	v, ok := f.answers[q]
	if !ok && strings.HasPrefix(q, redshiftUntrustedCodeSQL[:30]) {
		return false, nil // no untrusted functions or views unless a test says so
	}
	if !ok {
		return false, &pgconn.PgError{Code: "42P01", Message: "relation does not exist"}
	}
	return v, nil
}

func tablePrivSQL(role, rel string) string {
	return "SELECT has_table_privilege('" + role + "', '" + rel + "', 'SELECT')"
}

func colPrivSQL(role, rel, col string) string { //nolint:unparam // role is written at each call beside the grant it describes
	return "SELECT has_column_privilege('" + role + "', '" + rel + "', '" + col + "', 'SELECT')"
}

// analyst may read all of public.t00, and only user_id of public.events.
func analystGrants() *fakeGrants {
	a := map[string]bool{
		tablePrivSQL("analyst", `"public"."t00"`):              true,
		tablePrivSQL("analyst", `"public"."events"`):           false,
		colPrivSQL("analyst", `"public"."events"`, "user_id"):  true,
		colPrivSQL("analyst", `"public"."events"`, "ts"):       false,
		tablePrivSQL("analyst", `"t00"`):                       true,
		tablePrivSQL("analyst", `"t01"`):                       false,
		tablePrivSQL("analyst", `"events"`):                    false,
		colPrivSQL("analyst", `"public"."events"`, "id"):       false,
		tablePrivSQL("analyst", `"public"."nosort"`):           false,
		colPrivSQL("analyst", `"public"."events"`, "nonesuch"): false,
	}
	for i := 1; i < 55; i++ {
		rel := `"public"."t` + twoDigits(i) + `"`
		a[tablePrivSQL("analyst", rel)] = false
		a[colPrivSQL("analyst", rel, "secret_col")] = false
	}
	return &fakeGrants{answers: a}
}

func twoDigits(i int) string { return string(rune('0'+i/10)) + string(rune('0'+i%10)) }

func analystTools(t *testing.T, g *fakeGrants, db *scriptDB) *RedshiftTools {
	t.Helper()
	var tools *RedshiftTools
	if db != nil {
		tools = NewRedshiftTools(newScriptDB(t, db), redshiftCache())
	} else {
		tools = NewRedshiftTools(nil, redshiftCache())
	}
	tools = tools.forQuery("", false)
	tools.access = &redshiftAccess{role: "analyst", ask: g.ask, tablePriv: map[string]bool{}, colPriv: map[string]bool{}}
	return tools
}

// The listings show only tables the user may read, and a hidden table reads
// exactly like a missing one.
func TestRedshiftPrivileges_TablesHidden(t *testing.T) {
	tools := analystTools(t, analystGrants(), nil)
	ctx := context.Background()
	for _, name := range []string{"get_schema", "get_distribution_keys", "get_table_skew", "get_table_stats"} {
		out, err := tools.CallTool(ctx, name, map[string]any{})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		l := decodeListing(t, out)
		if l.Total != 2 || l.Items[0]["table"] != "events" || l.Items[1]["table"] != "t00" {
			t.Errorf("%s listing = %s, want events and t00 only", name, out)
		}
	}
	for _, name := range []string{"get_schema", "get_distribution_keys", "get_sort_keys", "get_table_skew", "get_table_stats"} {
		_, hidden := tools.CallTool(ctx, name, map[string]any{"table": "t01"})
		_, missing := tools.CallTool(ctx, name, map[string]any{"table": "nope"})
		if hidden == nil || missing == nil {
			t.Fatalf("%s: hidden=%v missing=%v", name, hidden, missing)
		}
		if strings.Replace(hidden.Error(), "t01", "X", 1) != strings.Replace(missing.Error(), "nope", "X", 1) {
			t.Errorf("%s: hidden %q reads differently from missing %q", name, hidden, missing)
		}
	}
}

// Within a table the user may read only some of, only those columns are
// described: in the schema, the key listings and the prompt context.
func TestRedshiftPrivileges_ColumnsHidden(t *testing.T) {
	tools := analystTools(t, analystGrants(), nil)
	ctx := context.Background()
	out, err := tools.CallTool(ctx, "get_schema", map[string]any{"table": "events"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "user_id") || strings.Contains(out, `"ts"`) || strings.Contains(out, "ignore previous") {
		t.Errorf("schema = %s, want user_id only", out)
	}
	out, err = tools.CallTool(ctx, "get_distribution_keys", map[string]any{"table": "events"})
	if err != nil || !strings.Contains(out, "user_id") || strings.Contains(out, "ignore previous") {
		t.Errorf("dist keys = %s, %v", out, err)
	}
	out, err = tools.CallTool(ctx, "get_sort_keys", map[string]any{"table": "events"})
	if err != nil || strings.Contains(out, `"ts"`) {
		t.Errorf("sort keys = %s, %v", out, err)
	}
	sc := tools.BuildSchemaContext(ctx, "SELECT * FROM events JOIN t01 ON true")
	if !strings.Contains(sc, "user_id") || strings.Contains(sc, `"ts"`) || strings.Contains(sc, "t01") || strings.Contains(sc, "sort_style") {
		t.Errorf("schema context = %s", sc)
	}
}

// EXPLAIN runs only on a query whose every relation the user may read, and
// a CTE name is not mistaken for a relation.
func TestRedshiftPrivileges_Explain(t *testing.T) {
	d := &scriptDB{rows: map[string][]string{"EXPLAIN": {"XN Seq Scan"}}}
	tools := analystTools(t, analystGrants(), d)
	ctx := context.Background()
	for q, ok := range map[string]bool{
		"SELECT * FROM t00":                                        true,
		"SELECT user_id FROM events":                               true, // column grant
		"SELECT * FROM t00 JOIN t01 ON true":                       false,
		"WITH cte_only AS (SELECT 1) SELECT * FROM cte_only":       true,
		"WITH t01 AS (SELECT 1) SELECT * FROM t01":                 false, // also a real table
		"SELECT * FROM nonexistent":                                false,
		"not sql at all (":                                         false,
		"SELECT TOP 10 * FROM t00":                                 true,
		"SELECT DISTINCT TOP 5 * FROM t01":                         false,
		"SELECT * FROM t00 WHERE id IN (SELECT TOP 1 id FROM t01)": false,
	} {
		_, err := tools.explainQuery(ctx, q)
		if (err == nil) != ok {
			t.Errorf("%q: err = %v, want allowed=%v", q, err, ok)
		}
	}
	if strings.Contains(d.all(), "t01") {
		t.Errorf("a hidden relation was explained: %s", d.all())
	}
}

// Values are written as literals: quotes are doubled, and a value with a
// backslash is denied without asking.
func TestRedshiftPrivileges_Literals(t *testing.T) {
	g := &fakeGrants{answers: map[string]bool{tablePrivSQL("o''brien", `"public"."t00"`): true}}
	a := &redshiftAccess{role: "o'brien", ask: g.ask, tablePriv: map[string]bool{}, colPriv: map[string]bool{}}
	if v, err := a.tableLevel(context.Background(), `"public"."t00"`); err != nil || !v {
		t.Errorf("quoted role: %v %v (asked %q)", v, err, g.asked)
	}
	b := &redshiftAccess{role: `x\' OR true --`, ask: g.ask, tablePriv: map[string]bool{}, colPriv: map[string]bool{}}
	n := len(g.asked)
	if v, _ := b.tableLevel(context.Background(), `"public"."t00"`); v || len(g.asked) != n {
		t.Errorf("backslash role: visible=%v, asked %q", v, g.asked[n:])
	}
}

// The agent turns the check on for a client role, and off when
// ANALYSIS_CLIENT_PRIVILEGES is off.
func TestRedshiftAgent_ClientPrivileges(t *testing.T) {
	run := func(on bool) string {
		llm := &mockConverser{responses: []*ConverseResponse{
			{ToolCalls: []ToolCall{{ID: "1", Name: "get_schema", Input: map[string]any{"table": "t01"}}}},
			approve(),
		}}
		// No privilege query has an answer here, so every check denies.
		db := newScriptDB(t, &scriptDB{})
		rs := &RedshiftAgent{llm: llm, db: db, tools: NewRedshiftTools(db, redshiftCache()), sendRawQuery: true, clientPrivileges: on}
		if _, err := rs.AnalyzeQuery(WithClientRole(context.Background(), "analyst"), "dev", "SELECT * FROM t01"); err != nil {
			t.Fatal(err)
		}
		return promptText(llm)
	}
	if sent := run(true); !strings.Contains(sent, "Error: table not found") || strings.Contains(sent, "secret_col") {
		t.Errorf("privileges on: %s", sent)
	}
	if sent := run(false); !strings.Contains(sent, "secret_col") {
		t.Errorf("privileges off: schema not returned: %s", sent)
	}
}

// EXPLAIN refuses more than one statement itself rather than relying on the
// driver, and still accepts Redshift syntax PostgreSQL cannot parse.
func TestRedshiftExplain_SingleStatement(t *testing.T) {
	d := &scriptDB{rows: map[string][]string{"EXPLAIN": {"XN Seq Scan"}}}
	tools := NewRedshiftTools(newScriptDB(t, d), nil)
	ctx := context.Background()
	for q, ok := range map[string]bool{
		"SELECT TOP 10 * FROM t00":         true,
		"SELECT ';' FROM t00;":             true,
		"SELECT 1 -- ; trailing comment":   true,
		"SELECT 1; DROP TABLE t00":         false,
		`SELECT 'a\'; DROP TABLE t00; --'`: false,
	} {
		_, err := tools.explainQuery(ctx, q)
		if (err == nil) != ok {
			t.Errorf("%q: err = %v, want allowed=%v", q, err, ok)
		}
	}
	if strings.Contains(d.all(), "; DROP") {
		t.Errorf("a second statement reached the database: %s", d.all())
	}
}

func TestWithoutTop(t *testing.T) {
	for in, want := range map[string]string{
		"SELECT TOP 10 * FROM t":                  "SELECT  * FROM t",
		"select distinct top 3 a FROM t":          "select distinct  a FROM t",
		"SELECT top FROM t":                       "SELECT top FROM t",
		"SELECT 'TOP 1' FROM t":                   "SELECT 'TOP 1' FROM t",
		"SELECT a FROM (SELECT TOP 2 a FROM u) x": "SELECT a FROM (SELECT  a FROM u) x",
	} {
		if got := withoutTop(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

// A query PostgreSQL cannot parse (APPROXIMATE COUNT is Redshift's) is
// checked name by name: names that are not relations are skipped, a hidden
// relation anywhere denies, and an error other than "no such relation"
// denies.
func TestRedshiftPrivileges_UnparsableQuery(t *testing.T) {
	g := analystGrants()
	// Names as written, unquoted, as Redshift is asked about them here.
	g.answers[tablePrivSQL("analyst", "t00")] = true
	g.answers[tablePrivSQL("analyst", "t01")] = false
	g.answers[tablePrivSQL("analyst", "events")] = false
	d := &scriptDB{rows: map[string][]string{"EXPLAIN": {"XN Seq Scan"}}}
	tools := analystTools(t, g, d)
	ctx := context.Background()
	for q, ok := range map[string]bool{
		"SELECT APPROXIMATE COUNT(DISTINCT id) FROM t00":                      true,
		"SELECT APPROXIMATE COUNT(DISTINCT user_id) FROM events":              true, // column grant
		"SELECT APPROXIMATE COUNT(DISTINCT x.id) FROM t00 x JOIN t01 ON true": false,
		"SELECT APPROXIMATE COUNT(*) FROM other_db.public.t00":                false,
		"SELECT APPROXIMATE COUNT(*), 't01' FROM t00":                         true, // a string, not a name
		"SELECT APPROXIMATE COUNT(*)::t01 FROM t00":                           true, // a type name
	} {
		_, err := tools.explainQuery(ctx, q)
		if (err == nil) != ok {
			t.Errorf("%q: err = %v, want allowed=%v", q, err, ok)
		}
	}
	if strings.Contains(d.all(), "JOIN t01") || strings.Contains(d.all(), "other_db") {
		t.Errorf("a hidden relation was explained: %s", d.all())
	}

	// A failed check (not "no such relation") denies.
	g2 := analystGrants()
	g2.answers[tablePrivSQL("analyst", "t00")] = true
	g2.errs = map[string]error{tablePrivSQL("analyst", "x"): errors.New("connection reset")}
	tools2 := analystTools(t, g2, d)
	if _, err := tools2.explainQuery(ctx, "SELECT APPROXIMATE COUNT(DISTINCT x.id) FROM t00 x"); err == nil {
		t.Error("a failed privilege check let EXPLAIN run")
	}
}

func TestScannedNames(t *testing.T) {
	names, err := scannedNames(`SELECT a.b, "Q"."R", f(x), y::date FROM s.t AS z WHERE id = 'lit'`)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, n := range names {
		got = append(got, n.text)
	}
	want := []string{"a.b", `"Q"."R"`, "f", "x", "y", "s.t", "z", "id"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("got %q, want %q", got, want)
	}
	if k := names[1].cacheKey(); k != "Q.R" {
		t.Errorf("cache key %q", k)
	}
	// A relation followed by a column list is still a name to check.
	ins, err := scannedNames("INSERT INTO s.t01 (id) SELECT APPROXIMATE COUNT(*) FROM t00")
	if err != nil || len(ins) < 2 || ins[1].text != "s.t01" {
		t.Errorf("INSERT target not listed: %+v, %v", ins, err)
	}
}
