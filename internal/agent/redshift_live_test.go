package agent

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"pgproxy/internal/metadata"
)

// These tests run against a real Redshift cluster or Serverless workgroup,
// and skip unless PGPROXY_TEST_REDSHIFT_URL is set to an admin connection,
// for example postgres://admin:pw@wg.123.region.redshift-serverless.amazonaws.com:5439/dev?sslmode=require.
// They create schema pgproxy_it and user pgproxy_it_analyst, who may read
// all of pgproxy_it.t_open, the user_id column of pgproxy_it.t_cols, and
// nothing of pgproxy_it.t_hidden, and drop both afterwards.

const rsAnalyst = "pgproxy_it_analyst"

func redshiftLiveDB(t *testing.T) *sql.DB {
	t.Helper()
	url := os.Getenv("PGPROXY_TEST_REDSHIFT_URL")
	if url == "" {
		t.Skip("PGPROXY_TEST_REDSHIFT_URL not set")
	}
	db, err := sql.Open("pgx", url)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	teardown := func() {
		for _, s := range []string{
			`DROP SCHEMA IF EXISTS pgproxy_it CASCADE`,
			`DROP FUNCTION IF EXISTS pgproxy_it_f(int)`,
			`DROP USER IF EXISTS ` + rsAnalyst,
		} {
			_, _ = db.ExecContext(context.Background(), s)
		}
	}
	teardown()
	t.Cleanup(func() { teardown(); _ = db.Close() })
	for _, s := range []string{
		`CREATE USER ` + rsAnalyst + ` PASSWORD DISABLE`,
		`CREATE SCHEMA pgproxy_it`,
		`CREATE TABLE pgproxy_it.t_open (id int, note varchar(20)) DISTKEY(id) SORTKEY(id)`,
		`CREATE TABLE pgproxy_it.t_cols (user_id int, ts timestamp) DISTSTYLE EVEN SORTKEY(ts)`,
		`CREATE TABLE pgproxy_it.t_hidden (id int, secret varchar(20)) DISTKEY(secret)`,
		`INSERT INTO pgproxy_it.t_open VALUES (1, 'a'), (2, 'b')`,
		`INSERT INTO pgproxy_it.t_cols VALUES (1, '2026-01-01')`,
		`INSERT INTO pgproxy_it.t_hidden VALUES (1, 'x')`,
		`GRANT USAGE ON SCHEMA pgproxy_it TO ` + rsAnalyst,
		`GRANT SELECT ON pgproxy_it.t_open TO ` + rsAnalyst,
		`GRANT SELECT (user_id) ON pgproxy_it.t_cols TO ` + rsAnalyst,
	} {
		if _, err := db.ExecContext(ctx, s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	return db
}

// The privilege functions answer as redshiftAccess expects on a real
// cluster: table and column grants, a missing relation is an error (which
// denies), and a role name with a quote is a literal, not SQL.
func TestRedshiftLive_Access(t *testing.T) {
	db := redshiftLiveDB(t)
	ctx := t.Context()
	a := newRedshiftAccess(db, rsAnalyst)
	for rel, want := range map[string]bool{
		`"pgproxy_it"."t_open"`:   true,
		`"pgproxy_it"."t_cols"`:   false,
		`"pgproxy_it"."t_hidden"`: false,
	} {
		if got, err := a.tableLevel(ctx, rel); err != nil || got != want {
			t.Errorf("tableLevel(%s) = %v, %v; want %v", rel, got, err, want)
		}
	}
	// scannedNamesVisible skips a name only on these two codes.
	for rel, code := range map[string]string{`"pgproxy_it"."nonesuch"`: "42P01", "nonesuch": "42P01", "no_schema.t": "3F000"} {
		_, err := a.tableLevel(ctx, rel)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != code {
			t.Errorf("tableLevel(%s) error = %v, want SQLSTATE %s", rel, err, code)
		}
	}
	if !a.columnLevel(ctx, `"pgproxy_it"."t_cols"`, "user_id") || a.columnLevel(ctx, `"pgproxy_it"."t_cols"`, "ts") {
		t.Error("column grants on t_cols not as granted")
	}
	if a.columnLevel(ctx, `"pgproxy_it"."t_hidden"`, "secret") {
		t.Error("t_hidden.secret visible")
	}
	q := newRedshiftAccess(db, "x' OR 'a'='a")
	if v, err := q.tableLevel(ctx, `"pgproxy_it"."t_hidden"`); v {
		t.Errorf("quoted role name saw t_hidden (err %v)", err)
	}
}

// codeTrusted refuses EXPLAIN of a statement naming a function or view owned
// by a non-superuser other than the service account, and allows one the
// service account (a superuser here) owns.
func TestRedshiftLive_CodeTrusted(t *testing.T) {
	db := redshiftLiveDB(t)
	ctx := t.Context()
	for _, s := range []string{
		`CREATE FUNCTION pgproxy_it_f(int) RETURNS int IMMUTABLE AS 'SELECT $1 + 1' LANGUAGE sql`,
		`CREATE VIEW pgproxy_it.v_open AS SELECT id FROM pgproxy_it.t_open`,
	} {
		if _, err := db.ExecContext(ctx, s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	t.Cleanup(func() { _, _ = db.ExecContext(context.Background(), `DROP FUNCTION IF EXISTS pgproxy_it_f(int)`) })
	a := newRedshiftAccess(db, rsAnalyst)
	queries := []string{
		"SELECT pgproxy_it_f(id) FROM pgproxy_it.t_open",
		"SELECT * FROM pgproxy_it.v_open",
		"SELECT APPROXIMATE COUNT(DISTINCT id) FROM pgproxy_it.v_open",
	}
	for _, q := range queries {
		if err := a.codeTrusted(ctx, q); err != nil {
			t.Errorf("owned by the service account: %s: %v", q, err)
		}
	}
	for _, s := range []string{
		`ALTER FUNCTION pgproxy_it_f(int) OWNER TO ` + rsAnalyst,
		`ALTER TABLE pgproxy_it.v_open OWNER TO ` + rsAnalyst,
	} {
		if _, err := db.ExecContext(ctx, s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	for _, q := range queries {
		if err := a.codeTrusted(ctx, q); !errors.Is(err, errUntrustedCode) {
			t.Errorf("owned by %s: %s: err = %v, want refused", rsAnalyst, q, err)
		}
	}
	if err := a.codeTrusted(ctx, "SELECT count(*) FROM pgproxy_it.t_open"); err != nil {
		t.Errorf("built-in function: %v", err)
	}
}

// The metadata cache loads from the real catalog, and the tools show the
// analyst only what the analyst may read.
func TestRedshiftLive_Tools(t *testing.T) {
	db := redshiftLiveDB(t)
	ctx := t.Context()
	cache, err := metadata.NewRedshiftCache(ctx, db, nil)
	if err != nil {
		t.Fatalf("metadata cache: %v", err)
	}
	for _, k := range []string{"pgproxy_it.t_open", "pgproxy_it.t_cols", "pgproxy_it.t_hidden"} {
		if cache.GetTable(k) == nil {
			t.Fatalf("cache has no %s", k)
		}
	}
	tools := NewRedshiftTools(db, cache).forQuery("", false)
	tools.access = newRedshiftAccess(db, rsAnalyst)

	for _, name := range []string{"get_schema", "get_distribution_keys", "get_sort_keys", "get_table_skew", "get_table_stats"} {
		out, lerr := tools.CallTool(ctx, name, map[string]any{})
		if lerr != nil {
			t.Fatalf("%s: %v", name, lerr)
		}
		if strings.Contains(out, "t_hidden") || strings.Contains(out, "secret") {
			t.Errorf("%s shows the hidden table: %s", name, out)
		}
		// A hidden table reads exactly like a missing one.
		hidden, herr := tools.CallTool(ctx, name, map[string]any{"table": "pgproxy_it.t_hidden"})
		missing, merr := tools.CallTool(ctx, name, map[string]any{"table": "pgproxy_it.nonesuch"})
		if strings.Contains(hidden, "secret") || herr == nil || merr == nil ||
			strings.ReplaceAll(herr.Error(), "t_hidden", "X") != strings.ReplaceAll(merr.Error(), "nonesuch", "X") || hidden != missing {
			t.Errorf("%s: t_hidden = %q, %v; missing = %q, %v", name, hidden, herr, missing, merr)
		}
	}
	out, err := tools.CallTool(ctx, "get_schema", map[string]any{"table": "pgproxy_it.t_cols"})
	if err != nil || !strings.Contains(out, "user_id") || strings.Contains(out, `"ts"`) {
		t.Errorf("get_schema(t_cols) = %s, %v; want user_id only", out, err)
	}
	if sc := tools.BuildSchemaContext(ctx, "SELECT * FROM pgproxy_it.t_hidden JOIN pgproxy_it.t_open USING (id)"); strings.Contains(sc, "secret") {
		t.Errorf("schema context shows t_hidden: %s", sc)
	}

	for q, ok := range map[string]bool{
		"SELECT * FROM pgproxy_it.t_open WHERE id = 1":                        true,
		"SELECT TOP 1 id FROM pgproxy_it.t_open":                              true,
		"SELECT user_id FROM pgproxy_it.t_cols":                               true,
		"SELECT * FROM pgproxy_it.t_hidden":                                   false,
		"SELECT * FROM pgproxy_it.t_open JOIN pgproxy_it.t_hidden USING (id)": false,
		"SELECT 1 FROM pgproxy_it.t_open; SELECT 1":                           false,
		"SELECT * FROM pgproxy_it.nonesuch":                                   false,
		// Redshift-only syntax PostgreSQL cannot parse: checked from the
		// scanned names instead of the parse tree.
		"SELECT APPROXIMATE COUNT(DISTINCT id) FROM pgproxy_it.t_open":                                               true,
		"SELECT APPROXIMATE COUNT(DISTINCT user_id) FROM pgproxy_it.t_cols":                                          true,
		"SELECT APPROXIMATE COUNT(DISTINCT id) FROM pgproxy_it.t_hidden":                                             false,
		"SELECT APPROXIMATE COUNT(DISTINCT o.id) FROM pgproxy_it.t_open o JOIN pgproxy_it.t_hidden h ON o.id = h.id": false,
	} {
		plan, err := tools.explainQuery(ctx, q)
		if (err == nil) != ok {
			t.Errorf("explain %q: err = %v, want allowed=%v", q, err, ok)
		}
		if ok && err == nil && !strings.Contains(plan, "XN") {
			t.Errorf("explain %q: plan %q has no Redshift plan node", q, plan)
		}
	}
}

// The driver's refusal of more than one statement, the second check behind
// redshiftSingleStatement, holds on Redshift.
func TestRedshiftLive_DriverRefusesTwoStatements(t *testing.T) {
	db := redshiftLiveDB(t)
	tools := NewRedshiftTools(db, nil)
	if _, err := tools.runExplain(t.Context(), "SELECT 1; DROP SCHEMA pgproxy_it CASCADE"); err == nil {
		t.Fatal("two statements were accepted")
	}
	var n int
	if err := db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM pgproxy_it.t_open").Scan(&n); err != nil || n != 2 {
		t.Fatalf("schema damaged: %d, %v", n, err)
	}
}
