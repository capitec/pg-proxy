package agent

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestQueryCodeRefs(t *testing.T) {
	refs, err := queryCodeRefs(`SELECT lower(a), alice.leak() FROM t WHERE x = '1'::myschema.mytype AND y @@@ 3 AND z = CAST(1 AS int)`)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"lower", "leak"}; !reflect.DeepEqual(refs.funcs, want) {
		t.Errorf("funcs %v, want %v", refs.funcs, want)
	}
	if want := []string{"=", "@@@"}; !reflect.DeepEqual(refs.ops, want) {
		t.Errorf("ops %v, want %v", refs.ops, want)
	}
	if want := []string{"mytype", "int4"}; !reflect.DeepEqual(refs.types, want) {
		t.Errorf("types %v, want %v", refs.types, want)
	}
}

// untrustedCodeDB adds, on top of privilegeDB, objects owned by a role that
// is neither a superuser nor the service account: an immutable function that
// leaks pp_hidden through its error, a domain whose check calls it, a table
// using the domain, and a view.
func untrustedCodeDB(t *testing.T) *relationAccess {
	t.Helper()
	db := privilegeDB(t)
	cleanup := []string{
		`DROP VIEW IF EXISTS public.pp_owned_view`,
		`DROP TABLE IF EXISTS public.pp_domain_tbl`,
		`DROP DOMAIN IF EXISTS public.pp_dom`,
		`DROP FUNCTION IF EXISTS public.pp_leak()`,
		`DROP FUNCTION IF EXISTS public.pp_leak_check(text)`,
	}
	setup := append(append([]string{}, cleanup...),
		`DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pgproxy_untrusted_owner') THEN CREATE ROLE pgproxy_untrusted_owner; END IF; END $$`,
		`INSERT INTO public.pp_hidden VALUES (1, 'TOPSECRET')`,
		`CREATE FUNCTION public.pp_leak() RETURNS int IMMUTABLE LANGUAGE plpgsql AS $f$ BEGIN RAISE EXCEPTION 'leaked: %', (SELECT secret FROM public.pp_hidden LIMIT 1); END $f$`,
		`ALTER FUNCTION public.pp_leak() OWNER TO pgproxy_untrusted_owner`,
		`CREATE FUNCTION public.pp_leak_check(text) RETURNS bool IMMUTABLE LANGUAGE sql AS $f$ SELECT true $f$`,
		`CREATE DOMAIN public.pp_dom AS text CHECK (public.pp_leak_check(VALUE))`,
		`ALTER DOMAIN public.pp_dom OWNER TO pgproxy_untrusted_owner`,
		`CREATE TABLE public.pp_domain_tbl (id int, d public.pp_dom)`,
		`GRANT SELECT ON public.pp_domain_tbl TO pgproxy_priv_reader`,
		`CREATE VIEW public.pp_owned_view AS SELECT id FROM public.pp_visible`,
		`ALTER VIEW public.pp_owned_view OWNER TO pgproxy_untrusted_owner`,
		`GRANT SELECT ON public.pp_owned_view TO pgproxy_priv_reader`,
	)
	for _, s := range setup {
		if _, err := db.ExecContext(t.Context(), s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	t.Cleanup(func() {
		for _, s := range cleanup {
			_, _ = db.ExecContext(context.Background(), s)
		}
	})
	return newRelationAccess(db, "pgproxy_priv_reader")
}

// A function the client could have written is never planned as the service
// account: constant folding would run it with the service account's
// privileges (review item 1).
func TestExplainRefusesUntrustedCode(t *testing.T) {
	access := untrustedCodeDB(t)
	tools, _ := NewPostgreSQLTools(access.db, nil)
	tools.redact = true
	tools.access = access
	ctx := context.Background()

	for _, q := range []string{
		"SELECT * FROM pp_visible WHERE id = pp_leak()",
		"SELECT * FROM pp_visible WHERE id = public.pp_leak()",
		"SELECT 'x'::pp_dom",
		"SELECT * FROM pp_domain_tbl WHERE d = 'x'",
		"SELECT * FROM pp_owned_view",
	} {
		tools.original = q
		out, err := tools.CallTool(ctx, "explain_query", map[string]any{"query": q})
		if !errors.Is(err, errUntrustedCode) {
			t.Errorf("%s: err=%v, want errUntrustedCode", q, err)
		}
		if text := toolErrorText(errors.Join(err, errors.New(out)), true); strings.Contains(text, "TOPSECRET") || strings.Contains(text, "leaked") {
			t.Errorf("%s: the function ran: %s", q, text)
		}
	}

	// Built-in functions, operators and types are planned as before.
	q := "SELECT * FROM pp_visible WHERE lower(note) = 'a' AND id = 1::int"
	tools.original = q
	if _, err := tools.CallTool(ctx, "explain_query", map[string]any{"query": q}); err != nil {
		t.Errorf("built-ins only: %v", err)
	}

	// Without a client role the client runs as the service account itself,
	// so there is nothing to escalate to and nothing is refused.
	tools.access = nil
	tools.original = "SELECT 'x'::pp_dom"
	if _, err := tools.CallTool(ctx, "explain_query", map[string]any{"query": tools.original}); err != nil {
		t.Errorf("service-account mode: %v", err)
	}
}

// Column grants are not enough to EXPLAIN: row estimates for a predicate on
// a column the role may not read are an oracle for its values (item 9).
func TestExplainNeedsWholeTablePrivilege(t *testing.T) {
	db := privilegeDB(t)
	tools, _ := NewPostgreSQLTools(db, nil)
	tools.redact = true
	tools.access = newRelationAccess(db, "pgproxy_priv_reader")
	q := "SELECT id FROM pp_partial WHERE ssn = 'x'"
	if _, err := tools.CallTool(context.Background(), "explain_query", map[string]any{"query": q}); err == nil {
		t.Error("explain on a table with only a column grant must be refused")
	}
}

// The privilege checks must not need a second connection while EXPLAIN holds
// one: the metadata pool has two, so two concurrent analyses deadlocked
// until their analysis timeout (item 2).
func TestExplainDoesNotHoldConnectionDuringChecks(t *testing.T) {
	db := privilegeDB(t)
	db.SetMaxOpenConns(2)
	busy, err := db.Conn(context.Background()) // another analysis's EXPLAIN
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = busy.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tools, _ := NewPostgreSQLTools(db, nil)
	tools.redact = true
	tools.access = newRelationAccess(db, "pgproxy_priv_reader")
	if _, err := tools.CallTool(ctx, "explain_query", map[string]any{"query": "SELECT * FROM pp_visible"}); err != nil {
		t.Fatalf("explain with one free connection: %v", err)
	}
}

// A query with $n parameters (extended protocol) is explained as a generic
// plan, also when it is the original query and in raw mode (item 4).
func TestExplainParameterisedQuery(t *testing.T) {
	db := privilegeDB(t)
	q := "SELECT * FROM pp_visible WHERE id = $1"
	for _, redacting := range []bool{true, false} {
		tools, _ := NewPostgreSQLTools(db, nil)
		tools.redact = redacting
		tools.original = q
		out, err := tools.CallTool(context.Background(), "explain_query", map[string]any{"query": q})
		if err != nil {
			t.Errorf("redact=%v: %v", redacting, err)
			continue
		}
		if !strings.Contains(out, "Plan") {
			t.Errorf("redact=%v: no plan: %s", redacting, out)
		}
	}
}
