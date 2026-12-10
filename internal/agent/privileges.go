package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"

	"github.com/jackc/pgx/v5"
	pg_query "github.com/pganalyze/pg_query_go/v6"
)

// The analysis tools read the catalog and run EXPLAIN as the proxy's service
// account. When the client connected as its own database role, the tools only
// describe relations and columns that role may SELECT, so the LLM (and the
// verdict text sent back to the client) never carries information about
// objects the client could not read itself. Privileges are checked with
// has_any_column_privilege / has_column_privilege for the client's role, which
// needs no membership grant to the service account.

type clientRoleKey struct{}

// WithClientRole marks ctx with the database role the client's query will run
// as. An empty role means the client runs as the service account itself (JWT
// mode without per-user roles), and no filtering is needed.
func WithClientRole(ctx context.Context, role string) context.Context {
	if role == "" {
		return ctx
	}
	return context.WithValue(ctx, clientRoleKey{}, role)
}

// ClientRole returns the role set by WithClientRole, or "".
func ClientRole(ctx context.Context) string {
	r, ok := ctx.Value(clientRoleKey{}).(string)
	if !ok {
		return ""
	}
	return r
}

// relationAccess answers, for one role, which relations and columns it may
// SELECT. Answers are kept for the life of one analysis. Any error denies.
type relationAccess struct {
	db   *sql.DB
	role string

	mu         sync.Mutex
	tables     map[string]bool // regclass text -> some column visible
	fullTables map[string]bool // regclass text -> whole table readable
	columns    map[string]bool // regclass text + "\x00" + column -> visible
}

func newRelationAccess(db *sql.DB, role string) *relationAccess {
	return &relationAccess{db: db, role: role, tables: map[string]bool{}, fullTables: map[string]bool{}, columns: map[string]bool{}}
}

// relName renders schema and name as regclass text.
func relName(schema, name string) string {
	if schema == "" {
		return pgx.Identifier{name}.Sanitize()
	}
	return pgx.Identifier{schema, name}.Sanitize()
}

// keyRelName turns a tool's "schema.table" cache key into regclass text.
func keyRelName(key string) string {
	if i := strings.IndexByte(key, '.'); i >= 0 {
		return relName(key[:i], key[i+1:])
	}
	return relName("public", key)
}

const tableAccessSQL = `SELECT r, c IS NOT NULL AND has_any_column_privilege($1::name, c, 'SELECT')
FROM unnest($2::text[]) AS r, LATERAL (SELECT to_regclass(r) AS c) AS x`

// tableReadSQL is tableAccessSQL for the whole relation: SELECT on the table,
// not on some of its columns.
const tableReadSQL = `SELECT r, c IS NOT NULL AND has_table_privilege($1::name, c, 'SELECT')
FROM unnest($2::text[]) AS r, LATERAL (SELECT to_regclass(r) AS c) AS x`

// tablesVisible reports which relations (regclass text) the role may read
// at least one column of. A relation that does not resolve is not visible.
func (a *relationAccess) tablesVisible(ctx context.Context, rels []string) (map[string]bool, error) {
	return a.checkTables(ctx, rels, tableAccessSQL, a.tables)
}

// tablesReadable reports which relations the role may read in full. EXPLAIN
// needs this: its row estimates for a predicate on a column are an oracle for
// that column's values, which a role with SELECT on other columns only could
// not otherwise query.
func (a *relationAccess) tablesReadable(ctx context.Context, rels []string) (map[string]bool, error) {
	return a.checkTables(ctx, rels, tableReadSQL, a.fullTables)
}

func (a *relationAccess) checkTables(ctx context.Context, rels []string, query string, known map[string]bool) (map[string]bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	var missing []string
	for _, r := range rels {
		if _, ok := known[r]; !ok {
			missing = append(missing, r)
		}
	}
	if len(missing) > 0 {
		if a.db == nil {
			return nil, fmt.Errorf("no database connection available")
		}
		rows, err := a.db.QueryContext(ctx, query, a.role, missing)
		if err != nil {
			return nil, fmt.Errorf("privilege check failed: %w", err)
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var r string
			var ok bool
			if err := rows.Scan(&r, &ok); err != nil {
				return nil, fmt.Errorf("privilege check failed: %w", err)
			}
			known[r] = ok
		}
		if err := rows.Err(); err != nil {
			return nil, fmt.Errorf("privilege check failed: %w", err)
		}
	}
	out := make(map[string]bool, len(rels))
	for _, r := range rels {
		out[r] = known[r]
	}
	return out, nil
}

func (a *relationAccess) tableVisible(ctx context.Context, rel string) bool {
	v, err := a.tablesVisible(ctx, []string{rel})
	return err == nil && v[rel]
}

const columnAccessSQL = `SELECT col, CASE WHEN EXISTS (
    SELECT 1 FROM pg_attribute WHERE attrelid = x.c AND attname = col AND attnum > 0 AND NOT attisdropped)
  THEN has_column_privilege($1::name, x.c, col, 'SELECT') ELSE false END
FROM (SELECT to_regclass($2) AS c) AS x, unnest($3::text[]) AS col`

// columnsVisible reports which columns of rel the role may read.
func (a *relationAccess) columnsVisible(ctx context.Context, rel string, cols []string) (map[string]bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	var missing []string
	for _, c := range cols {
		if _, ok := a.columns[rel+"\x00"+c]; !ok {
			missing = append(missing, c)
		}
	}
	if len(missing) > 0 {
		if a.db == nil {
			return nil, fmt.Errorf("no database connection available")
		}
		rows, err := a.db.QueryContext(ctx, columnAccessSQL, a.role, rel, missing)
		if err != nil {
			return nil, fmt.Errorf("privilege check failed: %w", err)
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var c string
			var ok sql.NullBool
			if err := rows.Scan(&c, &ok); err != nil {
				return nil, fmt.Errorf("privilege check failed: %w", err)
			}
			a.columns[rel+"\x00"+c] = ok.Valid && ok.Bool
		}
		if err := rows.Err(); err != nil {
			return nil, fmt.Errorf("privilege check failed: %w", err)
		}
	}
	out := make(map[string]bool, len(cols))
	for _, c := range cols {
		out[c] = a.columns[rel+"\x00"+c]
	}
	return out, nil
}

// relRef is a relation a statement reads, as written in it.
type relRef struct {
	catalog, schema, name string
	// cteShadowed: unqualified and matching a CTE of the statement, so it
	// may name the CTE rather than a relation.
	cteShadowed bool
}

// text renders the reference as regclass text.
func (r relRef) text() string {
	if r.catalog != "" {
		return pgx.Identifier{r.catalog, r.schema, r.name}.Sanitize()
	}
	return relName(r.schema, r.name)
}

// queryRelationRefs lists the distinct relations a statement reads.
func queryRelationRefs(query string) ([]relRef, error) {
	tree, err := pg_query.ParseToJSON(query)
	if err != nil {
		return nil, err
	}
	var root any
	if err := json.Unmarshal([]byte(tree), &root); err != nil {
		return nil, err
	}
	ctes := map[string]bool{}
	var found []relRef
	var walk func(v any)
	walk = func(v any) {
		switch n := v.(type) {
		case map[string]any:
			for k, child := range n {
				switch k {
				case "CommonTableExpr":
					if m, ok := child.(map[string]any); ok {
						if name, ok := m["ctename"].(string); ok {
							ctes[name] = true
						}
					}
				case "RangeVar":
					if m, ok := child.(map[string]any); ok {
						cat := stringArg(m, "catalogname")
						schema := stringArg(m, "schemaname")
						name := stringArg(m, "relname")
						found = append(found, relRef{catalog: cat, schema: schema, name: name})
					}
				}
				walk(child)
			}
		case []any:
			for _, child := range n {
				walk(child)
			}
		}
	}
	walk(root)
	seen := map[string]bool{}
	var out []relRef
	for _, f := range found {
		r := f.text()
		if seen[r] {
			continue
		}
		seen[r] = true
		f.cteShadowed = f.schema == "" && f.catalog == "" && ctes[f.name]
		out = append(out, f)
	}
	return out, nil
}

// queryRelations lists the relations a statement reads, as regclass text,
// resolved the way EXPLAIN will resolve them on the service account's
// session. Unqualified names that match a CTE of the statement are returned
// separately: they are checked only if they also resolve to a real relation.
func queryRelations(query string) (rels, cteShadowed []string, err error) {
	refs, err := queryRelationRefs(query)
	if err != nil {
		return nil, nil, err
	}
	for _, r := range refs {
		if r.cteShadowed {
			cteShadowed = append(cteShadowed, r.text())
		} else {
			rels = append(rels, r.text())
		}
	}
	return rels, cteShadowed, nil
}

// errNotVisible is returned by a tool when the client's role may not read an
// object. It reads the same as "not found", so it is not an existence oracle.
func errNotVisible(what string) error {
	return fmt.Errorf("not found: %s", what)
}

// queryVisible reports whether the role may read every relation the
// statement reads, in full (see tablesReadable). A name shadowed by a CTE
// counts only if it is a real relation.
func (a *relationAccess) queryVisible(ctx context.Context, query string) error {
	rels, shadowed, err := queryRelations(query)
	if err != nil {
		return err
	}
	all := append(append([]string{}, rels...), shadowed...)
	if len(all) == 0 {
		return nil
	}
	vis, err := a.tablesReadable(ctx, all)
	if err != nil {
		return err
	}
	for _, r := range rels {
		if !vis[r] {
			return errNotVisible(r)
		}
	}
	if len(shadowed) > 0 {
		var exists []string
		for _, r := range shadowed {
			if !vis[r] {
				exists = append(exists, r)
			}
		}
		if len(exists) > 0 {
			// Not visible: either no such relation (the CTE is meant) or
			// a relation the role may not read. Tell them apart.
			ok, err := a.unresolved(ctx, exists)
			if err != nil {
				return err
			}
			for _, r := range exists {
				if !ok[r] {
					return errNotVisible(r)
				}
			}
		}
	}
	return nil
}

// unresolved reports which names do not resolve to any relation.
func (a *relationAccess) unresolved(ctx context.Context, rels []string) (map[string]bool, error) {
	if a.db == nil {
		return nil, fmt.Errorf("no database connection available")
	}
	rows, err := a.db.QueryContext(ctx, `SELECT r, to_regclass(r) IS NULL FROM unnest($1::text[]) AS r`, rels)
	if err != nil {
		return nil, fmt.Errorf("privilege check failed: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]bool{}
	for rows.Next() {
		var r string
		var none bool
		if err := rows.Scan(&r, &none); err != nil {
			return nil, fmt.Errorf("privilege check failed: %w", err)
		}
		out[r] = none
	}
	return out, rows.Err()
}

// Plan-time code. EXPLAIN without ANALYZE does not run the query, but the
// planner does run code: it folds calls to immutable functions with constant
// arguments, calls type input functions for literals, and inlines views. That
// code runs as the service account, so a function the client wrote could read
// what the client may not (and put it in an error or the plan). Running
// EXPLAIN as the client's role would need the service account to be a member
// of every client role, which password mode does not guarantee. Instead a
// statement is explained only when every function, operator and type it
// names, every view it reads and every column type of the relations it reads
// is owned by a superuser or the service account itself, or belongs to an
// extension. Names are matched in every schema, so the check errs on the side
// of refusing; a refused EXPLAIN only means the LLM decides without a plan.

// codeRefs are the names of code-bearing objects a statement uses.
type codeRefs struct {
	funcs, ops, types []string
}

// lastName returns the sval of the last String node in a name list, as the
// parse tree renders funcname, operator name and type names.
func lastName(list any) string {
	items, ok := list.([]any)
	if !ok || len(items) == 0 {
		return ""
	}
	m, ok := items[len(items)-1].(map[string]any)
	if !ok {
		return ""
	}
	s, ok := m["String"].(map[string]any)
	if !ok {
		return ""
	}
	return stringArg(s, "sval")
}

// queryCodeRefs lists the functions, operators and types a statement names.
func queryCodeRefs(query string) (codeRefs, error) {
	tree, err := pg_query.ParseToJSON(query)
	if err != nil {
		return codeRefs{}, err
	}
	var root any
	if err := json.Unmarshal([]byte(tree), &root); err != nil {
		return codeRefs{}, err
	}
	seen := map[string]bool{}
	var out codeRefs
	add := func(dst *[]string, kind, name string) {
		if name == "" || seen[kind+"\x00"+name] {
			return
		}
		seen[kind+"\x00"+name] = true
		*dst = append(*dst, name)
	}
	var walk func(v any)
	walk = func(v any) {
		switch n := v.(type) {
		case map[string]any:
			for k, child := range n {
				if m, ok := child.(map[string]any); ok {
					switch k {
					case "FuncCall":
						add(&out.funcs, "f", lastName(m["funcname"]))
					case "A_Expr":
						add(&out.ops, "o", lastName(m["name"]))
					case "TypeName", "typeName":
						add(&out.types, "t", lastName(m["names"]))
					}
				}
				walk(child)
			}
		case []any:
			for _, child := range n {
				walk(child)
			}
		}
	}
	walk(root)
	return out, nil
}

// untrustedCodeSQL returns the first object a statement uses whose code is
// not trusted (see above), or no row. $1 functions, $2 operators, $3 types,
// $4 relations as regclass text. Types matter when they carry code of their
// own: a domain's CHECK constraints and a range type's support functions
// (and arrays of either). Enum and composite types use built-in input
// functions whoever owns them.
const untrustedCodeSQL = `WITH trusted AS (
  SELECT oid FROM pg_roles WHERE rolsuper OR rolname = current_user
), ext AS (
  SELECT classid, objid FROM pg_depend WHERE deptype = 'e'
), bad_type AS (
  SELECT t.oid, t.typname FROM pg_type t
  WHERE t.typtype IN ('d', 'r') AND t.typowner NOT IN (SELECT oid FROM trusted)
    AND t.oid NOT IN (SELECT objid FROM ext WHERE classid = 'pg_type'::regclass)
  UNION ALL
  SELECT a.oid, a.typname FROM pg_type a JOIN pg_type t ON t.oid = a.typelem AND a.typcategory = 'A'
  WHERE t.typtype IN ('d', 'r') AND t.typowner NOT IN (SELECT oid FROM trusted)
    AND t.oid NOT IN (SELECT objid FROM ext WHERE classid = 'pg_type'::regclass)
), rels AS (
  SELECT to_regclass(r) AS c FROM unnest($4::text[]) AS r
)
SELECT kind, name FROM (
  SELECT 'function' AS kind, p.proname::text AS name FROM pg_proc p
  WHERE p.proname = ANY($1::text[]) AND p.proowner NOT IN (SELECT oid FROM trusted)
    AND p.oid NOT IN (SELECT objid FROM ext WHERE classid = 'pg_proc'::regclass)
  UNION ALL
  SELECT 'operator', o.oprname::text FROM pg_operator o JOIN pg_proc p ON p.oid = o.oprcode
  WHERE o.oprname = ANY($2::text[]) AND p.proowner NOT IN (SELECT oid FROM trusted)
    AND p.oid NOT IN (SELECT objid FROM ext WHERE classid = 'pg_proc'::regclass)
  UNION ALL
  SELECT 'type', typname::text FROM bad_type WHERE typname = ANY($3::text[])
  UNION ALL
  SELECT 'view', c.relname::text FROM rels JOIN pg_class c ON c.oid = rels.c
  WHERE c.relkind = 'v' AND c.relowner NOT IN (SELECT oid FROM trusted)
  UNION ALL
  SELECT 'type', b.typname::text FROM rels
  JOIN pg_attribute a ON a.attrelid = rels.c AND a.attnum > 0 AND NOT a.attisdropped
  JOIN bad_type b ON b.oid = a.atttypid
) AS x LIMIT 1`

// errUntrustedCode is returned when a statement uses code the proxy will not
// run as the service account.
var errUntrustedCode = errors.New("refused: the query uses a function, operator, type or view not owned by a trusted role, which EXPLAIN would run as the proxy's service account")

// codeTrusted reports, as an error, whether EXPLAIN may plan the statement
// as the service account: see untrustedCodeSQL.
func (a *relationAccess) codeTrusted(ctx context.Context, query string) error {
	refs, err := queryCodeRefs(query)
	if err != nil {
		return err
	}
	rels, shadowed, err := queryRelations(query)
	if err != nil {
		return err
	}
	rels = append(rels, shadowed...)
	if a.db == nil {
		return fmt.Errorf("no database connection available")
	}
	var kind, name string
	err = a.db.QueryRowContext(ctx, untrustedCodeSQL,
		nonNil(refs.funcs), nonNil(refs.ops), nonNil(refs.types), nonNil(rels)).Scan(&kind, &name)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil
	case err != nil:
		return fmt.Errorf("privilege check failed: %w", err)
	default:
		slog.Info("explain refused: statement uses untrusted code", "kind", kind, "name", name)
		return errUntrustedCode
	}
}

// nonNil turns a nil slice into an empty one, so it binds as '{}' rather
// than NULL.
func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
