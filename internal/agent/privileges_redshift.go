package agent

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	pg_query "github.com/pganalyze/pg_query_go/v6"

	"pgproxy/internal/metadata"
)

// redshiftAccess is relationAccess for Redshift: the tools read the metadata
// cache and run EXPLAIN as the service account, and describe only tables and
// columns the client's user may SELECT. It asks has_table_privilege and
// has_column_privilege, which Redshift has; it has no to_regclass or
// has_any_column_privilege. Answers are kept for one analysis; any error
// denies.
type redshiftAccess struct {
	role string
	// ask runs a single-boolean query. Values are written into the SQL as
	// literals (see rsLiteral): Redshift's leader-node privilege functions
	// are called without bind parameters.
	ask func(ctx context.Context, query string) (bool, error)

	mu        sync.Mutex
	tablePriv map[string]bool // relation text -> table-level SELECT
	colPriv   map[string]bool // relation text + "\x00" + column -> column SELECT
}

func newRedshiftAccess(db *sql.DB, role string) *redshiftAccess {
	return &redshiftAccess{
		role: role,
		ask: func(ctx context.Context, q string) (bool, error) {
			if db == nil {
				return false, fmt.Errorf("no database connection available")
			}
			var ok sql.NullBool
			if err := db.QueryRowContext(ctx, q).Scan(&ok); err != nil {
				return false, err
			}
			return ok.Valid && ok.Bool, nil
		},
		tablePriv: map[string]bool{},
		colPriv:   map[string]bool{},
	}
}

// rsLiteral quotes s as a string literal. A value with a backslash or NUL is
// refused rather than escaped, since Redshift's handling of backslashes in
// literals differs from PostgreSQL's.
func rsLiteral(s string) (string, bool) {
	if strings.ContainsAny(s, "\\\x00") {
		return "", false
	}
	return "'" + strings.ReplaceAll(s, "'", "''") + "'", true
}

// tableLevel reports whether the role has SELECT on the whole relation
// (rel is relation text: quoted, optionally schema-qualified).
func (a *redshiftAccess) tableLevel(ctx context.Context, rel string) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if v, ok := a.tablePriv[rel]; ok {
		return v, nil
	}
	role, ok1 := rsLiteral(a.role)
	relLit, ok2 := rsLiteral(rel)
	if !ok1 || !ok2 {
		a.tablePriv[rel] = false
		return false, nil
	}
	v, err := a.ask(ctx, "SELECT has_table_privilege("+role+", "+relLit+", 'SELECT')")
	if err != nil {
		return false, fmt.Errorf("privilege check failed: %w", err)
	}
	a.tablePriv[rel] = v
	return v, nil
}

// columnLevel reports whether the role has SELECT on one column.
func (a *redshiftAccess) columnLevel(ctx context.Context, rel, col string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	key := rel + "\x00" + col
	if v, ok := a.colPriv[key]; ok {
		return v
	}
	role, ok1 := rsLiteral(a.role)
	relLit, ok2 := rsLiteral(rel)
	colLit, ok3 := rsLiteral(col)
	v := false
	if ok1 && ok2 && ok3 {
		var err error
		v, err = a.ask(ctx, "SELECT has_column_privilege("+role+", "+relLit+", "+colLit+", 'SELECT')")
		if err != nil {
			v = false
		}
	}
	a.colPriv[key] = v
	return v
}

func rsRel(schema, table string) string { return pgx.Identifier{schema, table}.Sanitize() }

// columnVisible: table-level SELECT, or SELECT on the column.
func (a *redshiftAccess) columnVisible(ctx context.Context, schema, table, col string) bool {
	rel := rsRel(schema, table)
	if all, err := a.tableLevel(ctx, rel); err != nil {
		return false
	} else if all {
		return true
	}
	return a.columnLevel(ctx, rel, col)
}

// tableVisible: table-level SELECT, or SELECT on any of its columns.
func (a *redshiftAccess) tableVisible(ctx context.Context, tbl *metadata.RedshiftTable) bool {
	if tbl == nil {
		return false
	}
	rel := rsRel(tbl.Schema, tbl.Name)
	all, err := a.tableLevel(ctx, rel)
	if err != nil {
		return false
	}
	if all {
		return true
	}
	for _, c := range tbl.Columns {
		if a.columnLevel(ctx, rel, c.Name) {
			return true
		}
	}
	return false
}

// queryVisible reports whether every relation the statement reads may be
// read by the role (table-level SELECT; for a cached table, SELECT on any
// column). A name that may be a CTE counts only if it is a relation:
// has_table_privilege fails for a name that does not exist.
func (a *redshiftAccess) queryVisible(ctx context.Context, query string, cache *metadata.RedshiftCache) error {
	refs, err := queryRelationRefs(withoutTop(query))
	if err != nil {
		// Redshift syntax PostgreSQL's grammar rejects: check every name
		// in the query that is a relation instead.
		return a.scannedNamesVisible(ctx, query, cache)
	}
	for _, r := range refs {
		rel := r.text()
		all, err := a.tableLevel(ctx, rel)
		if err != nil {
			if r.cteShadowed {
				continue // no such relation: the name is the CTE
			}
			return err
		}
		if all {
			continue
		}
		if r.catalog == "" && cache != nil {
			schema := r.schema
			if schema == "" {
				schema = "public"
			}
			if tbl := cache.GetTable(schema + "." + r.name); tbl != nil && a.tableVisible(ctx, tbl) {
				continue
			}
		}
		return errNotVisible(rel)
	}
	return nil
}

// withoutTop removes Redshift's SELECT TOP n, which PostgreSQL's parser
// rejects, so that the relations a query reads can still be found. The
// result is only parsed for its relations, never run. Other syntax
// PostgreSQL cannot parse still fails, and the check denies.
func withoutTop(query string) string {
	scan, err := pg_query.Scan(query)
	if err != nil {
		return query
	}
	toks := scan.GetTokens()
	var cuts [][2]int32
	for i := 0; i+2 < len(toks); i++ {
		if toks[i].GetToken() != pg_query.Token_SELECT {
			continue
		}
		j := i + 1
		if t := toks[j].GetToken(); (t == pg_query.Token_DISTINCT || t == pg_query.Token_ALL) && j+2 < len(toks) {
			j++
		}
		top, n := toks[j], toks[j+1]
		if top.GetToken() == pg_query.Token_IDENT && strings.EqualFold(query[top.GetStart():top.GetEnd()], "top") &&
			n.GetToken() == pg_query.Token_ICONST {
			cuts = append(cuts, [2]int32{top.GetStart(), n.GetEnd()})
		}
	}
	for k := len(cuts) - 1; k >= 0; k-- {
		query = query[:cuts[k][0]] + query[cuts[k][1]:]
	}
	return query
}

// maxScannedNames bounds the names scannedNamesVisible checks, one
// privilege query each. A query with more is denied.
const maxScannedNames = 100

// scannedNamesVisible is queryVisible for a query PostgreSQL's parser
// cannot read. It cannot tell relations from columns, aliases or keywords,
// so it checks every name: each dotted name in the query, other than a
// type name, that Redshift resolves to a relation must be readable.
// Function names are checked too, since "INSERT INTO t (a)" reads like a
// call of t. That is a superset of the relations the query reads, so it
// can deny a readable query (a column named like a hidden table), never
// pass an unreadable one. A name Redshift reports as no relation (42P01,
// or 3F000 for no schema) is skipped; any other error denies, as does a
// three-part name (another database) or a query with too many names.
func (a *redshiftAccess) scannedNamesVisible(ctx context.Context, query string, cache *metadata.RedshiftCache) error {
	names, err := scannedNames(query)
	if err != nil {
		return err
	}
	if len(names) > maxScannedNames {
		return fmt.Errorf("query has too many names to check (%d)", len(names))
	}
	for _, n := range names {
		if n.parts > 2 {
			return errNotVisible(n.text)
		}
		all, err := a.tableLevel(ctx, n.text)
		if err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && (pgErr.Code == "42P01" || pgErr.Code == "3F000") {
				continue // not a relation
			}
			return err
		}
		if all {
			continue
		}
		if cache != nil {
			if tbl := cache.GetTable(n.cacheKey()); tbl != nil && a.tableVisible(ctx, tbl) {
				continue
			}
		}
		return errNotVisible(n.text)
	}
	return nil
}

// scannedName is a dotted name as written in the query.
type scannedName struct {
	text  string   // as written: quoted parts keep their quotes
	part  []string // parts, unquoted parts lowercased
	parts int
}

// cacheKey is the metadata cache key for an unquoted or quoted name
// (schema.table, public when unqualified).
func (n scannedName) cacheKey() string {
	if n.parts == 1 {
		return "public." + n.part[0]
	}
	return n.part[0] + "." + n.part[1]
}

// scannedNames lists the distinct dotted names in query, in order, leaving
// out type names (after ::). Function names stay in: a name followed by a
// parenthesis can be a relation (INSERT INTO t (a)).
func scannedNames(query string) ([]scannedName, error) {
	scan, err := pg_query.Scan(query)
	if err != nil {
		return nil, fmt.Errorf("query does not scan: %w", err)
	}
	toks := scan.GetTokens()
	isName := func(t *pg_query.ScanToken) bool {
		return t.GetToken() == pg_query.Token_IDENT ||
			(t.GetKeywordKind() != pg_query.KeywordKind_NO_KEYWORD && t.GetKeywordKind() != pg_query.KeywordKind_RESERVED_KEYWORD)
	}
	text := func(t *pg_query.ScanToken) string { return query[t.GetStart():t.GetEnd()] }
	seen := map[string]bool{}
	var out []scannedName
	for i := 0; i < len(toks); i++ {
		if !isName(toks[i]) {
			continue
		}
		afterCast := i > 0 && toks[i-1].GetToken() == pg_query.Token_TYPECAST
		start := i
		for i+2 < len(toks) && toks[i+1].GetToken() == pg_query.Token_ASCII_46 && isName(toks[i+2]) {
			i += 2
		}
		if afterCast {
			continue
		}
		var n scannedName
		var b strings.Builder
		for j := start; j <= i; j += 2 {
			if j > start {
				b.WriteByte('.')
			}
			raw := text(toks[j])
			b.WriteString(raw)
			if strings.HasPrefix(raw, `"`) {
				raw = strings.ReplaceAll(strings.Trim(raw, `"`), `""`, `"`)
			} else {
				raw = strings.ToLower(raw)
			}
			n.part = append(n.part, raw)
		}
		n.text, n.parts = b.String(), len(n.part)
		if !seen[n.text] {
			seen[n.text] = true
			out = append(out, n)
		}
	}
	return out, nil
}

// maxCodeNames bounds the names codeTrusted puts in one catalog query. A
// query with more is refused.
const maxCodeNames = 200

// codeTrusted is the Redshift counterpart of relationAccess.codeTrusted:
// EXPLAIN may inline or fold a user-defined function (or one a view calls)
// at plan time, as the proxy's service account. A statement naming a
// function or view owned by anyone other than a superuser or the service
// account itself is refused. Redshift has no user-defined operators,
// domains or range types. Names are matched without their schema, and for a
// query PostgreSQL's grammar cannot parse every scanned name counts as both
// a function and a relation name, so the check can refuse a safe query,
// never pass an unsafe one.
func (a *redshiftAccess) codeTrusted(ctx context.Context, query string) error {
	var funcs, rels []string
	if refs, err := queryCodeRefs(withoutTop(query)); err == nil {
		funcs = refs.funcs
		refs, err := queryRelationRefs(withoutTop(query))
		if err != nil {
			return err
		}
		for _, r := range refs {
			rels = append(rels, r.name)
		}
	} else {
		names, err := scannedNames(query)
		if err != nil {
			return err
		}
		for _, n := range names {
			last := n.part[len(n.part)-1]
			funcs = append(funcs, last)
			rels = append(rels, last)
		}
	}
	if len(funcs)+len(rels) == 0 {
		return nil
	}
	if len(funcs)+len(rels) > maxCodeNames {
		return fmt.Errorf("query has too many names to check (%d)", len(funcs)+len(rels))
	}
	list := func(names []string) (string, bool) {
		if len(names) == 0 {
			return "NULL", true
		}
		quoted := make([]string, 0, len(names))
		for _, n := range names {
			lit, ok := rsLiteral(n)
			if !ok {
				return "", false
			}
			quoted = append(quoted, lit)
		}
		return strings.Join(quoted, ","), true
	}
	fl, ok1 := list(funcs)
	rl, ok2 := list(rels)
	if !ok1 || !ok2 {
		return errUntrustedCode
	}
	q := fmt.Sprintf(redshiftUntrustedCodeSQL, fl, rl)
	untrusted, err := a.ask(ctx, q)
	if err != nil {
		return fmt.Errorf("privilege check failed: %w", err)
	}
	if untrusted {
		slog.Info("explain refused: statement uses untrusted code (redshift)")
		return errUntrustedCode
	}
	return nil
}

// redshiftUntrustedCodeSQL reports whether any function (first list) or
// view (second list) is owned by a user that is neither a superuser nor the
// service account. An owner missing from pg_user counts as untrusted.
const redshiftUntrustedCodeSQL = `SELECT EXISTS (
  SELECT 1 FROM pg_proc p LEFT JOIN pg_user u ON u.usesysid = p.proowner
  WHERE p.proname IN (%s) AND NOT COALESCE(u.usesuper, false) AND COALESCE(u.usename, '') <> current_user
) OR EXISTS (
  SELECT 1 FROM pg_class c LEFT JOIN pg_user u ON u.usesysid = c.relowner
  WHERE c.relkind = 'v' AND c.relname IN (%s) AND NOT COALESCE(u.usesuper, false) AND COALESCE(u.usename, '') <> current_user
)`
