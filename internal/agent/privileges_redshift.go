package agent

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"sync"

	"github.com/jackc/pgx/v5"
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
		return err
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
