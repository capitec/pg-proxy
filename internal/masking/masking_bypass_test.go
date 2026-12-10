package masking

import (
	"strings"
	"testing"

	pg_query "github.com/pganalyze/pg_query_go/v6"
)

// bypassTestMetadata: users.ssn is masked with last_n_chars (RIGHT(..., 4)).
func bypassTestMetadata() *MaskingMetadata {
	return &MaskingMetadata{
		KnownTables: map[string]*TableMaskingInfo{
			"public.users": {
				Schema:     "public",
				Name:       "users",
				AllColumns: []string{"id", "name", "email", "ssn"},
				Columns: map[string]*ColumnMaskingInfo{
					"id":    {Name: "id", Sensitive: false},
					"name":  {Name: "name", Sensitive: true, MaskType: MaskFull},
					"email": {Name: "email", Sensitive: true, MaskType: MaskEmail},
					"ssn":   {Name: "ssn", Sensitive: true, MaskType: MaskLastNChars, Params: map[string]any{"n": 4}},
				},
			},
			"public.orders": {
				Schema:     "public",
				Name:       "orders",
				AllColumns: []string{"id", "user_id", "total"},
				Columns: map[string]*ColumnMaskingInfo{
					"id":      {Name: "id", Sensitive: false},
					"user_id": {Name: "user_id", Sensitive: false},
					"total":   {Name: "total", Sensitive: false},
				},
			},
		},
		UnknownTableBehavior: "llm_inference",
	}
}

// exposedRefs returns the column references in sql that match and that can
// reach the result from a SELECT that reads the base table users (directly,
// or through an enclosing SELECT for correlated references). References to
// CTEs and subqueries are not counted: those SELECTs are checked themselves.
// WHERE/HAVING/JOIN ON/ORDER BY/GROUP BY, IS NULL tests and the argument of
// right() (the last_n_chars mask) are skipped.
func exposedRefs(t *testing.T, sql string, match func(fields []string, star bool) bool) []string {
	t.Helper()
	parsed, err := pg_query.Parse(sql)
	if err != nil {
		t.Fatalf("query does not parse: %v\n%s", err, sql)
	}
	var found []string

	var walkSel func(s *pg_query.SelectStmt, parentReads bool, ctes map[string]bool)

	walkExpr := func(n *pg_query.Node, reads bool, ctes map[string]bool) {
		var visit func(n *pg_query.Node) bool
		visit = func(n *pg_query.Node) bool {
			switch v := n.Node.(type) {
			case *pg_query.Node_ColumnRef:
				var fields []string
				star := false
				for _, f := range v.ColumnRef.Fields {
					if s := f.GetString_(); s != nil {
						fields = append(fields, s.Sval)
					}
					if f.GetAStar() != nil {
						star = true
					}
				}
				if reads && match(fields, star) {
					found = append(found, strings.Join(fields, "."))
				}
				return false
			case *pg_query.Node_FuncCall:
				if name, _ := funcName(v.FuncCall); name == "right" {
					return false
				}
			case *pg_query.Node_NullTest:
				return false
			case *pg_query.Node_SubLink:
				if v.SubLink.Testexpr != nil {
					walkNode(v.SubLink.Testexpr, visit)
				}
				walkSel(v.SubLink.Subselect.GetSelectStmt(), reads, ctes)
				return false
			}
			return true
		}
		walkNode(n, visit)
	}

	var fromReads func(n *pg_query.Node, ctes map[string]bool) bool
	fromReads = func(n *pg_query.Node, ctes map[string]bool) bool {
		switch v := n.Node.(type) {
		case *pg_query.Node_RangeVar:
			return v.RangeVar.Relname == "users" && (v.RangeVar.Schemaname != "" || !ctes["users"])
		case *pg_query.Node_JoinExpr:
			return fromReads(v.JoinExpr.Larg, ctes) || fromReads(v.JoinExpr.Rarg, ctes)
		}
		return false
	}

	var walkFrom func(n *pg_query.Node, reads bool, ctes map[string]bool)
	walkFrom = func(n *pg_query.Node, reads bool, ctes map[string]bool) {
		switch v := n.Node.(type) {
		case *pg_query.Node_RangeSubselect:
			walkSel(v.RangeSubselect.Subquery.GetSelectStmt(), reads, ctes)
		case *pg_query.Node_JoinExpr:
			walkFrom(v.JoinExpr.Larg, reads, ctes)
			walkFrom(v.JoinExpr.Rarg, reads, ctes)
		case *pg_query.Node_RangeFunction:
			walkExpr(n, reads, ctes)
		}
	}

	walkSel = func(s *pg_query.SelectStmt, parentReads bool, ctes map[string]bool) {
		if s == nil {
			return
		}
		scope := make(map[string]bool, len(ctes))
		for k, v := range ctes {
			scope[k] = v
		}
		if s.WithClause != nil {
			for _, c := range s.WithClause.Ctes {
				cte := c.GetCommonTableExpr()
				walkSel(cte.Ctequery.GetSelectStmt(), parentReads, scope)
				scope[cte.Ctename] = true
			}
		}
		if s.Op != pg_query.SetOperation_SETOP_NONE {
			walkSel(s.Larg, parentReads, scope)
			walkSel(s.Rarg, parentReads, scope)
			return
		}
		reads := parentReads
		for _, f := range s.FromClause {
			reads = reads || fromReads(f, scope)
		}
		for _, f := range s.FromClause {
			walkFrom(f, reads, scope)
		}
		for _, x := range s.TargetList {
			walkExpr(x, reads, scope)
		}
		for _, x := range s.ValuesLists {
			walkExpr(x, reads, scope)
		}
	}

	for _, raw := range parsed.Stmts {
		walkNode(raw.Stmt, func(n *pg_query.Node) bool {
			if sel := n.GetSelectStmt(); sel != nil {
				walkSel(sel, false, map[string]bool{})
				return false
			}
			return true
		})
	}
	return found
}

func isSSN(fields []string, star bool) bool {
	return !star && len(fields) > 0 && fields[len(fields)-1] == "ssn"
}

func isUsersWholeRow(fields []string, star bool) bool {
	if len(fields) == 0 {
		return star // bare * in an output position
	}
	last := fields[len(fields)-1]
	if star {
		return last == "u" || last == "users"
	}
	return len(fields) == 1 && (last == "u" || last == "users")
}

func targetNames(t *testing.T, sql string) []string {
	t.Helper()
	parsed, err := pg_query.Parse(sql)
	if err != nil {
		t.Fatalf("query does not parse: %v", err)
	}
	sel := parsed.Stmts[len(parsed.Stmts)-1].Stmt.GetSelectStmt()
	for sel != nil && sel.Op != pg_query.SetOperation_SETOP_NONE {
		sel = sel.Larg
	}
	var names []string
	if sel == nil {
		return names
	}
	for _, tn := range sel.TargetList {
		rt := tn.GetResTarget()
		name := rt.Name
		if name == "" {
			name = figureColname(rt.Val)
		}
		names = append(names, name)
	}
	return names
}

// Each query returned a raw sensitive value before these fixes. After
// rewriting, no raw ssn (or whole users row) may reach the result.
func TestASTRewriter_Bypasses(t *testing.T) {
	rewriter := NewASTRewriter(bypassTestMetadata())

	tests := []struct {
		name     string
		query    string
		wantName string // expected output name of the first target, if set
	}{
		// Expressions over a sensitive column.
		{"upper", "SELECT upper(ssn) FROM users", "upper"},
		{"concat operator", "SELECT ssn || '' FROM users", "?column?"},
		{"text cast", "SELECT ssn::text FROM users", "ssn"},
		{"coalesce", "SELECT coalesce(ssn, '') FROM users", "coalesce"},
		{"string_agg", "SELECT string_agg(ssn, ',') FROM users", "string_agg"},
		{"case", "SELECT CASE WHEN true THEN ssn END FROM users", "case"},
		{"case alias kept", "SELECT CASE WHEN id > 0 THEN ssn ELSE 'x' END AS s FROM users", "s"},
		{"scalar subquery", "SELECT (SELECT ssn FROM users LIMIT 1)", "ssn"},
		{"correlated subquery", "SELECT (SELECT u.ssn) FROM users u", "ssn"},
		{"reverse", "SELECT reverse(ssn) FROM users", "reverse"},
		{"substr", "SELECT substr(ssn, 1, 5) FROM users", "substr"},
		{"window lag", "SELECT lag(ssn) OVER (ORDER BY id) FROM users", "lag"},
		{"array constructor", "SELECT ARRAY[ssn] FROM users", "array"},
		{"array sublink", "SELECT ARRAY(SELECT ssn FROM users)", "array"},

		// Aggregates that return a stored value.
		{"max", "SELECT max(ssn) FROM users", "max"},
		{"min", "SELECT min(ssn) FROM users", "min"},

		// Whole-row references.
		{"row_to_json alias", "SELECT row_to_json(u) FROM users u", "row_to_json"},
		{"whole row alias", "SELECT u FROM users u", "u"},
		{"to_jsonb table", "SELECT to_jsonb(users) FROM users", "to_jsonb"},
		{"to_jsonb star", "SELECT to_jsonb(u.*) FROM users u", "to_jsonb"},
		{"composite field", "SELECT (u).ssn FROM users u", "ssn"},
		{"json_agg", "SELECT json_agg(u) FROM users u", "json_agg"},

		// CTE, subquery and set operation scoping.
		{"cte star", "WITH c AS (SELECT * FROM users) SELECT ssn FROM c", "ssn"},
		{"cte column alias", "WITH c(a) AS (SELECT ssn FROM users) SELECT a FROM c", "a"},
		{"cte shadows table name", "WITH users AS (SELECT 1 AS x) SELECT ssn FROM public.users", "ssn"},
		{"cte self reference", "WITH users AS (SELECT * FROM users) SELECT ssn FROM users", "ssn"},
		{"nested cte", "WITH a AS (WITH b AS (SELECT ssn FROM users) SELECT ssn FROM b) SELECT ssn FROM a", "ssn"},
		{"subquery in from", "SELECT s.ssn FROM (SELECT ssn FROM users) s", "ssn"},
		{"subquery column alias", "SELECT s.x FROM (SELECT ssn FROM users) s(x)", "x"},
		{"lateral subquery", "SELECT x.v FROM users u, LATERAL (SELECT u.ssn AS v) x", "v"},
		{"lateral values", "SELECT v.column1 FROM users u, LATERAL (VALUES (u.ssn)) v", "column1"},
		{"union", "SELECT name FROM users UNION SELECT ssn FROM users", "name"},
		{"union all both arms", "SELECT ssn FROM users UNION ALL SELECT ssn FROM users", "ssn"},
		{"intersect in cte", "WITH c AS (SELECT ssn FROM users INTERSECT SELECT ssn FROM users) SELECT * FROM c", ""},
		{"recursive cte", "WITH RECURSIVE r(n, s) AS (SELECT 1, ssn FROM users UNION ALL SELECT n + 1, s FROM r WHERE n < 3) SELECT s FROM r", "s"},

		// Star expansion and renaming.
		{"star", "SELECT * FROM users", "id"},
		{"star with join", "SELECT * FROM users u JOIN orders o ON u.id = o.user_id", "id"},
		{"qualified star", "SELECT o.id, u.* FROM users u JOIN orders o ON u.id = o.user_id", "id"},
		{"star join using", "SELECT * FROM users JOIN orders USING (id)", "id"},
		{"alias column list", "SELECT d FROM users u(a, b, c, d)", "d"}, // d is ssn,
		{"aliased join", "SELECT j.ssn FROM (users JOIN orders ON users.id = orders.user_id) j", "ssn"},

		// Statement forms that carry a SELECT.
		{"multiple statements", "SELECT 1; SELECT ssn FROM users", "ssn"},
		{"prepare", "PREPARE p AS SELECT ssn FROM users", ""},
		{"declare cursor", "DECLARE c CURSOR FOR SELECT ssn FROM users", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before := len(exposedRefs(t, tt.query, isSSN)) + len(exposedRefs(t, tt.query, isUsersWholeRow))
			if before == 0 && !strings.Contains(tt.query, "*") && !strings.Contains(tt.query, "u(a, b, c, d)") {
				t.Fatalf("test query does not expose ssn to begin with: %s", tt.query)
			}

			result := rewriter.Rewrite(tt.query)
			if result.Error != nil {
				t.Fatalf("Rewrite error: %v", result.Error)
			}
			if !result.FullyMasked || len(result.UnverifiedReasons) > 0 {
				t.Fatalf("expected fully masked, got FullyMasked=%v reasons=%v unknown=%v",
					result.FullyMasked, result.UnverifiedReasons, result.UnknownTables)
			}
			if !result.WasRewritten {
				t.Fatalf("query was not rewritten: %s", tt.query)
			}
			if refs := exposedRefs(t, result.RewrittenQuery, isSSN); len(refs) > 0 {
				t.Errorf("raw ssn still exposed %v in:\n%s", refs, result.RewrittenQuery)
			}
			if refs := exposedRefs(t, result.RewrittenQuery, isUsersWholeRow); len(refs) > 0 {
				t.Errorf("whole users row still exposed %v in:\n%s", refs, result.RewrittenQuery)
			}
			if tt.wantName != "" {
				names := targetNames(t, result.RewrittenQuery)
				if len(names) == 0 || names[0] != tt.wantName {
					t.Errorf("output column names = %v, want first %q\n%s", names, tt.wantName, result.RewrittenQuery)
				}
			}
		})
	}
}

// Column masks keep their configured form where the expression returns the
// column value unchanged; other expressions get the constant full mask.
func TestASTRewriter_ExpressionMaskForm(t *testing.T) {
	rewriter := NewASTRewriter(bypassTestMetadata())
	tests := []struct {
		query     string
		wantRight bool // configured last_n_chars mask (right(...)) rather than '***'
	}{
		{"SELECT ssn FROM users", true},
		{"SELECT ssn::text FROM users", true},
		{"SELECT max(ssn) FROM users", true},
		{"SELECT coalesce(ssn, 'none') FROM users", true},
		{"SELECT upper(ssn) FROM users", false},
		{"SELECT reverse(ssn) FROM users", false},
		{"SELECT ssn::varchar(3) FROM users", false},
		{"SELECT coalesce(ssn, name) FROM users", false},
	}
	for _, tt := range tests {
		t.Run(tt.query, func(t *testing.T) {
			res := rewriter.Rewrite(tt.query)
			if res.Error != nil || !res.WasRewritten {
				t.Fatalf("rewrite failed: err=%v rewritten=%v", res.Error, res.WasRewritten)
			}
			gotRight := strings.Contains(strings.ReplaceAll(strings.ToLower(res.RewrittenQuery), `"`, ""), "right(")
			if gotRight != tt.wantRight {
				t.Errorf("right() mask = %v, want %v:\n%s", gotRight, tt.wantRight, res.RewrittenQuery)
			}
			if !gotRight && !strings.Contains(res.RewrittenQuery, "'***'") {
				t.Errorf("expected constant mask:\n%s", res.RewrittenQuery)
			}
		})
	}
}

// Queries that only read non-sensitive data are left untouched.
func TestASTRewriter_NoFalsePositives(t *testing.T) {
	rewriter := NewASTRewriter(bypassTestMetadata())
	for _, q := range []string{
		"SELECT id FROM users",
		"SELECT count(ssn) FROM users",
		"SELECT ssn IS NULL FROM users",
		"SELECT id FROM users WHERE ssn = '123'",
		"SELECT * FROM orders",
		"WITH c AS (SELECT id FROM users) SELECT * FROM c",
		"SELECT o.* FROM users u JOIN orders o ON u.id = o.user_id",
		"WITH t AS (SELECT * FROM information_schema.tables) SELECT * FROM t",
		"SELECT c.relname FROM pg_class c JOIN orders o ON true",
	} {
		res := rewriter.Rewrite(q)
		if res.Error != nil || !res.FullyMasked || res.WasRewritten {
			t.Errorf("%s: err=%v fully=%v rewritten=%v reasons=%v\n%s",
				q, res.Error, res.FullyMasked, res.WasRewritten, res.UnverifiedReasons, res.RewrittenQuery)
		}
	}
}

// Constructs the rewriter cannot prove safe must be reported as unverified,
// never passed as fully masked.
func TestASTRewriter_Unverified(t *testing.T) {
	rewriter := NewASTRewriter(bypassTestMetadata())
	tests := []struct {
		query      string
		wantReason string
	}{
		{"UPDATE users SET name = 'x' RETURNING ssn", "unsupported_statement:UpdateStmt"},
		{"COPY users TO STDOUT", "unsupported_statement:CopyStmt"},
		{"COPY (SELECT ssn FROM users) TO STDOUT", "unsupported_statement:CopyStmt"},
		{"CREATE TABLE t AS SELECT ssn FROM users", "unsupported_statement:CreateTableAsStmt"},
		{"EXECUTE p", "unsupported_statement:ExecuteStmt"},
		{"FETCH ALL FROM c", "unsupported_statement:FetchStmt"},
		{"WITH d AS (DELETE FROM users RETURNING ssn) SELECT * FROM d", reasonDataModifyingCTE},
		{"SELECT * FROM users u, LATERAL jsonb_each(to_jsonb(u)) j", reasonFromFunctionValue},
		{"SELECT * FROM users u, unnest(ARRAY[u.ssn]) x", reasonFromFunctionValue},
		{"SELECT query_to_xml('select ssn from users', true, false, '')", reasonDynamicSQLFunction},
		{"SELECT * FROM users NATURAL JOIN mystery", reasonStarUnknownColumns},
	}
	for _, tt := range tests {
		t.Run(tt.query, func(t *testing.T) {
			res := rewriter.Rewrite(tt.query)
			if res.FullyMasked {
				t.Fatalf("must not be FullyMasked: %s", tt.query)
			}
			found := false
			for _, r := range res.UnverifiedReasons {
				if r == tt.wantReason {
					found = true
				}
			}
			if !found {
				t.Errorf("reasons = %v, want %q", res.UnverifiedReasons, tt.wantReason)
			}
		})
	}
}

func TestASTRewriter_NoDataStatementsAllowed(t *testing.T) {
	rewriter := NewASTRewriter(bypassTestMetadata())
	for _, q := range []string{"BEGIN", "COMMIT", "SET statement_timeout = 0", "SHOW search_path", "DISCARD ALL", "EXPLAIN SELECT ssn FROM users"} {
		res := rewriter.Rewrite(q)
		if res.Error != nil || !res.FullyMasked || len(res.UnverifiedReasons) > 0 {
			t.Errorf("%s: err=%v fully=%v reasons=%v", q, res.Error, res.FullyMasked, res.UnverifiedReasons)
		}
	}
}

// A quoted alias that would have closed the identifier in the old string
// based rewrite must not change the structure of the masked query.
func TestASTRewriter_InjectionAlias(t *testing.T) {
	rewriter := NewASTRewriter(bypassTestMetadata())
	q := `SELECT "` + strings.ReplaceAll(injectionAlias, `"`, `""`) + `".ssn FROM users AS "` +
		strings.ReplaceAll(injectionAlias, `"`, `""`) + `"`
	res := rewriter.Rewrite(q)
	if res.Error != nil || !res.FullyMasked {
		t.Fatalf("err=%v fully=%v reasons=%v", res.Error, res.FullyMasked, res.UnverifiedReasons)
	}
	if refs := exposedRefs(t, res.RewrittenQuery, isSSN); len(refs) > 0 {
		t.Errorf("raw ssn exposed %v:\n%s", refs, res.RewrittenQuery)
	}
	parsed, _ := pg_query.Parse(res.RewrittenQuery)
	if n := len(parsed.Stmts[0].Stmt.GetSelectStmt().TargetList); n != 1 {
		t.Errorf("expected 1 target, got %d:\n%s", n, res.RewrittenQuery)
	}
}

func TestASTRewriter_UnknownTablesCollectedEverywhere(t *testing.T) {
	rewriter := NewASTRewriter(bypassTestMetadata())
	res := rewriter.Rewrite("WITH c AS (SELECT * FROM mystery) SELECT * FROM (SELECT * FROM other.thing) s, c")
	got := map[string]bool{}
	for _, u := range res.UnknownTables {
		got[u.Schema+"."+u.Name] = true
	}
	if !got["public.mystery"] || !got["other.thing"] || res.FullyMasked {
		t.Errorf("unknown tables = %v, fully=%v", res.UnknownTables, res.FullyMasked)
	}
}
