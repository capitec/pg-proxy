package masking

import (
	"strings"
	"testing"

	pg_query "github.com/pganalyze/pg_query_go/v6"
)

// pathTestMetadata extends the bypass metadata with a sensitive table whose
// column list is unknown (no AllColumns) and a non-sensitive one.
func pathTestMetadata() *MaskingMetadata {
	md := bypassTestMetadata()
	md.KnownTables["public.nocols"] = &TableMaskingInfo{
		Schema: "public",
		Name:   "nocols",
		Columns: map[string]*ColumnMaskingInfo{
			"secret": {Name: "secret", Sensitive: true, MaskType: MaskFull},
		},
	}
	md.KnownTables["public.plain"] = &TableMaskingInfo{
		Schema:  "public",
		Name:    "plain",
		Columns: map[string]*ColumnMaskingInfo{"x": {Name: "x"}},
	}
	return md
}

func hasReason(res *RewriteResult, reason string) bool {
	for _, r := range res.UnverifiedReasons {
		if r == reason {
			return true
		}
	}
	return false
}

// Queries that read sensitive data through less common FROM shapes must come
// back fully masked, with no raw ssn left in an output position.
func TestASTRewriter_MaskedFromShapes(t *testing.T) {
	rewriter := NewASTRewriter(pathTestMetadata())
	tests := []struct {
		name  string
		query string
		want  []string // substrings the rewritten query must contain
	}{
		{"tablesample", "SELECT ssn FROM users TABLESAMPLE SYSTEM (10)", []string{`"right"(ssn::text, 4)`, "TABLESAMPLE"}},
		{"sublink in values", "SELECT * FROM (VALUES ((SELECT ssn FROM users))) v", []string{`"right"(ssn::text, 4)`}},
		{"sublink in from function argument", "SELECT * FROM generate_series(1, (SELECT length(ssn) FROM users))", []string{"'***' AS length"}},
		{"cte referenced with column aliases", "WITH c AS (SELECT ssn FROM users) SELECT x FROM c AS c2(x)", []string{`"right"(ssn::text, 4)`}},
		{"natural join with known columns", "SELECT * FROM users NATURAL JOIN orders", []string{"SELECT id,", `"right"(users.ssn::text, 4)`, "orders.user_id", "orders.total"}},
		{"join using alias", "SELECT x.id, ssn FROM users JOIN orders USING (id) AS x", []string{"x.id", `"right"(ssn::text, 4)`}},
		{"schema qualified star", "SELECT public.users.* FROM users", []string{"users.id", `"right"(users.ssn::text, 4)`}},
		{"aliased function keeps its star", "SELECT * FROM users u, generate_series(1, 2) g(n)", []string{`"right"(u.ssn::text, 4)`, "g.*"}},
		{"unaliased function is addressable by name", "SELECT * FROM users u, generate_series(1, 2)", []string{"generate_series.*"}},
		{"xmltable without a sensitive argument", "SELECT * FROM users u, XMLTABLE('/r' PASSING '<r/>' COLUMNS a text) x", []string{`"right"(u.ssn::text, 4)`, "x.*"}},
		{"json_table without a sensitive argument", "SELECT * FROM users u, JSON_TABLE('{}'::jsonb, '$' COLUMNS (a text)) jt", []string{`"right"(u.ssn::text, 4)`, "jt.*"}},
		{"whole row of an aliased join", "SELECT j FROM (users JOIN orders ON true) j", []string{"'***' AS j"}},
		{"schema qualified column skips other schema", "SELECT public.users.ssn FROM x.users, public.users", []string{`"right"(public.users.ssn::text, 4)`}},
		{"schema qualified whole row", "SELECT to_jsonb(public.users.*) FROM users", []string{"'***' AS to_jsonb"}},
		{"composite field of a sensitive column", "SELECT u.ssn.x FROM users u", []string{"'***' AS x"}},
		{"sensitive IN test expression", "SELECT ssn IN (SELECT 'x') FROM users", []string{`'***' AS "?column?"`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := rewriter.Rewrite(tt.query)
			if res.Error != nil {
				t.Fatalf("Rewrite error: %v", res.Error)
			}
			if !res.WasRewritten {
				t.Fatalf("not rewritten: %s", tt.query)
			}
			if len(res.UnverifiedReasons) > 0 {
				t.Fatalf("unexpected reasons %v", res.UnverifiedReasons)
			}
			if refs := exposedRefs(t, res.RewrittenQuery, isSSN); len(refs) > 0 {
				t.Errorf("raw ssn still exposed %v in:\n%s", refs, res.RewrittenQuery)
			}
			for _, w := range tt.want {
				if !strings.Contains(res.RewrittenQuery, w) {
					t.Errorf("rewritten query lacks %q:\n%s", w, res.RewrittenQuery)
				}
			}
		})
	}
}

// Shapes whose safety cannot be proven are reported with a stable reason and
// never claimed as fully masked.
func TestASTRewriter_UnverifiedShapes(t *testing.T) {
	rewriter := NewASTRewriter(pathTestMetadata())
	tests := []struct {
		name   string
		query  string
		reason string
	}{
		{"prepare of a non-select", "PREPARE p AS INSERT INTO orders VALUES (1)", "unsupported_statement:PrepareStmt"},
		{"value aggregate in lateral values", "SELECT v.column1 FROM users u, LATERAL (VALUES (sum(u.ssn))) v", reasonAggregateOnSensitive},
		{"rows from with two functions", "SELECT * FROM users, ROWS FROM (generate_series(1, 2), generate_series(1, 3))", reasonStarUnaddressable},
		{"xmltable over a sensitive value", "SELECT * FROM users u, XMLTABLE('/r' PASSING CAST(u.ssn AS xml) COLUMNS a text) x", reasonFromFunctionValue},
		{"unaliased xmltable under star", "SELECT * FROM users u, XMLTABLE('/r' PASSING CAST(u.ssn AS xml) COLUMNS a text)", reasonStarUnaddressable},
		{"json_table over a sensitive value", "SELECT * FROM users u, JSON_TABLE(u.ssn::jsonb, '$' COLUMNS (a text)) jt", reasonFromFunctionValue},
		{"alias list on table with unknown columns", "SELECT a FROM nocols n(a, b)", reasonAliasColumnList},
		{"alias list on sensitive join", "SELECT * FROM (users JOIN orders ON true) AS j(a, b, c)", reasonAliasColumnList},
		{"star over nested natural join of unknown table", "SELECT * FROM (users u NATURAL JOIN mystery) JOIN orders ON true", reasonStarUnknownColumns},
		{"star over sensitive table with unknown columns", "SELECT * FROM nocols", reasonStarUnknownColumns},
		{"star over using join with unaliased subquery", "SELECT * FROM (SELECT 1 AS id) JOIN users USING (id)", reasonStarUnaddressable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := rewriter.Rewrite(tt.query)
			if res.Error != nil {
				t.Fatalf("Rewrite error: %v", res.Error)
			}
			if res.FullyMasked {
				t.Fatalf("must not be FullyMasked: %s", tt.query)
			}
			if !hasReason(res, tt.reason) {
				t.Errorf("reasons = %v, want %q", res.UnverifiedReasons, tt.reason)
			}
		})
	}
}

// With an unknown column list, every renamed column of a sensitive table is
// treated as sensitive: the result is masked even though it is unverified.
func TestASTRewriter_AliasListUnknownColumnsMasks(t *testing.T) {
	res := NewASTRewriter(pathTestMetadata()).Rewrite("SELECT a FROM nocols n(a, b)")
	if !strings.Contains(res.RewrittenQuery, "'***' AS a") {
		t.Errorf("renamed column not masked:\n%s", res.RewrittenQuery)
	}
	if len(res.MaskedColumns) != 1 || res.MaskedColumns[0].Column != "secret" {
		t.Errorf("masked columns = %+v, want the table's sensitive column", res.MaskedColumns)
	}
}

// Non-sensitive relations stay untouched under the same shapes.
func TestASTRewriter_NonSensitiveShapesUntouched(t *testing.T) {
	rewriter := NewASTRewriter(pathTestMetadata())
	for _, q := range []string{
		"SELECT * FROM plain p(a)",
		"SELECT * FROM (orders o1 JOIN orders o2 ON true) AS j(a)",
		"SELECT u.id.x FROM users u",
		"SELECT to_jsonb(nope.*) FROM users",
		"SELECT zz.yy.xx FROM users",
	} {
		res := rewriter.Rewrite(q)
		if res.Error != nil || !res.FullyMasked || res.WasRewritten {
			t.Errorf("%s: err=%v fully=%v rewritten=%v reasons=%v\n%s",
				q, res.Error, res.FullyMasked, res.WasRewritten, res.UnverifiedReasons, res.RewrittenQuery)
		}
	}
}

// An unknown table referenced twice is reported once.
func TestASTRewriter_UnknownTableReportedOnce(t *testing.T) {
	res := NewASTRewriter(pathTestMetadata()).Rewrite("SELECT * FROM mystery m1, mystery m2")
	if len(res.UnknownTables) != 1 || res.UnknownTables[0].Name != "mystery" {
		t.Errorf("unknown tables = %+v, want one entry for mystery", res.UnknownTables)
	}
	if res.FullyMasked {
		t.Error("query over an unknown table must not be fully masked")
	}
}

// Expressions that transform the value get the constant mask, never the
// column's partial mask.
func TestASTRewriter_NonIdentityExpressionsGetConstantMask(t *testing.T) {
	rewriter := NewASTRewriter(pathTestMetadata())
	tests := []struct{ query, name string }{
		{"SELECT ssn::bytea FROM users", "ssn"},
		{"SELECT (ssn)[1] FROM users", "ssn"},
		{"SELECT nullif(ssn, '') FROM users", "nullif"},
		{"SELECT (ssn || 'x')::text FROM users", "text"},
		{`SELECT ssn COLLATE "C" FROM users`, "ssn"},
		{"SELECT coalesce(o.*, u.ssn) FROM users u, orders o", "coalesce"},
	}
	for _, tt := range tests {
		t.Run(tt.query, func(t *testing.T) {
			res := rewriter.Rewrite(tt.query)
			if res.Error != nil || !res.FullyMasked || !res.WasRewritten {
				t.Fatalf("err=%v fully=%v rewritten=%v", res.Error, res.FullyMasked, res.WasRewritten)
			}
			if strings.Contains(strings.ToLower(res.RewrittenQuery), "right(") {
				t.Errorf("partial mask applied to a transformed value:\n%s", res.RewrittenQuery)
			}
			names := targetNames(t, res.RewrittenQuery)
			if len(names) != 1 || names[0] != tt.name {
				t.Errorf("output names = %v, want [%s]", names, tt.name)
			}
		})
	}
}

// figureColname must agree with PostgreSQL, because a masked target keeps the
// name the client would have seen.
func TestFigureColname(t *testing.T) {
	tests := []struct{ expr, want string }{
		{"EXISTS (SELECT 1)", "exists"},
		{"(SELECT a FROM t UNION SELECT b FROM t)", "a"},
		{"(SELECT a + 1 FROM t)", "?column?"},
		{"(SELECT x.y FROM t)", "y"},
		{"ROW(1, 2)", "row"},
		{"greatest(1, 2)", "greatest"},
		{"least(1, 2)", "least"},
		{"nullif(a, b)", "nullif"},
		{"(a || b)::text", "text"},
		{`a COLLATE "C"`, "a"},
		{"(a)[1]", "a"},
	}
	for _, tt := range tests {
		parsed, err := pg_query.Parse("SELECT " + tt.expr)
		if err != nil {
			t.Fatalf("%s: %v", tt.expr, err)
		}
		val := parsed.Stmts[0].Stmt.GetSelectStmt().TargetList[0].GetResTarget().Val
		if got := figureColname(val); got != tt.want {
			t.Errorf("figureColname(%s) = %q, want %q", tt.expr, got, tt.want)
		}
	}
	if name, strength := figureColnameInternal(nil); name != "" || strength != 0 {
		t.Errorf("figureColnameInternal(nil) = %q, %d", name, strength)
	}
}

// Defensive paths that the SQL grammar does not produce today. They must fail
// closed if a parser upgrade ever starts producing them.
func TestASTRewriter_DefensivePaths(t *testing.T) {
	newRW := func() *astRewrite {
		return &astRewrite{metadata: pathTestMetadata(), unknown: map[string]bool{}, reasons: map[string]bool{}}
	}

	if got := nodeTypeName(nil); got != "nil" {
		t.Errorf("nodeTypeName(nil) = %q", got)
	}
	if got := newRW().processSelect(nil, nil, nil); got != nil {
		t.Errorf("processSelect(nil) = %v", got)
	}

	// DECLARE CURSOR over something other than a SELECT.
	rw := newRW()
	rw.statement(&pg_query.Node{Node: &pg_query.Node_DeclareCursorStmt{
		DeclareCursorStmt: &pg_query.DeclareCursorStmt{Portalname: "c"},
	}})
	if len(rw.reasonList) != 1 || rw.reasonList[0] != "unsupported_statement:DeclareCursorStmt" {
		t.Errorf("reasons = %v", rw.reasonList)
	}

	// A FROM item of a type the rewriter does not know.
	rw = newRW()
	rel := rw.fromItem(pg_query.MakeAConstIntNode(1, -1), nil, nil, nil)
	if rel == nil || rel.kind != relDerived || len(rw.reasonList) != 1 ||
		rw.reasonList[0] != reasonUnsupportedFromItem+":AConst" {
		t.Errorf("rel=%+v reasons=%v", rel, rw.reasonList)
	}

	// A bare * inside an expression counts as a whole-row reference when any
	// table at the level is sensitive.
	users := &relation{kind: relBase, refname: "users", info: pathTestMetadata().KnownTables["public.users"]}
	orders := &relation{kind: relBase, refname: "orders", info: pathTestMetadata().KnownTables["public.orders"]}
	star := &pg_query.ColumnRef{Fields: []*pg_query.Node{pg_query.MakeAStarNode()}}
	if res := resolveColumnRef(star, &scopeLevel{items: []*relation{orders, users}}); !res.wholeRow {
		t.Error("bare * over a sensitive table must be a whole-row reference")
	}
	if res := resolveColumnRef(star, &scopeLevel{items: []*relation{orders}}); res.wholeRow || res.col != nil {
		t.Error("bare * over non-sensitive tables must not be sensitive")
	}
	if res := resolveColumnRef(&pg_query.ColumnRef{}, &scopeLevel{items: []*relation{users}}); res.wholeRow || res.col != nil {
		t.Error("empty column reference must not be sensitive")
	}
}
