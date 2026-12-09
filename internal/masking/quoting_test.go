package masking

import (
	"testing"

	pg_query "github.com/pganalyze/pg_query_go/v6"
)

// injectionAlias closes a naively quoted identifier and smuggles in SQL that
// returns the raw column, commenting out the rest of the mask expression.
const injectionAlias = `u" IS NULL OR true THEN u.ssn END--`

func TestQuoteIdentifier_EmbeddedQuotes(t *testing.T) {
	tests := map[string]string{
		injectionAlias: `"u"" IS NULL OR true THEN u.ssn END--"`,
		`a"b`:          `"a""b"`,
		`"`:            `""""`,
		"1abc":         `"1abc"`,
		"user":         `"user"`,
		"from":         `"from"`,
	}
	for in, want := range tests {
		if got := quoteIdentifier(in); got != want {
			t.Errorf("quoteIdentifier(%q) = %q, want %q", in, got, want)
		}
	}
}

// The alias must stay one identifier, so the masked expression parses to
// exactly one target that is still the mask (the alias cannot end it early).
func TestGenerateMaskExpressionWithAlias_InjectionAlias(t *testing.T) {
	expr := GenerateMaskExpressionWithAlias("u.ssn", injectionAlias, MaskLastNChars, map[string]any{"n": 4})
	parsed, err := pg_query.Parse("SELECT " + expr + " FROM users u")
	if err != nil {
		t.Fatalf("masked expression does not parse: %v\n%s", err, expr)
	}
	sel := parsed.Stmts[0].Stmt.GetSelectStmt()
	if len(sel.TargetList) != 1 {
		t.Fatalf("expected 1 target, got %d", len(sel.TargetList))
	}
	rt := sel.TargetList[0].GetResTarget()
	if rt.Name != injectionAlias {
		t.Errorf("alias = %q, want %q", rt.Name, injectionAlias)
	}
	if rt.Val.GetCaseExpr() == nil {
		t.Errorf("target is not the CASE mask expression: %s", expr)
	}
}

func TestSampleRowQuery_QuotesNames(t *testing.T) {
	table := `t"; DROP TABLE users; --`
	q := sampleRowQuery("public", table)
	parsed, err := pg_query.Parse(q)
	if err != nil {
		t.Fatalf("sample query does not parse: %v\n%s", err, q)
	}
	if len(parsed.Stmts) != 1 {
		t.Fatalf("expected 1 statement, got %d: %s", len(parsed.Stmts), q)
	}
	rv := parsed.Stmts[0].Stmt.GetSelectStmt().FromClause[0].GetRangeVar()
	if rv == nil || rv.Schemaname != "public" || rv.Relname != table {
		t.Errorf("unexpected relation in %s", q)
	}
}
