package redact

import (
	"strings"
	"testing"
)

func TestLiterals(t *testing.T) {
	cases := []struct{ in, want string }{
		{"((email)::text = 'alice@example.com'::text)", "((email)::text = '?'::text)"},
		{"(id = 5)", "(id = ?)"},
		{"(amount > 1234.50)", "(amount > ?)"},
		{"(x = -3e10)", "(x = -?)"},
		{"(name = 'O''Brien')", "(name = '?')"},
		{"(body = $$secret$$)", "(body = '?')"},
		{"(body = $tag$se$cret$tag$)", "(body = '?')"},
		{"(id = $1)", "(id = $1)"},
		{`("Col 5" = 'x')`, `("Col ?" = '?')`},
		{`the filter "email = 'alice@example.com'" is slow`, `the filter "email = '?'" is slow`},
		{`{"Filter": "(ssn = 123456789)"}`, `{"Filter": "(ssn = ?)"}`},
		{"(t1.col_2 = 7)", "(t1.col_2 = ?)"},
		{"Seq Scan on users  (cost=0.00..431.00 rows=10000 width=244)", "Seq Scan on users  (cost=0.00..431.00 rows=10000 width=244)"},
		{"actual time=0.010..0.020 rows=1 loops=1", "actual time=0.010..0.020 rows=1 loops=1"},
		{"(id = ANY ('{1,2,3}'::integer[]))", "(id = ANY ('?'::integer[]))"},
		{"(hashed SubPlan 1)", "(hashed SubPlan 1)"},
		{"WHERE id=5", "WHERE id=?"},
	}
	for _, c := range cases {
		if got := Literals(c.in); got != c.want {
			t.Errorf("Literals(%q)\n got %q\nwant %q", c.in, got, c.want)
		}
	}
}

func TestLiterals_UnterminatedQuoteIsRedactedToEnd(t *testing.T) {
	got := Literals("x = 'secret value never closed")
	if strings.Contains(got, "secret") {
		t.Errorf("unterminated literal leaked: %q", got)
	}
}

func TestNormalizeQuery(t *testing.T) {
	n, err := NormalizeQuery("SELECT * FROM users WHERE email = 'alice@example.com' AND id = 42")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(n, "alice") || strings.Contains(n, "42") {
		t.Errorf("literal survived normalization: %s", n)
	}
	if _, err := NormalizeQuery("SELEC broken ((("); err == nil {
		t.Error("unparseable query normalized without error")
	}
}

func TestSQLOrDrop(t *testing.T) {
	if got := SQLOrDrop("SELECT id FROM users WHERE ssn = '123-45-6789'"); strings.Contains(got, "6789") {
		t.Errorf("SQL literal kept: %s", got)
	}
	if got := SQLOrDrop("add an index; then WHERE ssn = '123-45-6789'"); strings.Contains(got, "6789") {
		t.Errorf("literal in non-SQL text kept: %s", got)
	}
}
