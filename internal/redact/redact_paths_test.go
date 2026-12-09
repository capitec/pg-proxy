package redact

import (
	"strings"
	"testing"
)

func TestLiterals_EdgeShapes(t *testing.T) {
	tests := []struct{ in, want string }{
		// A backslash-escaped quote does not end the literal.
		{`(note = E'it\'s secret')`, `(note = E'?')`},
		// An unterminated dollar quote runs to the end.
		{"(body = $q$secret to the end", "(body = '?'"},
		// A number at the very start of the text.
		{"42 rows", "? rows"},
		// Signed exponents are one number.
		{"(x = 1.5e+10)", "(x = ?)"},
		{"(x = 2E-3)", "(x = ?)"},
	}
	for _, tt := range tests {
		if got := Literals(tt.in); got != tt.want {
			t.Errorf("Literals(%q) = %q, want %q", tt.in, got, tt.want)
		}
		if strings.Contains(Literals(tt.in), "secret") {
			t.Errorf("Literals(%q) kept a literal", tt.in)
		}
	}
}

func TestSQLOrDrop_Blank(t *testing.T) {
	for _, s := range []string{"", "  \n\t"} {
		if got := SQLOrDrop(s); got != s {
			t.Errorf("SQLOrDrop(%q) = %q, want it unchanged", s, got)
		}
	}
}
