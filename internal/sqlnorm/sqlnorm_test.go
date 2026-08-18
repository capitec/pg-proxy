package sqlnorm

import (
	"strings"
	"testing"
)

func TestNormalizeLiterals(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "string literal",
			in:   "SELECT * FROM users WHERE email = 'leon@example.com'",
			want: "SELECT * FROM users WHERE email = '?'",
		},
		{
			name: "numeric literal",
			in:   "SELECT * FROM users WHERE id = 8817",
			want: "SELECT * FROM users WHERE id = ?",
		},
		{
			name: "identifier with digits untouched",
			in:   "SELECT * FROM table2 WHERE id = 5",
			want: "SELECT * FROM table2 WHERE id = ?",
		},
		{
			name: "adjacent quoted literals",
			in:   "SELECT * FROM t WHERE name = 'O''Brien'",
			want: "SELECT * FROM t WHERE name = '?''?'",
		},
		{
			name: "dollar quoted",
			in:   "SELECT * FROM t WHERE doc = $tag$secret value 123$tag$",
			want: "SELECT * FROM t WHERE doc = '?'",
		},
		{
			name: "whitespace collapsed",
			in:   "SELECT *\n  FROM t\n  WHERE a = 1",
			want: "SELECT * FROM t WHERE a = ?",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := NormalizeLiterals(tt.in); got != tt.want {
				t.Errorf("NormalizeLiterals(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestNoSensitiveValueSurvives(t *testing.T) {
	in := "SELECT balance FROM accounts WHERE id_number = '8001015009087' AND acc = 62001234567"
	got := NormalizeLiterals(in)
	for _, secret := range []string{"8001015009087", "62001234567"} {
		if strings.Contains(got, secret) {
			t.Errorf("sensitive value %q survived normalization: %q", secret, got)
		}
	}
}
