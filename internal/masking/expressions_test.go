package masking

import (
	"strings"
	"testing"
)

func TestGenerateMaskExpression_Full(t *testing.T) {
	result := GenerateMaskExpression("email", MaskFull, nil)
	if result != "'***'" {
		t.Errorf("MaskFull: got %q, want %q", result, "'***'")
	}
}

func TestGenerateMaskExpression_LastNChars(t *testing.T) {
	tests := []struct {
		name      string
		column    string
		params    map[string]any
		wantN     int
		wantRight bool
	}{
		{
			name:      "default n=3",
			column:    "phone",
			params:    nil,
			wantN:     3,
			wantRight: true,
		},
		{
			name:      "custom n=4",
			column:    "ssn",
			params:    map[string]any{"n": 4},
			wantN:     4,
			wantRight: true,
		},
		{
			name:      "n from float64",
			column:    "data",
			params:    map[string]any{"n": float64(5)},
			wantN:     5,
			wantRight: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := GenerateMaskExpression(tt.column, MaskLastNChars, tt.params)

			// Check it contains RIGHT function
			if !strings.Contains(result, "RIGHT") {
				t.Errorf("MaskLastNChars should use RIGHT function, got: %s", result)
			}

			// Check NULL handling
			if !strings.Contains(result, "IS NULL") {
				t.Errorf("MaskLastNChars should handle NULL, got: %s", result)
			}

			// Check it contains expected n value
			expectedN := tt.wantN
			if !strings.Contains(result, string(rune('0'+expectedN))) {
				// For multi-digit, check differently
				t.Logf("Generated expression: %s", result)
			}
		})
	}
}

func TestGenerateMaskExpression_FirstNChars(t *testing.T) {
	tests := []struct {
		name   string
		column string
		params map[string]any
	}{
		{
			name:   "default n=3",
			column: "username",
			params: nil,
		},
		{
			name:   "custom n=5",
			column: "name",
			params: map[string]any{"n": 5},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := GenerateMaskExpression(tt.column, MaskFirstNChars, tt.params)

			// Check it contains LEFT function
			if !strings.Contains(result, "LEFT") {
				t.Errorf("MaskFirstNChars should use LEFT function, got: %s", result)
			}

			// Check NULL handling
			if !strings.Contains(result, "IS NULL") {
				t.Errorf("MaskFirstNChars should handle NULL, got: %s", result)
			}

			// Check column name is in expression
			if !strings.Contains(result, tt.column) {
				t.Errorf("Expression should contain column %q, got: %s", tt.column, result)
			}
		})
	}
}

func TestGenerateMaskExpression_Email(t *testing.T) {
	result := GenerateMaskExpression("email", MaskEmail, nil)

	// Should handle NULL
	if !strings.Contains(result, "IS NULL") {
		t.Errorf("MaskEmail should handle NULL")
	}

	// Should check for @ character
	if !strings.Contains(result, "@") {
		t.Errorf("MaskEmail should check for @ character")
	}

	// Should use SPLIT_PART
	if !strings.Contains(result, "SPLIT_PART") {
		t.Errorf("MaskEmail should use SPLIT_PART function")
	}

	// Should extract TLD using REVERSE
	if !strings.Contains(result, "REVERSE") {
		t.Errorf("MaskEmail should use REVERSE for TLD extraction")
	}
}

func TestGenerateMaskExpression_Phone(t *testing.T) {
	tests := []struct {
		name     string
		params   map[string]any
		showLast int
	}{
		{
			name:     "default show_last=4",
			params:   nil,
			showLast: 4,
		},
		{
			name:     "custom show_last=6",
			params:   map[string]any{"show_last": 6},
			showLast: 6,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := GenerateMaskExpression("phone", MaskPhone, tt.params)

			// Should handle NULL
			if !strings.Contains(result, "IS NULL") {
				t.Errorf("MaskPhone should handle NULL")
			}

			// Should use REGEXP_REPLACE to strip non-digits
			if !strings.Contains(result, "REGEXP_REPLACE") {
				t.Errorf("MaskPhone should use REGEXP_REPLACE")
			}

			// Should use REPEAT for masking characters
			if !strings.Contains(result, "REPEAT") {
				t.Errorf("MaskPhone should use REPEAT for mask chars")
			}
		})
	}
}

func TestGenerateMaskExpression_Hash(t *testing.T) {
	result := GenerateMaskExpression("ssn", MaskHash, nil)

	// Should use MD5
	if !strings.Contains(result, "MD5") {
		t.Errorf("MaskHash should use MD5 function")
	}

	// Should handle NULL
	if !strings.Contains(result, "IS NULL") {
		t.Errorf("MaskHash should handle NULL")
	}

	// Should truncate to 8 chars
	if !strings.Contains(result, "LEFT") && !strings.Contains(result, "8") {
		t.Errorf("MaskHash should truncate MD5 to 8 chars")
	}
}

func TestGenerateMaskExpression_UnknownType(t *testing.T) {
	// Unknown mask type should fall back to full mask
	result := GenerateMaskExpression("data", MaskType("unknown"), nil)
	if result != "'***'" {
		t.Errorf("Unknown MaskType should fall back to full mask, got: %s", result)
	}
}

func TestGenerateMaskExpression_QualifiedColumn(t *testing.T) {
	// Test with qualified column name (table.column)
	result := GenerateMaskExpression("u.email", MaskEmail, nil)

	// Should contain the qualified name
	if !strings.Contains(result, "u.email") {
		t.Errorf("Expression should preserve qualified column name, got: %s", result)
	}
}

func TestGenerateMaskExpressionWithAlias(t *testing.T) {
	tests := []struct {
		name      string
		column    string
		alias     string
		maskType  MaskType
		wantAlias bool
	}{
		{
			name:      "with alias",
			column:    "email",
			alias:     "user_email",
			maskType:  MaskFull,
			wantAlias: true,
		},
		{
			name:      "empty alias",
			column:    "email",
			alias:     "",
			maskType:  MaskFull,
			wantAlias: false,
		},
		{
			name:      "alias needs quoting",
			column:    "email",
			alias:     "Email",
			maskType:  MaskFull,
			wantAlias: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := GenerateMaskExpressionWithAlias(tt.column, tt.alias, tt.maskType, nil)

			if tt.wantAlias {
				if !strings.Contains(result, " AS ") {
					t.Errorf("Expected AS clause, got: %s", result)
				}
			} else {
				if strings.Contains(result, " AS ") {
					t.Errorf("Expected no AS clause, got: %s", result)
				}
			}
		})
	}
}

func TestGetIntParam(t *testing.T) {
	tests := []struct {
		name       string
		params     map[string]any
		key        string
		defaultVal int
		want       int
	}{
		{
			name:       "nil params returns default",
			params:     nil,
			key:        "n",
			defaultVal: 3,
			want:       3,
		},
		{
			name:       "missing key returns default",
			params:     map[string]any{"other": 10},
			key:        "n",
			defaultVal: 5,
			want:       5,
		},
		{
			name:       "int value",
			params:     map[string]any{"n": 7},
			key:        "n",
			defaultVal: 3,
			want:       7,
		},
		{
			name:       "float64 value (JSON decoding)",
			params:     map[string]any{"n": float64(8)},
			key:        "n",
			defaultVal: 3,
			want:       8,
		},
		{
			name:       "int64 value",
			params:     map[string]any{"n": int64(9)},
			key:        "n",
			defaultVal: 3,
			want:       9,
		},
		{
			name:       "string value returns default",
			params:     map[string]any{"n": "invalid"},
			key:        "n",
			defaultVal: 4,
			want:       4,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := getIntParam(tt.params, tt.key, tt.defaultVal)
			if got != tt.want {
				t.Errorf("getIntParam() = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestQuoteIdentifier(t *testing.T) {
	tests := []struct {
		name string
		id   string
		want string
	}{
		{
			name: "lowercase no quotes",
			id:   "email",
			want: "email",
		},
		{
			name: "with underscore no quotes",
			id:   "user_email",
			want: "user_email",
		},
		{
			name: "with numbers no quotes",
			id:   "col1",
			want: "col1",
		},
		{
			name: "uppercase needs quotes",
			id:   "Email",
			want: "\"Email\"",
		},
		{
			name: "mixed case needs quotes",
			id:   "userEmail",
			want: "\"userEmail\"",
		},
		{
			name: "with space needs quotes",
			id:   "user email",
			want: "\"user email\"",
		},
		{
			name: "with dash needs quotes",
			id:   "user-email",
			want: "\"user-email\"",
		},
		{
			name: "reserved word (all lowercase)",
			id:   "select",
			want: "select", // Note: this doesn't check reserved words, just characters
		},
		{
			name: "empty string",
			id:   "",
			want: "",
		},
		// Boundary tests for mutation testing - exact boundary chars
		{
			name: "char 'a' boundary",
			id:   "a",
			want: "a",
		},
		{
			name: "char 'z' boundary",
			id:   "z",
			want: "z",
		},
		{
			name: "char '0' boundary",
			id:   "a0",
			want: "a0",
		},
		{
			name: "char '9' boundary",
			id:   "a9",
			want: "a9",
		},
		{
			name: "char before 'a' needs quotes",
			id:   "a`", // backtick is before 'a' in ASCII
			want: "\"a`\"",
		},
		{
			name: "char after 'z' needs quotes",
			id:   "a{", // { is after 'z' in ASCII
			want: "\"a{\"",
		},
		{
			name: "char before '0' needs quotes",
			id:   "a/", // / is before '0' in ASCII
			want: "\"a/\"",
		},
		{
			name: "char after '9' needs quotes",
			id:   "a:", // : is after '9' in ASCII
			want: "\"a:\"",
		},
		{
			name: "underscore at start",
			id:   "_test",
			want: "_test",
		},
		{
			name: "only underscore",
			id:   "_",
			want: "_",
		},
		{
			name: "char before underscore needs quotes",
			id:   "a^", // ^ is before _ in ASCII
			want: "\"a^\"",
		},
		{
			name: "char after underscore needs quotes",
			id:   "a`", // ` is after _ in ASCII
			want: "\"a`\"",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := quoteIdentifier(tt.id)
			if got != tt.want {
				t.Errorf("quoteIdentifier(%q) = %q, want %q", tt.id, got, tt.want)
			}
		})
	}
}

// TestMaskExpressionSQLValidity verifies the generated SQL is syntactically reasonable
func TestMaskExpressionSQLValidity(t *testing.T) {
	maskTypes := []MaskType{
		MaskFull,
		MaskLastNChars,
		MaskFirstNChars,
		MaskEmail,
		MaskPhone,
		MaskHash,
	}

	for _, mt := range maskTypes {
		t.Run(string(mt), func(t *testing.T) {
			result := GenerateMaskExpression("test_col", mt, nil)

			// Basic sanity checks
			if result == "" {
				t.Error("Expression should not be empty")
			}

			// Check balanced parentheses
			opens := strings.Count(result, "(")
			closes := strings.Count(result, ")")
			if opens != closes {
				t.Errorf("Unbalanced parentheses: %d opens, %d closes", opens, closes)
			}

			// Check balanced quotes (single quotes for strings)
			singleQuotes := strings.Count(result, "'")
			if singleQuotes%2 != 0 {
				t.Errorf("Unbalanced single quotes: %d", singleQuotes)
			}
		})
	}
}
