package proxy

import (
	"testing"
)

func TestNewQueryFilter_ValidPatterns(t *testing.T) {
	patterns := []string{
		"^SELECT 1$",
		"^SELECT VERSION\\(\\)$",
		"^SELECT \\* FROM cache_.*",
	}

	filter, err := NewQueryFilter(patterns)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if filter == nil {
		t.Fatal("expected non-nil filter for valid patterns")
	}

	if !filter.IsEnabled() {
		t.Error("expected filter to be enabled")
	}

	if len(filter.patterns) != 3 {
		t.Errorf("expected 3 compiled patterns, got %d", len(filter.patterns))
	}
}

func TestNewQueryFilter_EmptyPatterns(t *testing.T) {
	filter, err := NewQueryFilter([]string{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if filter != nil {
		t.Error("expected nil filter for empty pattern list")
	}

	filter, err = NewQueryFilter(nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if filter != nil {
		t.Error("expected nil filter for nil pattern list")
	}
}

func TestNewQueryFilter_InvalidPatterns(t *testing.T) {
	// Any invalid pattern now returns an error (fail-closed, IPT-007).
	patterns := []string{
		"^SELECT 1$",     // valid
		"[invalid(regex", // invalid
	}

	_, err := NewQueryFilter(patterns)
	if err == nil {
		t.Fatal("expected error for invalid pattern, got nil")
	}
}

func TestNewQueryFilter_AllInvalid(t *testing.T) {
	patterns := []string{
		"[invalid(regex",
		"((unclosed",
		"*badstart",
	}

	_, err := NewQueryFilter(patterns)
	if err == nil {
		t.Fatal("expected error when all patterns are invalid")
	}
}

func TestQueryFilter_ShouldFilter_Match(t *testing.T) {
	tests := []struct {
		name     string
		patterns []string
		query    string
		expected bool
	}{
		{
			name:     "simple exact match",
			patterns: []string{"^SELECT 1$"},
			query:    "SELECT 1",
			expected: true,
		},
		{
			name:     "case insensitive match",
			patterns: []string{"^SELECT 1$"},
			query:    "select 1",
			expected: true,
		},
		{
			name:     "match with extra whitespace",
			patterns: []string{"^SELECT 1$"},
			query:    "  SELECT 1  ",
			expected: true,
		},
		{
			name:     "pattern with wildcards",
			patterns: []string{"^SELECT.*FROM CACHE"},
			query:    "SELECT * FROM cache WHERE id = 1",
			expected: true,
		},
		{
			name:     "no match",
			patterns: []string{"^SELECT 1$"},
			query:    "SELECT 2",
			expected: false,
		},
		{
			name:     "multiple patterns, first matches",
			patterns: []string{"^SELECT 1$", "^INSERT"},
			query:    "SELECT 1",
			expected: true,
		},
		{
			name:     "multiple patterns, second matches",
			patterns: []string{"^INSERT", "^SELECT 1$"},
			query:    "SELECT 1",
			expected: true,
		},
		{
			name:     "multiple patterns, none match",
			patterns: []string{"^INSERT", "^UPDATE"},
			query:    "SELECT 1",
			expected: false,
		},
		{
			name:     "partial substring match",
			patterns: []string{"FROM CACHE"},
			query:    "SELECT * FROM cache_users WHERE id = 1",
			expected: true,
		},
		{
			name:     "complex pattern with groups",
			patterns: []string{"^SELECT (1|VERSION\\(\\))$"},
			query:    "SELECT 1",
			expected: true,
		},
		{
			name:     "complex pattern with groups alternate",
			patterns: []string{"^SELECT (1|VERSION\\(\\))$"},
			query:    "SELECT VERSION()",
			expected: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			filter, err := NewQueryFilter(tt.patterns)
			if err != nil {
				t.Fatalf("unexpected error creating filter: %v", err)
			}
			if filter == nil && len(tt.patterns) > 0 {
				t.Fatal("failed to create filter from valid patterns")
			}
			result := filter.ShouldFilter(tt.query)
			if result != tt.expected {
				t.Errorf("ShouldFilter(%q) = %v, want %v", tt.query, result, tt.expected)
			}
		})
	}
}

func TestQueryFilter_ShouldFilter_NilFilter(t *testing.T) {
	var filter *QueryFilter // nil filter
	result := filter.ShouldFilter("SELECT 1")
	if result {
		t.Error("expected nil filter to return false")
	}

	if filter.IsEnabled() {
		t.Error("expected nil filter to report as not enabled")
	}
}

func TestQueryFilter_IsEnabled(t *testing.T) {
	tests := []struct {
		name        string
		patterns    []string
		expected    bool
		expectError bool
	}{
		{
			name:     "enabled with valid patterns",
			patterns: []string{"^SELECT 1$"},
			expected: true,
		},
		{
			name:     "disabled with no patterns",
			patterns: []string{},
			expected: false,
		},
		{
			name:        "error with invalid patterns",
			patterns:    []string{"[invalid(regex"},
			expected:    false,
			expectError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			filter, err := NewQueryFilter(tt.patterns)
			if tt.expectError {
				if err == nil {
					t.Error("expected error for invalid pattern, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.expected {
				if filter == nil {
					t.Fatal("expected non-nil filter")
				}
				if !filter.IsEnabled() {
					t.Error("expected filter to be enabled")
				}
			} else {
				if filter != nil && filter.IsEnabled() {
					t.Error("expected filter to be disabled")
				}
			}
		})
	}
}

func TestQueryFilter_ComplexPatterns(t *testing.T) {
	tests := []struct {
		name     string
		patterns []string
		query    string
		expected bool
	}{
		{
			name:     "match any cache table",
			patterns: []string{"FROM CACHE_[A-Z]+"},
			query:    "SELECT * FROM cache_users",
			expected: true,
		},
		{
			name:     "match health check queries",
			patterns: []string{"^SELECT (1|'HEALTH'|COUNT\\(\\*\\) FROM SYSTEM_HEALTH)"},
			query:    "SELECT COUNT(*) FROM system_health",
			expected: true,
		},
		{
			name:     "match version checks",
			patterns: []string{"VERSION|SHOW SERVER_VERSION"},
			query:    "SELECT VERSION()",
			expected: true,
		},
		{
			name:     "match with optional clauses",
			patterns: []string{"^SELECT \\* FROM MONITORING( WHERE| LIMIT| ORDER)?"},
			query:    "SELECT * FROM monitoring WHERE status = 'ok'",
			expected: true,
		},
		{
			name:     "no match complex pattern",
			patterns: []string{"^SELECT \\* FROM cache_.*"},
			query:    "SELECT * FROM users",
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			filter, err := NewQueryFilter(tt.patterns)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if filter == nil {
				t.Fatal("failed to create filter from valid patterns")
			}
			result := filter.ShouldFilter(tt.query)
			if result != tt.expected {
				t.Errorf("ShouldFilter(%q) = %v, want %v", tt.query, result, tt.expected)
			}
		})
	}
}

func TestQueryFilter_ConstantExpressions(t *testing.T) {
	patterns := []string{
		"^SELECT\\s+\\d+(\\s*[+\\-*/]\\s*\\d+)*\\s*$",
		"^SELECT\\s+(VERSION|NOW|CURRENT_TIMESTAMP|CURRENT_DATE|CURRENT_TIME)\\(\\)\\s*$",
		"^SELECT\\s+MD5\\(",
	}
	filter, err := NewQueryFilter(patterns)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if filter == nil {
		t.Fatal("failed to create filter")
	}

	tests := []struct {
		name     string
		query    string
		expected bool
	}{
		{"version function", "SELECT version()", true},
		{"MD5 function", "SELECT MD5('test')", true},
		{"now function", "SELECT now()", true},
		{"current_timestamp", "SELECT current_timestamp()", true},
		{"numeric constant", "SELECT 1", true},
		{"arithmetic expression", "SELECT 1 + 1", true},
		{"string literal", "SELECT 'hello'", false},
		{"query with FROM should not match", "SELECT * FROM users", false},
		{"query with FROM and WHERE", "SELECT id FROM users WHERE id = 1", false},
		{"subquery with FROM should not match", "SELECT (SELECT COUNT(*) FROM users)", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := filter.ShouldFilter(tt.query)
			if result != tt.expected {
				t.Errorf("ShouldFilter(%q) = %v, want %v", tt.query, result, tt.expected)
			}
		})
	}
}

func TestTruncateForLog(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		maxLen   int
		expected string
	}{
		{"no truncation needed", "SELECT 1", 20, "SELECT 1"},
		{"truncation needed", "SELECT * FROM users WHERE id = 1 AND name = 'test'", 20, "SELECT * FROM users ..."},
		{"exact length", "SELECT 1", 8, "SELECT 1"},
		{"empty string", "", 10, ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := truncateForLog(tt.input, tt.maxLen)
			if result != tt.expected {
				t.Errorf("truncateForLog(%q, %d) = %q, want %q", tt.input, tt.maxLen, result, tt.expected)
			}
		})
	}
}
