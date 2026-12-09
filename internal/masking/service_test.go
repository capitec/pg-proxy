package masking

import (
	"testing"
)

func TestShouldSkipMasking(t *testing.T) {
	testCases := []struct {
		name     string
		query    string
		expected bool
	}{
		// System schema queries that should be skipped
		{
			name:     "information_schema query",
			query:    "SELECT * FROM information_schema.tables",
			expected: true,
		},
		{
			name:     "information_schema with WHERE",
			query:    "SELECT table_name FROM information_schema.columns WHERE table_schema = 'public'",
			expected: true,
		},
		{
			name:     "pg_catalog query",
			query:    "SELECT * FROM pg_catalog.pg_tables",
			expected: true,
		},
		{
			name:     "pg_toast query",
			query:    "SELECT * FROM pg_toast.pg_toast_12345",
			expected: true,
		},
		{
			name:     "pg_temp query",
			query:    "SELECT * FROM pg_temp.temp_table",
			expected: true,
		},
		{
			name:  "JOIN with information_schema",
			query: "SELECT t.* FROM users t JOIN information_schema.columns c ON t.id = c.ordinal_position",
			// A user table is read too, so it must still be masked.
			expected: false,
		},
		{
			name:  "JOIN with pg_catalog",
			query: "SELECT * FROM users JOIN pg_catalog.pg_class ON true",
			// A user table is read too, so it must still be masked.
			expected: false,
		},
		{
			name:  "comma-separated with system schema",
			query: "SELECT * FROM users, information_schema.tables",
			// A user table is read too, so it must still be masked.
			expected: false,
		},
		{
			name:     "subquery with system schema",
			query:    "SELECT * FROM (SELECT * FROM information_schema.tables) AS t",
			expected: true,
		},
		{
			name:     "case insensitive - uppercase",
			query:    "SELECT * FROM INFORMATION_SCHEMA.TABLES",
			expected: true,
		},
		{
			name:     "case insensitive - mixed case",
			query:    "SELECT * FROM Information_Schema.Tables",
			expected: true,
		},
		{
			name: "newlines in query",
			query: `
SELECT table_name as "pure_name",
  table_schema as "schema_name",
  MD5(view_definition) as "hash_code"
FROM
  information_schema.views
WHERE table_schema != 'information_schema'`,
			expected: true,
		},
		{
			name:     "tabs and newlines",
			query:    "SELECT\t*\nFROM\n\tinformation_schema.tables\nWHERE\ttable_schema = 'public'",
			expected: true,
		},
		{
			name:     "multiple spaces",
			query:    "SELECT   *   FROM    information_schema.tables",
			expected: true,
		},
		{
			name:     "pg_constraint without schema prefix",
			query:    "SELECT * FROM pg_constraint WHERE conname = 'my_fk'",
			expected: true,
		},
		{
			name:     "pg_namespace without schema prefix",
			query:    "SELECT * FROM pg_namespace WHERE nspname = 'public'",
			expected: true,
		},
		{
			name:     "pg_class without schema prefix",
			query:    "SELECT relname FROM pg_class WHERE relkind = 'r'",
			expected: true,
		},
		{
			name:  "JOIN with pg_constraint",
			query: "SELECT * FROM users u JOIN pg_constraint c ON true",
			// A user table is read too, so it must still be masked.
			expected: false,
		},
		{
			name:  "comma-separated with pg_namespace",
			query: "SELECT * FROM users, pg_namespace WHERE users.schema_id = pg_namespace.oid",
			// A user table is read too, so it must still be masked.
			expected: false,
		},
		{
			name:     "pg_catalog.pg_constraint (qualified)",
			query:    "SELECT * FROM pg_catalog.pg_constraint",
			expected: true,
		},
		{
			name:     "pg_database without schema prefix",
			query:    "SELECT datname FROM pg_database WHERE datname = 'mydb'",
			expected: true,
		},

		// Regular user queries that should NOT be skipped
		{
			name:     "regular user table",
			query:    "SELECT * FROM users",
			expected: false,
		},
		{
			name:     "qualified user table",
			query:    "SELECT * FROM public.users",
			expected: false,
		},
		{
			name:     "JOIN user tables",
			query:    "SELECT * FROM users JOIN orders ON users.id = orders.user_id",
			expected: false,
		},
		{
			name:     "table name contains 'information'",
			query:    "SELECT * FROM user_information",
			expected: false,
		},
		{
			name:     "table name contains 'schema'",
			query:    "SELECT * FROM schema_migrations",
			expected: false,
		},
		{
			name:     "CTE with user tables",
			query:    "WITH active_users AS (SELECT * FROM users) SELECT * FROM active_users",
			expected: false,
		},
		{
			name:     "user table with pg_ prefix (not system table)",
			query:    "SELECT * FROM pg_my_custom_table",
			expected: false,
		},
		{
			name:     "table name contains constraint but not pg_constraint",
			query:    "SELECT * FROM my_constraint_table",
			expected: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			result := shouldSkipMasking(tc.query)
			if result != tc.expected {
				t.Errorf("shouldSkipMasking(%q) = %v, expected %v",
					tc.query, result, tc.expected)
			}
		})
	}
}

func TestShouldSkipMasking_EdgeCases(t *testing.T) {
	// Test edge cases
	testCases := []struct {
		name     string
		query    string
		expected bool
	}{
		{
			name:     "empty query",
			query:    "",
			expected: false,
		},
		{
			name:     "whitespace only",
			query:    "   \n\t  ",
			expected: false,
		},
		{
			name:     "non-SELECT query",
			query:    "INSERT INTO users (name) VALUES ('test')",
			expected: false,
		},
		{
			name:     "system schema in string literal (should not skip)",
			query:    "SELECT * FROM users WHERE notes = 'information_schema'",
			expected: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			result := shouldSkipMasking(tc.query)
			if result != tc.expected {
				t.Errorf("shouldSkipMasking(%q) = %v, expected %v",
					tc.query, result, tc.expected)
			}
		})
	}
}
