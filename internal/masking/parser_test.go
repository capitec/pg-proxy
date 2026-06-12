package masking

import (
	"testing"
)

func TestParseSelect(t *testing.T) {
	p := NewParser()

	tests := []struct {
		name       string
		sql        string
		wantCols   int
		wantTables int
		wantStar   bool
		wantErr    bool
	}{
		{
			name:       "simple select",
			sql:        "SELECT id, name, email FROM users",
			wantCols:   3,
			wantTables: 1,
			wantStar:   false,
		},
		{
			name:       "select star",
			sql:        "SELECT * FROM users",
			wantCols:   1,
			wantTables: 1,
			wantStar:   true,
		},
		{
			name:       "qualified columns",
			sql:        "SELECT u.id, u.name FROM users u",
			wantCols:   2,
			wantTables: 1,
		},
		{
			name:       "with alias",
			sql:        "SELECT email AS user_email FROM users",
			wantCols:   1,
			wantTables: 1,
		},
		{
			name:       "join query",
			sql:        "SELECT u.name, o.amount FROM users u JOIN orders o ON u.id = o.user_id",
			wantCols:   2,
			wantTables: 2,
		},
		{
			name:       "schema qualified",
			sql:        "SELECT id FROM public.users",
			wantCols:   1,
			wantTables: 1,
		},
		{
			name:    "not a select",
			sql:     "INSERT INTO users (name) VALUES ('test')",
			wantErr: true,
		},
		{
			name:    "invalid sql",
			sql:     "SELECTT bad syntax",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			parsed, err := p.ParseSelect(tt.sql)
			if tt.wantErr {
				if err == nil {
					t.Errorf("expected error but got none")
				}
				return
			}
			if err != nil {
				t.Errorf("unexpected error: %v", err)
				return
			}

			if len(parsed.Columns) != tt.wantCols {
				t.Errorf("got %d columns, want %d", len(parsed.Columns), tt.wantCols)
			}
			if len(parsed.Tables) != tt.wantTables {
				t.Errorf("got %d tables, want %d", len(parsed.Tables), tt.wantTables)
			}
			if parsed.HasStar != tt.wantStar {
				t.Errorf("got HasStar=%v, want %v", parsed.HasStar, tt.wantStar)
			}
		})
	}
}

func TestColumnRefExtraction(t *testing.T) {
	p := NewParser()

	sql := "SELECT id, u.name AS username, email FROM users u"
	parsed, err := p.ParseSelect(sql)
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}

	if len(parsed.Columns) != 3 {
		t.Fatalf("expected 3 columns, got %d", len(parsed.Columns))
	}

	// Check first column (id)
	if parsed.Columns[0].Column != "id" {
		t.Errorf("column 0: expected 'id', got '%s'", parsed.Columns[0].Column)
	}

	// Check second column (u.name AS username)
	if parsed.Columns[1].Column != "name" {
		t.Errorf("column 1: expected 'name', got '%s'", parsed.Columns[1].Column)
	}
	if parsed.Columns[1].Alias != "username" {
		t.Errorf("column 1: expected alias 'username', got '%s'", parsed.Columns[1].Alias)
	}
	// Table should be resolved from alias 'u' to 'users'
	if parsed.Columns[1].Table != "users" {
		t.Errorf("column 1: expected table 'users', got '%s'", parsed.Columns[1].Table)
	}

	// Check third column (email)
	if parsed.Columns[2].Column != "email" {
		t.Errorf("column 2: expected 'email', got '%s'", parsed.Columns[2].Column)
	}
}

func TestTableAlias(t *testing.T) {
	p := NewParser()

	sql := "SELECT u.name, u.email FROM users AS u"
	parsed, err := p.ParseSelect(sql)
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}

	if len(parsed.Tables) != 1 {
		t.Fatalf("expected 1 table, got %d", len(parsed.Tables))
	}

	if parsed.Tables[0].Table != "users" {
		t.Errorf("expected table 'users', got '%s'", parsed.Tables[0].Table)
	}
	if parsed.Tables[0].Alias != "u" {
		t.Errorf("expected alias 'u', got '%s'", parsed.Tables[0].Alias)
	}
}

func TestSelectStarWithTable(t *testing.T) {
	p := NewParser()

	sql := "SELECT u.* FROM users u"
	parsed, err := p.ParseSelect(sql)
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}

	if !parsed.HasStar {
		t.Error("expected HasStar to be true")
	}

	if len(parsed.Columns) != 1 {
		t.Fatalf("expected 1 column, got %d", len(parsed.Columns))
	}

	// Table should be resolved from alias 'u' to 'users'
	if parsed.Columns[0].Table != "users" {
		t.Errorf("expected table 'users', got '%s'", parsed.Columns[0].Table)
	}
}

func TestJoinExtraction(t *testing.T) {
	p := NewParser()

	sql := `
		SELECT u.name, o.total, p.name AS product_name
		FROM users u
		JOIN orders o ON u.id = o.user_id
		LEFT JOIN products p ON o.product_id = p.id
	`
	parsed, err := p.ParseSelect(sql)
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}

	if len(parsed.Tables) != 3 {
		t.Errorf("expected 3 tables, got %d", len(parsed.Tables))
	}

	// Verify table names
	tableNames := make(map[string]bool)
	for _, tbl := range parsed.Tables {
		tableNames[tbl.Table] = true
	}
	for _, expected := range []string{"users", "orders", "products"} {
		if !tableNames[expected] {
			t.Errorf("missing table: %s", expected)
		}
	}
}

func TestIsSelectQuery(t *testing.T) {
	p := NewParser()

	tests := []struct {
		sql    string
		expect bool
	}{
		{"SELECT * FROM users", true},
		{"select id from users", true},
		{"WITH cte AS (SELECT 1) SELECT * FROM cte", true},
		{"INSERT INTO users VALUES (1)", false},
		{"UPDATE users SET name = 'test'", false},
		{"DELETE FROM users", false},
		{"CREATE TABLE test (id int)", false},
		{"DROP TABLE users", false},
		{"EXPLAIN SELECT * FROM users", false},
	}

	for _, tt := range tests {
		t.Run(tt.sql, func(t *testing.T) {
			result := p.IsSelectQuery(tt.sql)
			if result != tt.expect {
				t.Errorf("IsSelectQuery(%q) = %v, want %v", tt.sql, result, tt.expect)
			}
		})
	}
}

func TestExpressionHandling(t *testing.T) {
	p := NewParser()

	sql := "SELECT id, UPPER(name) AS upper_name, first_name || ' ' || last_name AS full_name FROM users"
	parsed, err := p.ParseSelect(sql)
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}

	if len(parsed.Columns) != 3 {
		t.Fatalf("expected 3 columns, got %d", len(parsed.Columns))
	}

	// First column should be a simple column ref
	if parsed.Columns[0].Column != "id" {
		t.Errorf("column 0: expected 'id', got '%s'", parsed.Columns[0].Column)
	}

	// Second should be marked as expression
	if parsed.Columns[1].Column != "(expression)" {
		t.Errorf("column 1: expected '(expression)', got '%s'", parsed.Columns[1].Column)
	}
	if parsed.Columns[1].Alias != "upper_name" {
		t.Errorf("column 1: expected alias 'upper_name', got '%s'", parsed.Columns[1].Alias)
	}
}

// TestComprehensiveQueryPatterns tests all the SQL patterns from our test suite
func TestComprehensiveQueryPatterns(t *testing.T) {
	p := NewParser()

	tests := []struct {
		name       string
		sql        string
		wantCols   int
		wantTables int
		wantStar   bool
		wantCTE    bool
		wantErr    bool
		checkCols  []struct {
			idx    int
			col    string
			table  string
			alias  string
			isStar bool
		}
	}{
		// Basic queries
		{
			name:       "1. Simple SELECT",
			sql:        "SELECT id, email, username FROM users LIMIT 3",
			wantCols:   3,
			wantTables: 1,
			checkCols: []struct {
				idx    int
				col    string
				table  string
				alias  string
				isStar bool
			}{
				{0, "id", "", "", false},
				{1, "email", "", "", false},
				{2, "username", "", "", false},
			},
		},
		{
			name:       "2. SELECT *",
			sql:        "SELECT * FROM users LIMIT 3",
			wantCols:   1,
			wantTables: 1,
			wantStar:   true,
		},
		{
			name:       "4. Table alias",
			sql:        "SELECT u.id, u.email, u.username FROM users u LIMIT 3",
			wantCols:   3,
			wantTables: 1,
			checkCols: []struct {
				idx    int
				col    string
				table  string
				alias  string
				isStar bool
			}{
				{0, "id", "users", "", false},
				{1, "email", "users", "", false},
				{2, "username", "users", "", false},
			},
		},
		{
			name:       "5. Column alias",
			sql:        "SELECT email AS user_email, username AS user_name FROM users LIMIT 3",
			wantCols:   2,
			wantTables: 1,
			checkCols: []struct {
				idx    int
				col    string
				table  string
				alias  string
				isStar bool
			}{
				{0, "email", "", "user_email", false},
				{1, "username", "", "user_name", false},
			},
		},
		{
			name:       "6. Table and column alias",
			sql:        "SELECT u.email AS e, u.username AS n FROM users u LIMIT 3",
			wantCols:   2,
			wantTables: 1,
			checkCols: []struct {
				idx    int
				col    string
				table  string
				alias  string
				isStar bool
			}{
				{0, "email", "users", "e", false},
				{1, "username", "users", "n", false},
			},
		},
		// JOIN queries
		{
			name:       "7. Simple JOIN",
			sql:        "SELECT u.id, u.email, o.id AS order_id, o.total_amount FROM users u JOIN orders o ON u.id = o.user_id LIMIT 5",
			wantCols:   4,
			wantTables: 2,
			checkCols: []struct {
				idx    int
				col    string
				table  string
				alias  string
				isStar bool
			}{
				{0, "id", "users", "", false},
				{1, "email", "users", "", false},
				{2, "id", "orders", "order_id", false},
				{3, "total_amount", "orders", "", false},
			},
		},
		{
			name:       "8. LEFT JOIN",
			sql:        "SELECT u.email, o.total_amount FROM users u LEFT JOIN orders o ON u.id = o.user_id LIMIT 5",
			wantCols:   2,
			wantTables: 2,
		},
		{
			name:       "9. Multiple JOINs",
			sql:        "SELECT u.email, o.total_amount, p.name AS product_name FROM users u JOIN orders o ON u.id = o.user_id JOIN order_items oi ON o.id = oi.order_id JOIN products p ON oi.product_id = p.id LIMIT 5",
			wantCols:   3,
			wantTables: 4,
		},
		{
			name:       "10. JOIN with table.*",
			sql:        "SELECT u.*, o.total_amount FROM users u JOIN orders o ON u.id = o.user_id LIMIT 3",
			wantCols:   2,
			wantTables: 2,
			wantStar:   true,
		},
		// Aggregations
		{
			name:       "11. COUNT",
			sql:        "SELECT COUNT(*) FROM users",
			wantCols:   1,
			wantTables: 1,
		},
		{
			name:       "12. GROUP BY with aggregate",
			sql:        "SELECT u.id, u.email, COUNT(o.id) AS order_count FROM users u LEFT JOIN orders o ON u.id = o.user_id GROUP BY u.id, u.email LIMIT 5",
			wantCols:   3,
			wantTables: 2,
		},
		// Subqueries
		{
			name:       "14. Subquery in WHERE",
			sql:        "SELECT id, email FROM users WHERE id IN (SELECT user_id FROM orders WHERE total_amount > 100) LIMIT 5",
			wantCols:   2,
			wantTables: 1, // Subquery in WHERE doesn't add to main tables
		},
		// Expressions
		{
			name:       "16. CASE expression",
			sql:        "SELECT id, email, CASE WHEN is_active THEN 'Active' ELSE 'Inactive' END AS status FROM users LIMIT 5",
			wantCols:   3,
			wantTables: 1,
		},
		{
			name:       "17. COALESCE",
			sql:        "SELECT id, COALESCE(email, 'no-email') AS email_display FROM users LIMIT 5",
			wantCols:   2,
			wantTables: 1,
		},
		// Complex queries
		{
			name:       "23. CTE",
			sql:        "WITH active_users AS (SELECT id, email FROM users WHERE is_active = true) SELECT * FROM active_users LIMIT 5",
			wantCols:   1,
			wantTables: 1,
			wantStar:   true,
			wantCTE:    true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			parsed, err := p.ParseSelect(tt.sql)
			if tt.wantErr {
				if err == nil {
					t.Error("expected error but got none")
				}
				return
			}
			if err != nil {
				t.Fatalf("parse error: %v", err)
			}

			if len(parsed.Columns) != tt.wantCols {
				t.Errorf("columns: got %d, want %d", len(parsed.Columns), tt.wantCols)
			}
			if len(parsed.Tables) != tt.wantTables {
				t.Errorf("tables: got %d, want %d", len(parsed.Tables), tt.wantTables)
			}
			if parsed.HasStar != tt.wantStar {
				t.Errorf("HasStar: got %v, want %v", parsed.HasStar, tt.wantStar)
			}
			if parsed.IsCTE != tt.wantCTE {
				t.Errorf("IsCTE: got %v, want %v", parsed.IsCTE, tt.wantCTE)
			}

			// Check specific column details
			for _, check := range tt.checkCols {
				if check.idx >= len(parsed.Columns) {
					t.Errorf("column %d: index out of range", check.idx)
					continue
				}
				col := parsed.Columns[check.idx]
				if col.Column != check.col {
					t.Errorf("column %d: name got %q, want %q", check.idx, col.Column, check.col)
				}
				if check.table != "" && col.Table != check.table {
					t.Errorf("column %d: table got %q, want %q", check.idx, col.Table, check.table)
				}
				if check.alias != "" && col.Alias != check.alias {
					t.Errorf("column %d: alias got %q, want %q", check.idx, col.Alias, check.alias)
				}
			}
		})
	}
}

// TestTableAliasResolution verifies that table aliases are properly resolved
func TestTableAliasResolution(t *testing.T) {
	p := NewParser()

	tests := []struct {
		name           string
		sql            string
		colIdx         int
		wantTable      string
		wantTableAlias string
	}{
		{
			name:           "alias u resolves to users",
			sql:            "SELECT u.email FROM users u",
			colIdx:         0,
			wantTable:      "users",
			wantTableAlias: "u",
		},
		{
			name:           "no alias - table name used directly",
			sql:            "SELECT users.email FROM users",
			colIdx:         0,
			wantTable:      "users",
			wantTableAlias: "users",
		},
		{
			name:           "join alias resolution",
			sql:            "SELECT u.email, o.total_amount FROM users u JOIN orders o ON u.id = o.user_id",
			colIdx:         1,
			wantTable:      "orders",
			wantTableAlias: "o",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			parsed, err := p.ParseSelect(tt.sql)
			if err != nil {
				t.Fatalf("parse error: %v", err)
			}

			if tt.colIdx >= len(parsed.Columns) {
				t.Fatalf("column index %d out of range", tt.colIdx)
			}

			col := parsed.Columns[tt.colIdx]
			if col.Table != tt.wantTable {
				t.Errorf("Table: got %q, want %q", col.Table, tt.wantTable)
			}
			if col.TableAlias != tt.wantTableAlias {
				t.Errorf("TableAlias: got %q, want %q", col.TableAlias, tt.wantTableAlias)
			}
		})
	}
}
