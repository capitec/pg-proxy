package masking

import (
	"testing"
)

func TestASTRewriter_SimpleSelect(t *testing.T) {
	// Create test metadata
	metadata := &MaskingMetadata{
		KnownTables: map[string]*TableMaskingInfo{
			"public.users": {
				Schema:     "public",
				Name:       "users",
				AllColumns: []string{"id", "email", "username"},
				Columns: map[string]*ColumnMaskingInfo{
					"id":       {Name: "id", Sensitive: false},
					"email":    {Name: "email", Sensitive: true, MaskType: MaskEmail},
					"username": {Name: "username", Sensitive: true, MaskType: MaskFirstNChars},
				},
			},
		},
		UnknownTableBehavior: "passthrough",
	}

	rewriter := NewASTRewriter(metadata)

	tests := []struct {
		name     string
		input    string
		wantMask bool
	}{
		{
			name:     "simple select with email",
			input:    "SELECT id, email FROM users",
			wantMask: true,
		},
		{
			name:     "select with table alias",
			input:    "SELECT u.id, u.email FROM users u",
			wantMask: true,
		},
		{
			name:     "select non-sensitive only",
			input:    "SELECT id FROM users",
			wantMask: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := rewriter.Rewrite(tt.input)

			if result.Error != nil {
				t.Errorf("Rewrite() error = %v", result.Error)
				return
			}

			if result.WasRewritten != tt.wantMask {
				t.Errorf("WasRewritten = %v, want %v", result.WasRewritten, tt.wantMask)
			}

			if tt.wantMask {
				t.Logf("Original: %s", result.OriginalQuery)
				t.Logf("Rewritten: %s", result.RewrittenQuery)

				if result.RewrittenQuery == result.OriginalQuery {
					t.Errorf("Query was not rewritten")
				}
			}
		})
	}
}

func TestASTRewriter_JoinQuery(t *testing.T) {
	// Create test metadata with two tables
	metadata := &MaskingMetadata{
		KnownTables: map[string]*TableMaskingInfo{
			"public.users": {
				Schema:     "public",
				Name:       "users",
				AllColumns: []string{"id", "email", "username"},
				Columns: map[string]*ColumnMaskingInfo{
					"id":       {Name: "id", Sensitive: false},
					"email":    {Name: "email", Sensitive: true, MaskType: MaskEmail},
					"username": {Name: "username", Sensitive: true, MaskType: MaskFirstNChars},
				},
			},
			"public.orders": {
				Schema:     "public",
				Name:       "orders",
				AllColumns: []string{"id", "user_id", "total_amount"},
				Columns: map[string]*ColumnMaskingInfo{
					"id":           {Name: "id", Sensitive: false},
					"user_id":      {Name: "user_id", Sensitive: false},
					"total_amount": {Name: "total_amount", Sensitive: true, MaskType: MaskFull},
				},
			},
		},
		UnknownTableBehavior: "passthrough",
	}

	rewriter := NewASTRewriter(metadata)

	tests := []struct {
		name     string
		input    string
		wantMask bool
		wantCols int // expected number of masked columns
	}{
		{
			name:     "join with aliases",
			input:    "SELECT u.id, u.email, o.total_amount FROM users u JOIN orders o ON u.id = o.user_id",
			wantMask: true,
			wantCols: 2, // email and total_amount
		},
		{
			name:     "join non-sensitive",
			input:    "SELECT u.id, o.id FROM users u JOIN orders o ON u.id = o.user_id",
			wantMask: false,
			wantCols: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := rewriter.Rewrite(tt.input)

			if result.Error != nil {
				t.Errorf("Rewrite() error = %v", result.Error)
				return
			}

			if result.WasRewritten != tt.wantMask {
				t.Errorf("WasRewritten = %v, want %v", result.WasRewritten, tt.wantMask)
			}

			if len(result.MaskedColumns) != tt.wantCols {
				t.Errorf("MaskedColumns count = %d, want %d", len(result.MaskedColumns), tt.wantCols)
			}

			t.Logf("Original: %s", result.OriginalQuery)
			t.Logf("Rewritten: %s", result.RewrittenQuery)
			t.Logf("Masked columns: %v", result.MaskedColumns)
		})
	}
}

func TestASTRewriter_CTESimple(t *testing.T) {
	// Create test metadata
	metadata := &MaskingMetadata{
		KnownTables: map[string]*TableMaskingInfo{
			"public.users": {
				Schema:     "public",
				Name:       "users",
				AllColumns: []string{"id", "email", "username", "is_active"},
				Columns: map[string]*ColumnMaskingInfo{
					"id":        {Name: "id", Sensitive: false},
					"email":     {Name: "email", Sensitive: true, MaskType: MaskEmail},
					"username":  {Name: "username", Sensitive: true, MaskType: MaskFirstNChars, Params: map[string]any{"n": 3}},
					"is_active": {Name: "is_active", Sensitive: false},
				},
			},
		},
		UnknownTableBehavior: "passthrough",
	}

	rewriter := NewASTRewriter(metadata)

	tests := []struct {
		name     string
		input    string
		wantMask bool
		wantCols int
		wantErr  bool
	}{
		{
			name:     "simple CTE with sensitive column",
			input:    "WITH active_users AS (SELECT id, email FROM users WHERE is_active = true) SELECT id, email FROM active_users",
			wantMask: true,
			wantCols: 1, // email in CTE body
		},
		{
			name:     "CTE with SELECT * in main query",
			input:    "WITH user_data AS (SELECT id, email FROM users) SELECT * FROM user_data",
			wantMask: true,
			wantCols: 1, // email masked in CTE
		},
		{
			name:     "CTE with non-sensitive columns only",
			input:    "WITH user_ids AS (SELECT id FROM users) SELECT id FROM user_ids",
			wantMask: false,
			wantCols: 0,
		},
		{
			name:     "CTE with column alias",
			input:    "WITH user_emails AS (SELECT id, email AS user_email FROM users) SELECT id, user_email FROM user_emails",
			wantMask: true,
			wantCols: 1,
		},
		{
			name:     "multiple CTEs",
			input:    "WITH cte1 AS (SELECT id, email FROM users), cte2 AS (SELECT id, username FROM users) SELECT c1.id, c1.email, c2.username FROM cte1 c1 JOIN cte2 c2 ON c1.id = c2.id",
			wantMask: true,
			wantCols: 2, // email and username
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := rewriter.Rewrite(tt.input)

			if tt.wantErr {
				if result.Error == nil {
					t.Errorf("expected error but got none")
				}
				return
			}

			if result.Error != nil {
				t.Errorf("Rewrite() error = %v", result.Error)
				return
			}

			if result.WasRewritten != tt.wantMask {
				t.Errorf("WasRewritten = %v, want %v", result.WasRewritten, tt.wantMask)
			}

			if len(result.MaskedColumns) != tt.wantCols {
				t.Errorf("MaskedColumns count = %d, want %d", len(result.MaskedColumns), tt.wantCols)
			}

			t.Logf("Original:  %s", result.OriginalQuery)
			t.Logf("Rewritten: %s", result.RewrittenQuery)
			t.Logf("Masked columns: %v", result.MaskedColumns)
		})
	}
}

func TestASTRewriter_CTERecursive(t *testing.T) {
	// Test with a table that has hierarchical data
	metadata := &MaskingMetadata{
		KnownTables: map[string]*TableMaskingInfo{
			"public.employees": {
				Schema:     "public",
				Name:       "employees",
				AllColumns: []string{"id", "name", "email", "manager_id"},
				Columns: map[string]*ColumnMaskingInfo{
					"id":         {Name: "id", Sensitive: false},
					"name":       {Name: "name", Sensitive: true, MaskType: MaskFirstNChars, Params: map[string]any{"n": 3}},
					"email":      {Name: "email", Sensitive: true, MaskType: MaskEmail},
					"manager_id": {Name: "manager_id", Sensitive: false},
				},
			},
		},
		UnknownTableBehavior: "passthrough",
	}

	rewriter := NewASTRewriter(metadata)

	// Recursive CTE
	input := `WITH RECURSIVE emp_tree AS (
		SELECT id, name, email, manager_id FROM employees WHERE manager_id IS NULL
		UNION ALL
		SELECT e.id, e.name, e.email, e.manager_id FROM employees e JOIN emp_tree et ON e.manager_id = et.id
	) SELECT id, name, email FROM emp_tree`

	result := rewriter.Rewrite(input)

	if result.Error != nil {
		t.Errorf("Rewrite() error = %v", result.Error)
		return
	}

	if !result.WasRewritten {
		t.Errorf("Expected query to be rewritten")
	}

	// Masking is applied at the source: name and email are masked in both
	// arms of the recursive CTE body, and the final SELECT only reads the
	// already-masked CTE output.
	if len(result.MaskedColumns) != 4 {
		t.Errorf("Expected 4 masked columns (name and email in each CTE arm), got %d", len(result.MaskedColumns))
	}

	t.Logf("Original:  %s", result.OriginalQuery)
	t.Logf("Rewritten: %s", result.RewrittenQuery)
	t.Logf("Masked columns: %v", result.MaskedColumns)
}

func TestASTRewriter_CTEWithJoin(t *testing.T) {
	// Test CTE that joins multiple tables
	metadata := &MaskingMetadata{
		KnownTables: map[string]*TableMaskingInfo{
			"public.users": {
				Schema:     "public",
				Name:       "users",
				AllColumns: []string{"id", "email", "username"},
				Columns: map[string]*ColumnMaskingInfo{
					"id":       {Name: "id", Sensitive: false},
					"email":    {Name: "email", Sensitive: true, MaskType: MaskEmail},
					"username": {Name: "username", Sensitive: false},
				},
			},
			"public.orders": {
				Schema:     "public",
				Name:       "orders",
				AllColumns: []string{"id", "user_id", "total_amount"},
				Columns: map[string]*ColumnMaskingInfo{
					"id":           {Name: "id", Sensitive: false},
					"user_id":      {Name: "user_id", Sensitive: false},
					"total_amount": {Name: "total_amount", Sensitive: true, MaskType: MaskFull},
				},
			},
		},
		UnknownTableBehavior: "passthrough",
	}

	rewriter := NewASTRewriter(metadata)

	input := `WITH user_orders AS (
		SELECT u.id, u.email, o.total_amount
		FROM users u JOIN orders o ON u.id = o.user_id
	) SELECT * FROM user_orders WHERE total_amount > 100`

	result := rewriter.Rewrite(input)

	if result.Error != nil {
		t.Errorf("Rewrite() error = %v", result.Error)
		return
	}

	if !result.WasRewritten {
		t.Errorf("Expected query to be rewritten")
	}

	// Should mask email and total_amount
	if len(result.MaskedColumns) != 2 {
		t.Errorf("Expected 2 masked columns, got %d", len(result.MaskedColumns))
	}

	t.Logf("Original:  %s", result.OriginalQuery)
	t.Logf("Rewritten: %s", result.RewrittenQuery)
	t.Logf("Masked columns: %v", result.MaskedColumns)
}
