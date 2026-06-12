package masking

import (
	"strings"
	"testing"
)

// buildTestMetadata creates test metadata with known tables
func buildTestMetadata() *MaskingMetadata {
	return &MaskingMetadata{
		KnownTables: map[string]*TableMaskingInfo{
			"public.users": {
				Schema: "public",
				Name:   "users",
				Columns: map[string]*ColumnMaskingInfo{
					"id":         {Name: "id", DataType: "integer", Sensitive: false},
					"email":      {Name: "email", DataType: "varchar", Sensitive: true, MaskType: MaskEmail},
					"first_name": {Name: "first_name", DataType: "varchar", Sensitive: true, MaskType: MaskFull},
					"last_name":  {Name: "last_name", DataType: "varchar", Sensitive: true, MaskType: MaskLastNChars, Params: map[string]any{"n": 3}},
					"phone":      {Name: "phone", DataType: "varchar", Sensitive: true, MaskType: MaskPhone},
					"created_at": {Name: "created_at", DataType: "timestamp", Sensitive: false},
				},
				AllColumns: []string{"id", "email", "first_name", "last_name", "phone", "created_at"},
			},
			"public.orders": {
				Schema: "public",
				Name:   "orders",
				Columns: map[string]*ColumnMaskingInfo{
					"id":         {Name: "id", DataType: "integer", Sensitive: false},
					"user_id":    {Name: "user_id", DataType: "integer", Sensitive: false},
					"total":      {Name: "total", DataType: "numeric", Sensitive: false},
					"created_at": {Name: "created_at", DataType: "timestamp", Sensitive: false},
				},
				AllColumns: []string{"id", "user_id", "total", "created_at"},
			},
		},
		InferencePatterns: []InferencePattern{
			{Pattern: `(?i)email`, LikelyMask: MaskEmail, Confidence: "high"},
			{Pattern: `(?i)phone`, LikelyMask: MaskPhone, Confidence: "high"},
		},
		UnknownTableBehavior: "llm_inference",
	}
}

func TestRewriter_KnownTableFastPath(t *testing.T) {
	meta := buildTestMetadata()
	rewriter := NewRewriter(meta)

	sql := "SELECT id, email, first_name FROM users"
	result := rewriter.Rewrite(sql)

	if result.Error != nil {
		t.Fatalf("unexpected error: %v", result.Error)
	}

	if !result.FullyMasked {
		t.Error("expected FullyMasked to be true for known table")
	}

	if len(result.UnknownTables) != 0 {
		t.Errorf("expected no unknown tables, got %d", len(result.UnknownTables))
	}

	if !result.WasRewritten {
		t.Error("expected query to be rewritten")
	}

	// Should have masked email and first_name
	if len(result.MaskedColumns) != 2 {
		t.Errorf("expected 2 masked columns, got %d", len(result.MaskedColumns))
	}

	// Verify masking expressions present (should have both CASE WHEN for email and '***' for first_name)
	hasCaseWhen := strings.Contains(result.RewrittenQuery, "CASE WHEN")
	hasFullMask := strings.Contains(result.RewrittenQuery, "'***'")
	if !hasCaseWhen && !hasFullMask {
		t.Errorf("expected masking expressions in: %s", result.RewrittenQuery)
	}
}

func TestRewriter_NoSensitiveColumns(t *testing.T) {
	meta := buildTestMetadata()
	rewriter := NewRewriter(meta)

	sql := "SELECT id, total FROM orders"
	result := rewriter.Rewrite(sql)

	if result.Error != nil {
		t.Fatalf("unexpected error: %v", result.Error)
	}

	if !result.FullyMasked {
		t.Error("expected FullyMasked to be true")
	}

	if result.WasRewritten {
		t.Error("expected query NOT to be rewritten (no sensitive columns)")
	}

	if len(result.MaskedColumns) != 0 {
		t.Errorf("expected 0 masked columns, got %d", len(result.MaskedColumns))
	}
}

func TestRewriter_UnknownTable(t *testing.T) {
	meta := buildTestMetadata()
	rewriter := NewRewriter(meta)

	sql := "SELECT id, data FROM unknown_table"
	result := rewriter.Rewrite(sql)

	// Should succeed but mark as needing LLM
	if result.FullyMasked {
		t.Error("expected FullyMasked to be false for unknown table")
	}

	if len(result.UnknownTables) != 1 {
		t.Errorf("expected 1 unknown table, got %d", len(result.UnknownTables))
	}

	if result.UnknownTables[0].Name != "unknown_table" {
		t.Errorf("expected unknown_table, got %s", result.UnknownTables[0].Name)
	}

	if result.NeedsLLM() != true {
		t.Error("expected NeedsLLM to be true")
	}
}

func TestRewriter_MixedTables(t *testing.T) {
	meta := buildTestMetadata()
	rewriter := NewRewriter(meta)

	sql := "SELECT u.email, u.id, a.data FROM users u JOIN audit_log a ON u.id = a.user_id"
	result := rewriter.Rewrite(sql)

	// Should partially mask users.email
	if len(result.MaskedColumns) < 1 {
		t.Errorf("expected at least 1 masked column, got %d", len(result.MaskedColumns))
	}

	// Should have unknown table
	if len(result.UnknownTables) != 1 {
		t.Errorf("expected 1 unknown table, got %d", len(result.UnknownTables))
	}

	if result.UnknownTables[0].Name != "audit_log" {
		t.Errorf("expected audit_log as unknown, got %s", result.UnknownTables[0].Name)
	}

	// Should need LLM for complete masking
	if !result.NeedsLLM() {
		t.Error("expected NeedsLLM to be true for mixed tables")
	}
}

func TestRewriter_SelectStar(t *testing.T) {
	meta := buildTestMetadata()
	rewriter := NewRewriter(meta)

	sql := "SELECT * FROM users"
	result := rewriter.Rewrite(sql)

	if result.Error != nil {
		t.Fatalf("unexpected error: %v", result.Error)
	}

	if !result.FullyMasked {
		t.Error("expected FullyMasked to be true")
	}

	// Should have expanded * and masked sensitive columns
	// users has: email, first_name, last_name, phone as sensitive
	if len(result.MaskedColumns) != 4 {
		t.Errorf("expected 4 masked columns, got %d", len(result.MaskedColumns))
	}

	// Verify * was expanded (no * in rewritten query except in masking expressions)
	if strings.Contains(result.RewrittenQuery, "SELECT *") {
		t.Errorf("SELECT * should have been expanded: %s", result.RewrittenQuery)
	}
}

func TestRewriter_SelectStarUnknownTable(t *testing.T) {
	meta := buildTestMetadata()
	rewriter := NewRewriter(meta)

	sql := "SELECT * FROM unknown_table"
	result := rewriter.Rewrite(sql)

	// Should fail - can't expand * for unknown table
	if result.Error == nil {
		t.Error("expected error for SELECT * on unknown table")
	}
}

func TestRewriter_TableAlias(t *testing.T) {
	meta := buildTestMetadata()
	rewriter := NewRewriter(meta)

	sql := "SELECT u.email, u.id FROM users AS u"
	result := rewriter.Rewrite(sql)

	if result.Error != nil {
		t.Fatalf("unexpected error: %v", result.Error)
	}

	if !result.WasRewritten {
		t.Error("expected query to be rewritten")
	}

	// Should have masked email
	if len(result.MaskedColumns) != 1 {
		t.Errorf("expected 1 masked column, got %d", len(result.MaskedColumns))
	}

	if result.MaskedColumns[0].Column != "email" {
		t.Errorf("expected email to be masked, got %s", result.MaskedColumns[0].Column)
	}
}

func TestRewriter_Join(t *testing.T) {
	meta := buildTestMetadata()
	rewriter := NewRewriter(meta)

	sql := "SELECT u.email, o.total FROM users u JOIN orders o ON u.id = o.user_id"
	result := rewriter.Rewrite(sql)

	if result.Error != nil {
		t.Fatalf("unexpected error: %v", result.Error)
	}

	if !result.FullyMasked {
		t.Error("expected FullyMasked to be true (both tables known)")
	}

	// Only email should be masked (orders.total is not sensitive)
	if len(result.MaskedColumns) != 1 {
		t.Errorf("expected 1 masked column, got %d", len(result.MaskedColumns))
	}
}

func TestRewriter_NonSelect(t *testing.T) {
	meta := buildTestMetadata()
	rewriter := NewRewriter(meta)

	tests := []string{
		"INSERT INTO users (email) VALUES ('test@example.com')",
		"UPDATE users SET email = 'new@example.com'",
		"DELETE FROM users WHERE id = 1",
	}

	for _, sql := range tests {
		result := rewriter.Rewrite(sql)

		if result.WasRewritten {
			t.Errorf("non-SELECT should not be rewritten: %s", sql)
		}

		if result.RewrittenQuery != sql {
			t.Errorf("non-SELECT should be unchanged: %s", sql)
		}

		if !result.FullyMasked {
			t.Errorf("non-SELECT should be marked as FullyMasked: %s", sql)
		}
	}
}

func TestRewriter_PreservesAlias(t *testing.T) {
	meta := buildTestMetadata()
	rewriter := NewRewriter(meta)

	sql := "SELECT email AS user_email, first_name AS fname FROM users"
	result := rewriter.Rewrite(sql)

	if result.Error != nil {
		t.Fatalf("unexpected error: %v", result.Error)
	}

	// Aliases should be preserved
	if !strings.Contains(result.RewrittenQuery, "AS user_email") && !strings.Contains(result.RewrittenQuery, "AS \"user_email\"") {
		t.Errorf("alias user_email should be preserved: %s", result.RewrittenQuery)
	}

	if !strings.Contains(result.RewrittenQuery, "AS fname") && !strings.Contains(result.RewrittenQuery, "AS \"fname\"") {
		t.Errorf("alias fname should be preserved: %s", result.RewrittenQuery)
	}
}
