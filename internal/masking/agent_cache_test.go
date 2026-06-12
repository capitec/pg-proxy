package masking

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestCacheInferenceResults_TableNameNormalization(t *testing.T) {
	// Test that we correctly handle different table name formats from LLM responses

	unknownTables := []UnknownTableInfo{
		{
			Schema:  "public",
			Name:    "users",
			Columns: []string{"id", "email", "name"},
		},
		{
			Schema:  "staging",
			Name:    "orders",
			Columns: []string{"id", "user_id", "total"},
		},
	}

	testCases := []struct {
		name          string
		llmTableName  string
		expectedMatch *UnknownTableInfo
	}{
		{
			name:          "exact match - just table name",
			llmTableName:  "users",
			expectedMatch: &unknownTables[0],
		},
		{
			name:          "exact match - qualified name",
			llmTableName:  "public.users",
			expectedMatch: &unknownTables[0],
		},
		{
			name:          "case insensitive - uppercase",
			llmTableName:  "USERS",
			expectedMatch: &unknownTables[0],
		},
		{
			name:          "case insensitive - mixed case",
			llmTableName:  "Public.Users",
			expectedMatch: &unknownTables[0],
		},
		{
			name:          "non-public schema - qualified",
			llmTableName:  "staging.orders",
			expectedMatch: &unknownTables[1],
		},
		{
			name:          "non-public schema - unqualified (should not match)",
			llmTableName:  "orders",
			expectedMatch: nil, // Will try public.orders first, which doesn't exist
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// Build table map (same as cacheInferenceResults does)
			tableMap := make(map[string]*UnknownTableInfo)
			for i := range unknownTables {
				utable := &unknownTables[i]
				if utable.Schema == "public" || utable.Schema == "" {
					tableMap[utable.Name] = utable
					tableMap[strings.ToLower(utable.Name)] = utable
				}
				if utable.Schema != "" {
					tableMap[utable.Schema+"."+utable.Name] = utable
					tableMap[strings.ToLower(utable.Schema+"."+utable.Name)] = utable
				}
			}

			// Simulate findTable function
			findTable := func(llmTableName string) *UnknownTableInfo {
				// Try exact match first
				if t := tableMap[llmTableName]; t != nil {
					return t
				}
				// Try lowercase
				if t := tableMap[strings.ToLower(llmTableName)]; t != nil {
					return t
				}
				// Try with "public." prefix if not already qualified
				if !strings.Contains(llmTableName, ".") {
					if t := tableMap["public."+llmTableName]; t != nil {
						return t
					}
					if t := tableMap[strings.ToLower("public."+llmTableName)]; t != nil {
						return t
					}
				}
				return nil
			}

			result := findTable(tc.llmTableName)

			if tc.expectedMatch == nil {
				if result != nil {
					t.Errorf("expected no match for %q, but got table %s.%s",
						tc.llmTableName, result.Schema, result.Name)
				}
			} else {
				if result == nil {
					t.Errorf("expected match for %q to table %s.%s, but got nil",
						tc.llmTableName, tc.expectedMatch.Schema, tc.expectedMatch.Name)
				} else if result.Schema != tc.expectedMatch.Schema || result.Name != tc.expectedMatch.Name {
					t.Errorf("expected match for %q to table %s.%s, but got %s.%s",
						tc.llmTableName,
						tc.expectedMatch.Schema, tc.expectedMatch.Name,
						result.Schema, result.Name)
				}
			}
		})
	}
}

func TestCacheInferenceResults_MetadataHashConsistency(t *testing.T) {
	// Test that metadata hash is computed the same way when caching and retrieving

	schema := "public"
	table := "users"
	columns := []string{"id", "email", "name"}

	// Compute hash as done in applyCachedInference (when checking cache)
	columnTypes1 := make(map[string]string)
	for _, colName := range columns {
		columnTypes1[colName] = "unknown"
	}
	hash1 := ComputeTableMetadataHash(schema, table, columnTypes1)

	// Compute hash as done in cacheInferenceResults (when saving cache)
	columnTypes2 := make(map[string]string)
	for _, colName := range columns {
		columnTypes2[colName] = "unknown"
	}
	hash2 := ComputeTableMetadataHash(schema, table, columnTypes2)

	if hash1 != hash2 {
		t.Errorf("metadata hashes don't match!\nOn retrieval: %s\nOn caching: %s", hash1, hash2)
	}

	// Verify hash changes if columns change
	columnTypes3 := make(map[string]string)
	for _, colName := range []string{"id", "email", "name", "created_at"} {
		columnTypes3[colName] = "unknown"
	}
	hash3 := ComputeTableMetadataHash(schema, table, columnTypes3)

	if hash1 == hash3 {
		t.Errorf("metadata hash should change when columns change, but got same hash: %s", hash1)
	}
}

func TestNormalizeTableName(t *testing.T) {
	testCases := []struct {
		input         string
		defaultSchema string
		expected      string
	}{
		{"users", "public", "public.users"},
		{"Users", "public", "public.users"},
		{"USERS", "public", "public.users"},
		{"public.users", "public", "public.users"},
		{"Public.Users", "public", "public.users"},
		{"staging.orders", "public", "staging.orders"},
		{"orders", "staging", "staging.orders"},
	}

	for _, tc := range testCases {
		t.Run(tc.input, func(t *testing.T) {
			result := normalizeTableName(tc.input, tc.defaultSchema)
			if result != tc.expected {
				t.Errorf("normalizeTableName(%q, %q) = %q, expected %q",
					tc.input, tc.defaultSchema, result, tc.expected)
			}
		})
	}
}

func TestInferenceCache_EndToEnd(t *testing.T) {
	// Simulate a full cache cycle: save -> retrieve
	ctx := context.Background()
	cache := NewMemoryInferenceCache()

	schema := "public"
	table := "users"
	columns := []string{"id", "email", "name"}

	// Compute metadata hash
	columnTypes := make(map[string]string)
	for _, col := range columns {
		columnTypes[col] = "unknown"
	}
	metadataHash := ComputeTableMetadataHash(schema, table, columnTypes)

	// Create inference result
	inference := &InferredTableMasking{
		Schema: schema,
		Table:  table,
		Columns: map[string]*InferredColumnMask{
			"email": {
				ColumnName:  "email",
				IsSensitive: true,
				MaskType:    MaskEmail,
				Reason:      "PII",
			},
			"name": {
				ColumnName:  "name",
				IsSensitive: true,
				MaskType:    MaskFull,
				Reason:      "PII",
			},
			"id": {
				ColumnName:  "id",
				IsSensitive: false,
				Reason:      "Non-sensitive identifier",
			},
		},
		MetadataHash: metadataHash,
		InferredAt:   time.Now(),
	}

	// Cache it
	err := cache.Set(ctx, "testdb", schema, table, metadataHash, inference, DefaultInferenceCacheTTL)
	if err != nil {
		t.Fatalf("failed to cache: %v", err)
	}

	// Retrieve it
	cached, err := cache.Get(ctx, "testdb", schema, table, metadataHash)
	if err != nil {
		t.Fatalf("failed to retrieve from cache: %v", err)
	}
	if cached == nil {
		t.Fatal("cache returned nil, expected hit")
	}

	// Verify contents
	if cached.Schema != schema {
		t.Errorf("expected schema %q, got %q", schema, cached.Schema)
	}
	if cached.Table != table {
		t.Errorf("expected table %q, got %q", table, cached.Table)
	}
	if len(cached.Columns) != 3 {
		t.Errorf("expected 3 columns, got %d", len(cached.Columns))
	}

	// Verify email column
	emailCol := cached.Columns["email"]
	if emailCol == nil {
		t.Fatal("email column not found")
	}
	if !emailCol.IsSensitive {
		t.Error("email column should be sensitive")
	}
	if emailCol.MaskType != MaskEmail {
		t.Errorf("expected mask type %q, got %q", MaskEmail, emailCol.MaskType)
	}

	// Test cache invalidation on schema change
	columnsChanged := []string{"id", "email", "name", "created_at"}
	columnTypes2 := make(map[string]string)
	for _, col := range columnsChanged {
		columnTypes2[col] = "unknown"
	}
	newHash := ComputeTableMetadataHash(schema, table, columnTypes2)

	cached2, err := cache.Get(ctx, "testdb", schema, table, newHash)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cached2 != nil {
		t.Error("expected cache miss due to schema change, but got hit")
	}
}
