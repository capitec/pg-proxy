package masking

import (
	"context"
	"testing"
	"time"
)

func TestDefaultInferenceCacheTTL(t *testing.T) {
	expected := 14 * 24 * time.Hour // 2 weeks
	if DefaultInferenceCacheTTL != expected {
		t.Errorf("expected DefaultInferenceCacheTTL to be %v, got %v", expected, DefaultInferenceCacheTTL)
	}
}

func TestComputeTableMetadataHash(t *testing.T) {
	columns := map[string]string{
		"id":    "integer",
		"email": "text",
		"name":  "varchar(255)",
	}

	hash1 := ComputeTableMetadataHash("public", "users", columns)
	hash2 := ComputeTableMetadataHash("public", "users", columns)

	if hash1 != hash2 {
		t.Errorf("expected same hash for same metadata, got %s and %s", hash1, hash2)
	}

	if len(hash1) != 64 { // SHA256 produces 64 hex characters
		t.Errorf("expected 64 character hash, got %d", len(hash1))
	}
}

func TestComputeTableMetadataHash_DifferentColumns(t *testing.T) {
	columns1 := map[string]string{
		"id":    "integer",
		"email": "text",
	}
	columns2 := map[string]string{
		"id":    "integer",
		"email": "text",
		"name":  "varchar(255)", // Added column
	}

	hash1 := ComputeTableMetadataHash("public", "users", columns1)
	hash2 := ComputeTableMetadataHash("public", "users", columns2)

	if hash1 == hash2 {
		t.Errorf("expected different hashes for different columns")
	}
}

func TestComputeTableMetadataHash_DifferentTypes(t *testing.T) {
	columns1 := map[string]string{
		"id": "integer",
	}
	columns2 := map[string]string{
		"id": "bigint", // Different type
	}

	hash1 := ComputeTableMetadataHash("public", "users", columns1)
	hash2 := ComputeTableMetadataHash("public", "users", columns2)

	if hash1 == hash2 {
		t.Errorf("expected different hashes for different column types")
	}
}

func TestMemoryInferenceCache(t *testing.T) {
	ctx := context.Background()
	cache := NewMemoryInferenceCache()

	columns := map[string]string{"id": "integer", "email": "text"}
	metadataHash := ComputeTableMetadataHash("public", "users", columns)

	// Cache miss
	cached, err := cache.Get(ctx, "testdb", "public", "users", metadataHash)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cached != nil {
		t.Errorf("expected cache miss, got result")
	}

	// Set cache
	inference := &InferredTableMasking{
		Schema: "public",
		Table:  "users",
		Columns: map[string]*InferredColumnMask{
			"email": {
				ColumnName:  "email",
				IsSensitive: true,
				MaskType:    MaskEmail,
				Reason:      "PII",
			},
		},
		MetadataHash: metadataHash,
		InferredAt:   time.Now(),
	}

	err = cache.Set(ctx, "testdb", "public", "users", metadataHash, inference, time.Hour)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Cache hit
	cached, err = cache.Get(ctx, "testdb", "public", "users", metadataHash)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cached == nil {
		t.Fatalf("expected cache hit, got miss")
	}
	if cached.Table != "users" {
		t.Errorf("expected table 'users', got %s", cached.Table)
	}
	if len(cached.Columns) != 1 {
		t.Errorf("expected 1 column, got %d", len(cached.Columns))
	}
}

func TestMemoryInferenceCache_InvalidateOnSchemaChange(t *testing.T) {
	ctx := context.Background()
	cache := NewMemoryInferenceCache()

	// Original schema
	columns1 := map[string]string{"id": "integer", "email": "text"}
	hash1 := ComputeTableMetadataHash("public", "users", columns1)

	inference := &InferredTableMasking{
		Schema:       "public",
		Table:        "users",
		Columns:      map[string]*InferredColumnMask{},
		MetadataHash: hash1,
		InferredAt:   time.Now(),
	}

	err := cache.Set(ctx, "testdb", "public", "users", hash1, inference, time.Hour)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Cache hit with correct hash
	cached, err := cache.Get(ctx, "testdb", "public", "users", hash1)
	if err != nil || cached == nil {
		t.Fatalf("expected cache hit")
	}

	// Schema changed - added a column
	columns2 := map[string]string{"id": "integer", "email": "text", "name": "varchar(255)"}
	hash2 := ComputeTableMetadataHash("public", "users", columns2)

	// Cache invalidated (different hash)
	cached, err = cache.Get(ctx, "testdb", "public", "users", hash2)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cached != nil {
		t.Errorf("expected cache miss due to schema change, got hit")
	}
}

func TestMemoryInferenceCache_Delete(t *testing.T) {
	ctx := context.Background()
	cache := NewMemoryInferenceCache()

	columns := map[string]string{"id": "integer"}
	metadataHash := ComputeTableMetadataHash("public", "users", columns)

	inference := &InferredTableMasking{
		Schema:       "public",
		Table:        "users",
		Columns:      map[string]*InferredColumnMask{},
		MetadataHash: metadataHash,
		InferredAt:   time.Now(),
	}

	_ = cache.Set(ctx, "testdb", "public", "users", metadataHash, inference, time.Hour)

	// Verify it's cached
	cached, _ := cache.Get(ctx, "testdb", "public", "users", metadataHash)
	if cached == nil {
		t.Fatalf("expected cache hit before delete")
	}

	// Delete
	err := cache.Delete(ctx, "testdb", "public", "users")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Verify it's gone
	cached, _ = cache.Get(ctx, "testdb", "public", "users", metadataHash)
	if cached != nil {
		t.Errorf("expected cache miss after delete")
	}
}

func TestMemoryInferenceCache_FlushDatabase(t *testing.T) {
	ctx := context.Background()
	cache := NewMemoryInferenceCache()

	columns := map[string]string{"id": "integer"}

	// Add entries for multiple databases
	for _, dbName := range []string{"db1", "db2"} {
		for _, table := range []string{"users", "orders"} {
			metadataHash := ComputeTableMetadataHash("public", table, columns)
			inference := &InferredTableMasking{
				Schema:       "public",
				Table:        table,
				Columns:      map[string]*InferredColumnMask{},
				MetadataHash: metadataHash,
				InferredAt:   time.Now(),
			}
			_ = cache.Set(ctx, dbName, "public", table, metadataHash, inference, time.Hour)
		}
	}

	// Flush db1
	err := cache.FlushDatabase(ctx, "db1")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Verify db1 entries are gone
	hash := ComputeTableMetadataHash("public", "users", columns)
	cached, _ := cache.Get(ctx, "db1", "public", "users", hash)
	if cached != nil {
		t.Errorf("expected cache miss for db1 after flush")
	}

	// Verify db2 entries still exist
	cached, _ = cache.Get(ctx, "db2", "public", "users", hash)
	if cached == nil {
		t.Errorf("expected cache hit for db2 after flushing db1")
	}
}
