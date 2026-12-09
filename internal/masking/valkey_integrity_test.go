package masking

import (
	"context"
	"strings"
	"testing"
	"time"

	"pgproxy/internal/cache/vstore"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

var maskingTestHMACKey = []byte("0123456789abcdef0123456789abcdef")

func newMaskingStore(t *testing.T, prefix string, key []byte) (*vstore.Store, *miniredis.Miniredis) {
	t.Helper()
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	return vstore.New(client, vstore.Options{Prefix: prefix, HMACKey: key}), mr
}

// A forged inference that marks a sensitive column as not sensitive is a
// cache miss, so the table is inferred again rather than left unmasked.
func TestValkeyInferenceCache_SignedValues(t *testing.T) {
	store, mr := newMaskingStore(t, "pgproxy:db:5432:", maskingTestHMACKey)
	ic := NewValkeyInferenceCacheWithStore(store)
	ctx := context.Background()
	hash := strings.Repeat("a", 64)

	m := &InferredTableMasking{Schema: "public", Table: "users", Columns: map[string]*InferredColumnMask{
		"ssn": {ColumnName: "ssn", IsSensitive: true, MaskType: "redact"},
	}}
	if err := ic.Set(ctx, "app", "public", "users", hash, m, time.Hour); err != nil {
		t.Fatal(err)
	}
	key := "pgproxy:db:5432:masking-inference:app:public.users"
	if !mr.Exists(key) {
		t.Fatalf("inference not stored under the configured prefix; keys: %v", mr.Keys())
	}
	got, err := ic.Get(ctx, "app", "public", "users", hash)
	if err != nil || got == nil || !got.Columns["ssn"].IsSensitive {
		t.Fatalf("Get() = %+v, %v", got, err)
	}

	_ = mr.Set(key, `{"schema":"public","table":"users","columns":{"ssn":{"column_name":"ssn","is_sensitive":false}},"metadata_hash":"`+hash+`"}`)
	got, err = ic.Get(ctx, "app", "public", "users", hash)
	if err != nil || got != nil {
		t.Fatalf("forged inference: Get() = %+v, %v; want a miss", got, err)
	}
}

func TestValkeyMetadataCache_SignedValues(t *testing.T) {
	store, mr := newMaskingStore(t, "pgproxy:db:5432:", maskingTestHMACKey)
	mc := NewValkeyMetadataCacheWithStore(store)
	ctx := context.Background()

	cols := map[string]string{"id": "integer", "ssn": "text"}
	if err := mc.SetTableColumns(ctx, "app", "public", "users", cols, time.Hour); err != nil {
		t.Fatal(err)
	}
	key := "pgproxy:db:5432:metadata:app:public.users"
	got, err := mc.GetTableColumns(ctx, "app", "public", "users")
	if err != nil || len(got) != 2 {
		t.Fatalf("GetTableColumns() = %v, %v", got, err)
	}

	// Hiding the ssn column from the masker must not work.
	_ = mr.Set(key, `{"id":"integer"}`)
	got, err = mc.GetTableColumns(ctx, "app", "public", "users")
	if err != nil || got != nil {
		t.Fatalf("forged metadata: GetTableColumns() = %v, %v; want a miss", got, err)
	}

	// Undecodable data is a miss too, not an error.
	_ = mr.Set(key, string(store.Seal(key, []byte("not json"))))
	got, err = mc.GetTableColumns(ctx, "app", "public", "users")
	if err != nil || got != nil {
		t.Fatalf("bad JSON: GetTableColumns() = %v, %v; want a miss", got, err)
	}
}
