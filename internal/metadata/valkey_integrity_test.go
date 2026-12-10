package metadata

import (
	"bytes"
	"compress/gzip"
	"context"
	"testing"
	"time"

	"pgproxy/internal/cache/vstore"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func newSignedMetadataStore(t *testing.T) (*vstore.Store, *miniredis.Miniredis) {
	t.Helper()
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	return vstore.New(client, vstore.Options{
		Prefix:  "pgproxy:db.example:5432:",
		HMACKey: []byte("0123456789abcdef0123456789abcdef"),
	}), mr
}

// Agent metadata is stored under the configured prefix, signed, and a value
// that fails verification is a miss (so the metadata is loaded live).
func TestCache_SignedValkeyPersistence(t *testing.T) {
	store, mr := newSignedMetadataStore(t)
	ctx := context.Background()

	c := &Cache{
		Tables:       map[string]*Table{"public.users": {Schema: "public", Name: "users"}},
		Indexes:      map[string][]*Index{},
		TableStats:   map[string]*TableStats{},
		ColumnStats:  map[string]*ColumnStats{},
		Settings:     map[string]*PGSetting{},
		valkeyClient: store.Client(),
		valkeyStore:  store,
		dbName:       "app",
		cacheTTL:     time.Hour,
	}
	if err := c.saveToValkey(ctx); err != nil {
		t.Fatal(err)
	}
	key := "pgproxy:db.example:5432:agent-metadata:app"
	if !mr.Exists(key) {
		t.Fatalf("metadata not under the configured prefix; keys: %v", mr.Keys())
	}

	loaded := &Cache{valkeyClient: store.Client(), valkeyStore: store, dbName: "app"}
	if err := loaded.loadFromValkey(ctx); err != nil {
		t.Fatalf("loadFromValkey() = %v", err)
	}
	if loaded.TableCount() != 1 {
		t.Fatalf("loaded %d tables", loaded.TableCount())
	}

	_ = mr.Set(key, `{"tables":{}}`)
	forged := &Cache{valkeyClient: store.Client(), valkeyStore: store, dbName: "app"}
	if err := forged.loadFromValkey(ctx); err == nil {
		t.Fatal("unsigned metadata was accepted")
	}
}

func TestRedshiftCache_SignedValkeyPersistence(t *testing.T) {
	store, mr := newSignedMetadataStore(t)
	ctx := context.Background()

	c := &RedshiftCache{
		valkeyClient: store.Client(),
		valkeyStore:  store,
		dbName:       "dev",
		cacheTTL:     time.Hour,
		Tables:       map[string]*RedshiftTable{"public.t": {Schema: "public", Name: "t"}},
	}
	if err := c.saveToValkey(ctx); err != nil {
		t.Fatal(err)
	}
	key := "pgproxy:db.example:5432:redshift-metadata:dev"

	loaded := newTestRedshiftCache(store)
	if err := loaded.loadFromValkey(ctx); err != nil {
		t.Fatalf("loadFromValkey() = %v", err)
	}
	if len(loaded.Tables) != 1 {
		t.Fatalf("loaded %d tables", len(loaded.Tables))
	}

	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	_, _ = gz.Write([]byte(`{"tables":{}}`))
	_ = gz.Close()
	_ = mr.Set(key, buf.String())
	forged := newTestRedshiftCache(store)
	if err := forged.loadFromValkey(ctx); err == nil {
		t.Fatal("unsigned Redshift metadata was accepted")
	}
}

func newTestRedshiftCache(store *vstore.Store) *RedshiftCache {
	return &RedshiftCache{
		valkeyClient:     store.Client(),
		valkeyStore:      store,
		dbName:           "dev",
		DistributionKeys: map[string]*DistributionInfo{},
		SortKeys:         map[string]*SortKeyInfo{},
	}
}
