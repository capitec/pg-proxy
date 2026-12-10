package masking

import (
	"context"
	"database/sql/driver"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func TestInvalidRevealParam_Shapes(t *testing.T) {
	cases := []struct {
		maskType MaskType
		params   map[string]any
		invalid  bool
	}{
		{MaskFull, map[string]any{"n": 99}, false},       // full mask has no reveal count
		{MaskLastNChars, nil, false},                     // absent
		{MaskLastNChars, map[string]any{"x": 99}, false}, // other key
		{MaskLastNChars, map[string]any{"n": int64(2)}, false},
		{MaskLastNChars, map[string]any{"n": int64(9)}, true},
		{MaskFirstNChars, map[string]any{"n": float64(3)}, false},
		{MaskFirstNChars, map[string]any{"n": 2.5}, true}, // YAML/JSON float that is not an integer
		{MaskPhone, map[string]any{"show_last": float64(0)}, true},
	}
	for _, c := range cases {
		if got := invalidRevealParam(c.maskType, c.params) != ""; got != c.invalid {
			t.Errorf("invalidRevealParam(%s, %v) invalid = %v, want %v", c.maskType, c.params, got, c.invalid)
		}
	}
}

func TestSanitizeMaskParams_AbsentKey(t *testing.T) {
	if got := SanitizeMaskParams(MaskLastNChars, map[string]any{"evil": 1}); got != nil {
		t.Errorf("params without the reveal key = %v, want nil", got)
	}
	if got := SanitizeMaskParams(MaskLastNChars, nil); got != nil {
		t.Errorf("nil params = %v, want nil", got)
	}
}

func TestMemoryRewriteCache_NonPositiveSizeUsesDefault(t *testing.T) {
	c := NewMemoryRewriteCacheWithSize(0)
	defer func() { _ = c.Close() }()
	if c.maxEntries != DefaultMemoryRewriteCacheMaxEntries {
		t.Errorf("maxEntries = %d, want %d", c.maxEntries, DefaultMemoryRewriteCacheMaxEntries)
	}
}

func TestSingleLine_TruncatesToMaxRunes(t *testing.T) {
	if got := singleLine("héllo\nworld", 7); got != "héllo w" {
		t.Errorf("singleLine = %q, want %q", got, "héllo w")
	}
}

// A table comment from the LLM is kept on one line of the generated YAML.
func TestGeneratorParseAnalysisResponse_TableCommentSingleLine(t *testing.T) {
	g := &Generator{}
	table := TableInfo{Schema: "public", Name: "t", Columns: []ColumnInfo{{Name: "a"}}}
	resp := `{"columns":[{"name":"a","sensitive":false,"confidence":"high"}],
		"table_comment":"holds keys\nsettings:\n  unknown_table_behavior: passthrough"}`
	cfg, err := g.parseAnalysisResponse(table, resp)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Comments) == 0 || !strings.HasPrefix(cfg.Comments[0], "holds keys") {
		t.Fatalf("comments = %q", cfg.Comments)
	}
	if strings.ContainsAny(cfg.Comments[0], "\r\n") {
		t.Errorf("table comment keeps a newline: %q", cfg.Comments[0])
	}
}

// The sample row query quotes catalog names, so a crafted table name cannot
// change the statement.
func TestGeneratorGetSampleRow_QuotesCatalogNames(t *testing.T) {
	db, f := newFakeSQL(t, func(q string, args []driver.Value) fakeResult {
		return fakeResult{cols: []string{"a"}, rows: [][]driver.Value{{"v"}}}
	})
	g := &Generator{db: db}
	row, err := g.getSampleRow(context.Background(), "public", `t"; DROP TABLE x; --`)
	if err != nil {
		t.Fatal(err)
	}
	if row["a"] != "v" {
		t.Errorf("row = %v", row)
	}
	seen := f.seen()
	want := `SELECT * FROM "public"."t""; DROP TABLE x; --" LIMIT 1`
	if len(seen) != 1 || seen[0] != want {
		t.Errorf("queries = %q, want %q", seen, want)
	}
}

func TestNewValkeyInferenceCache_RoundTrip(t *testing.T) {
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer func() { _ = client.Close() }()

	c := NewValkeyInferenceCache(client, "")
	if c.keyPrefix != "pgproxy:masking-inference:" {
		t.Errorf("default prefix = %q", c.keyPrefix)
	}
	ctx := context.Background()
	h1 := ComputeTableMetadataHash("public", "payments", map[string]string{"id": "unknown"})
	h2 := ComputeTableMetadataHash("public", "payments", map[string]string{"id": "unknown", "x": "unknown"})
	inf := paymentsInference()
	inf.MetadataHash = h1
	if err := c.Set(ctx, "db", "public", "payments", h1, inf, time.Hour); err != nil {
		t.Fatal(err)
	}
	got, err := c.Get(ctx, "db", "public", "payments", h1)
	if err != nil || got == nil || !got.Columns["card_number"].IsSensitive {
		t.Fatalf("got=%+v err=%v", got, err)
	}
	for _, k := range mr.Keys() {
		if !strings.HasPrefix(k, "pgproxy:masking-inference:") {
			t.Errorf("key %q outside the prefix", k)
		}
	}
	if got, _ := c.Get(ctx, "db", "public", "payments", h2); got != nil {
		t.Error("entry returned for a different metadata hash")
	}
}
