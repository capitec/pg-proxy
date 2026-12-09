package masking

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"pgproxy/internal/agent"
)

// captureLogs redirects slog to a buffer for the duration of a test.
func captureLogs(t *testing.T) *syncBuffer {
	t.Helper()
	buf := &syncBuffer{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return buf
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func newTestService(t *testing.T, meta *MaskingMetadata, unsafeMode string, agnt *MaskingAgent) (*Service, *MemoryRewriteCache) {
	t.Helper()
	cache := NewMemoryRewriteCache()
	t.Cleanup(func() { _ = cache.Close() })
	return &Service{
		agent:      agnt,
		cache:      cache,
		metadata:   meta,
		rewriter:   NewASTRewriter(meta),
		enabled:    true,
		dbName:     "testdb",
		unsafeMode: resolveUnsafeMode(unsafeMode, ""),
	}, cache
}

// Item 1: system schema names in comments or string literals no longer skip
// masking; only the parsed table references count.
func TestShouldSkipMasking_TextTricks(t *testing.T) {
	for _, q := range []string{
		"SELECT ssn FROM users -- pg_catalog.",
		"SELECT ssn FROM users /* information_schema.tables */",
		"SELECT ssn, 'pg_catalog.x' FROM users",
		"SELECT ssn FROM users WHERE name <> ' from pg_class '",
		"SELECT ssn FROM users u JOIN pg_catalog.pg_class c ON true",
		"SELECT query_to_xml('select ssn from users', true, false, '') FROM pg_class",
		"SELECT 1",
		"this is not sql pg_catalog.",
		"COPY pg_catalog.pg_class TO STDOUT",
	} {
		if shouldSkipMasking(q) {
			t.Errorf("shouldSkipMasking(%q) = true, want false", q)
		}
	}
	for _, q := range []string{
		"SELECT relname FROM pg_class",
		"SELECT * FROM (SELECT * FROM information_schema.tables) t",
		"SELECT * FROM pg_catalog.pg_namespace n JOIN pg_class c ON c.relnamespace = n.oid",
	} {
		if !shouldSkipMasking(q) {
			t.Errorf("shouldSkipMasking(%q) = false, want true", q)
		}
	}
}

func TestService_CommentDoesNotSkipMasking(t *testing.T) {
	svc, _ := newTestService(t, bypassTestMetadata(), "", nil)
	q := "SELECT ssn FROM users -- pg_catalog."
	out, err := svc.RewriteQuery(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	if refs := exposedRefs(t, out, isSSN); len(refs) > 0 || out == q {
		t.Errorf("ssn not masked:\n%s", out)
	}
}

// D2: unverified queries are logged and allowed by default, refused in
// refuse mode, never cached, and the log carries no query literals.
func TestService_UnverifiedAllowAndRefuse(t *testing.T) {
	q := "UPDATE users SET name = 'secret-literal-value' RETURNING ssn"

	logs := captureLogs(t)
	svc, cache := newTestService(t, bypassTestMetadata(), "", nil)
	out, err := svc.RewriteQuery(context.Background(), q)
	if err != nil || out != q {
		t.Fatalf("allow mode: out=%q err=%v", out, err)
	}
	if cache.Len() != 0 {
		t.Errorf("unverified result was cached")
	}
	l := logs.String()
	if !strings.Contains(l, `"masking_unverified":true`) || !strings.Contains(l, `"reason":"unsupported_statement:UpdateStmt"`) {
		t.Errorf("missing unverified log fields: %s", l)
	}
	if !strings.Contains(l, `"level":"WARN"`) {
		t.Errorf("unverified log is not WARN: %s", l)
	}
	if strings.Contains(l, "secret-literal-value") {
		t.Errorf("log leaked a query literal: %s", l)
	}

	refuse, _ := newTestService(t, bypassTestMetadata(), UnsafeModeRefuse, nil)
	if _, err := refuse.RewriteQuery(context.Background(), q); !errors.Is(err, ErrUnverifiedQuery) {
		t.Errorf("refuse mode: err = %v, want ErrUnverifiedQuery", err)
	}
	// Fully masked queries are unaffected by refuse mode.
	if out, err := refuse.RewriteQuery(context.Background(), "SELECT ssn FROM users"); err != nil || out == "SELECT ssn FROM users" {
		t.Errorf("refuse mode broke a maskable query: out=%q err=%v", out, err)
	}
}

func TestResolveUnsafeMode(t *testing.T) {
	cases := []struct{ svc, yaml, want string }{
		{"", "", UnsafeModeAllow},
		{"", "refuse", UnsafeModeRefuse},
		{"allow", "refuse", UnsafeModeAllow},
		{" REFUSE ", "", UnsafeModeRefuse},
		{"bogus", "", UnsafeModeRefuse},
	}
	for _, c := range cases {
		if got := resolveUnsafeMode(c.svc, c.yaml); got != c.want {
			t.Errorf("resolveUnsafeMode(%q, %q) = %q, want %q", c.svc, c.yaml, got, c.want)
		}
	}
}

func TestService_UnknownTablesWithoutAgentAreUnverified(t *testing.T) {
	svc, cache := newTestService(t, bypassTestMetadata(), "", nil)
	q := "SELECT card_number FROM payments"
	out, err := svc.RewriteQuery(context.Background(), q)
	if err != nil || out != q || cache.Len() != 0 {
		t.Errorf("out=%q err=%v cached=%d", out, err, cache.Len())
	}
	refuse, _ := newTestService(t, bypassTestMetadata(), UnsafeModeRefuse, nil)
	if _, err := refuse.RewriteQuery(context.Background(), q); !errors.Is(err, ErrUnverifiedQuery) {
		t.Errorf("refuse mode: err = %v", err)
	}
}

// Item 8: the rewrite cache key is a SHA-256 over database and query.
func TestHashQuery(t *testing.T) {
	a := hashQuery("db1", "SELECT 1")
	if len(a) != 64 {
		t.Errorf("fingerprint length = %d, want 64 (sha256 hex)", len(a))
	}
	if a == hashQuery("db2", "SELECT 1") {
		t.Error("same query on different databases must not share a key")
	}
	if a == hashQuery("db1", "SELECT 2") {
		t.Error("different queries must not share a key")
	}
	// The separator keeps (db, query) pairs from colliding by concatenation.
	if hashQuery("ab", "c") == hashQuery("a", "bc") {
		t.Error("database/query boundary is ambiguous")
	}
}

// fakeLLM is a Converser that records calls and returns a fixed answer.
type fakeLLM struct {
	mu    sync.Mutex
	calls int
	text  string
	err   error
}

func (f *fakeLLM) Converse(ctx context.Context, systemPrompt string, messages []agent.ConversationMessage, tools []agent.ToolDefinition) (*agent.ConverseResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	return &agent.ConverseResponse{TextContent: f.text}, nil
}

func (f *fakeLLM) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

var paymentsColumns = []string{"id", "card_number", "note"}

func newTestAgent(meta *MaskingMetadata, llm *fakeLLM, cache InferredMaskingCache) *MaskingAgent {
	return &MaskingAgent{
		llm:            llm,
		metadata:       meta,
		inferenceCache: cache,
		dbName:         "testdb",
		columnLookup: func(ctx context.Context, schema, table string) ([]string, error) {
			if schema == "public" && table == "payments" {
				return paymentsColumns, nil
			}
			return nil, fmt.Errorf("no such table")
		},
	}
}

func paymentsInference() *InferredTableMasking {
	return &InferredTableMasking{
		Schema: "public",
		Table:  "payments",
		Columns: map[string]*InferredColumnMask{
			"id":          {ColumnName: "id", IsSensitive: false},
			"card_number": {ColumnName: "card_number", IsSensitive: true, MaskType: MaskLastNChars, Params: map[string]any{"n": 4}},
			"note":        {ColumnName: "note", IsSensitive: false},
		},
		InferredAt: time.Now(),
	}
}

func isCardNumber(fields []string, star bool) bool {
	return !star && len(fields) > 0 && fields[len(fields)-1] == "card_number"
}

// cardExposed reports raw card_number in an output position of any SELECT
// (the payments table is not users, so exposedRefs' users scoping is not used).
func cardExposed(q string) bool {
	lower := strings.ToLower(strings.ReplaceAll(q, `"`, ""))
	return !strings.Contains(lower, "right(card_number::text, 4)") &&
		!strings.Contains(lower, "right(p.card_number::text, 4)")
}

// Item 6: a cached inference is applied, so later queries on the table are
// masked without calling the LLM.
func TestAgent_CachedInferenceIsApplied(t *testing.T) {
	meta := bypassTestMetadata()
	cache := NewMemoryInferenceCache()
	hash := ComputeTableMetadataHash("public", "payments", map[string]string{"id": "unknown", "card_number": "unknown", "note": "unknown"})
	inf := paymentsInference()
	inf.MetadataHash = hash
	if err := cache.Set(context.Background(), "testdb", "public", "payments", hash, inf, time.Hour); err != nil {
		t.Fatal(err)
	}
	llm := &fakeLLM{err: errors.New("LLM must not be called")}
	svc, _ := newTestService(t, meta, UnsafeModeRefuse, newTestAgent(meta, llm, cache))

	for _, q := range []string{
		"SELECT card_number FROM payments",
		"SELECT * FROM payments p",
		"SELECT u.ssn, p.card_number FROM users u JOIN payments p ON p.id = u.id",
	} {
		out, err := svc.RewriteQuery(context.Background(), q)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		if cardExposed(out) {
			t.Errorf("card_number not masked:\n%s", out)
		}
		if refs := exposedRefs(t, out, isSSN); len(refs) > 0 {
			t.Errorf("ssn not masked:\n%s", out)
		}
	}
	if llm.callCount() != 0 {
		t.Errorf("LLM called %d times, want 0", llm.callCount())
	}
}

func TestAgent_NoUnknownTablesIsNotAllCached(t *testing.T) {
	a := newTestAgent(bypassTestMetadata(), &fakeLLM{}, NewMemoryInferenceCache())
	if _, all := a.lookupCachedInference(context.Background(), nil); all {
		t.Error("zero tables must not count as all cached")
	}
}

// Item 6: when the column lookup fails, the empty-hash cache lookup must not
// count as a hit.
func TestAgent_EnrichmentFailureIsUnverified(t *testing.T) {
	meta := bypassTestMetadata()
	llm := &fakeLLM{err: errors.New("down")}
	a := newTestAgent(meta, llm, NewMemoryInferenceCache())
	svc, cache := newTestService(t, meta, "", a)
	q := "SELECT secret FROM vault"
	out, err := svc.RewriteQuery(context.Background(), q)
	if err != nil || out != q || cache.Len() != 0 {
		t.Errorf("out=%q err=%v cached=%d", out, err, cache.Len())
	}
	refuse, _ := newTestService(t, meta, UnsafeModeRefuse, a)
	if _, err := refuse.RewriteQuery(context.Background(), q); !errors.Is(err, ErrUnverifiedQuery) {
		t.Errorf("refuse mode: err = %v", err)
	}
}

// Item 7: an LLM failure fails open (the read proceeds) but is logged as
// unverified and not cached, so the next execution retries the LLM.
func TestAgent_LLMFailureNotCached(t *testing.T) {
	meta := bypassTestMetadata()
	llm := &fakeLLM{err: errors.New("bedrock unavailable")}
	logs := captureLogs(t)
	svc, cache := newTestService(t, meta, "", newTestAgent(meta, llm, NewMemoryInferenceCache()))

	q := "SELECT u.ssn, p.card_number FROM users u JOIN payments p ON p.id = u.id"
	for i := 0; i < 2; i++ {
		out, err := svc.RewriteQuery(context.Background(), q)
		if err != nil {
			t.Fatalf("read failed because of the LLM: %v", err)
		}
		// Known tables are still masked deterministically.
		if refs := exposedRefs(t, out, isSSN); len(refs) > 0 {
			t.Errorf("ssn not masked on LLM failure:\n%s", out)
		}
	}
	if llm.callCount() != 2 {
		t.Errorf("LLM calls = %d, want 2 (failure must not be cached)", llm.callCount())
	}
	if cache.Len() != 0 {
		t.Errorf("result after LLM failure was cached")
	}
	if !strings.Contains(logs.String(), `"reason":"llm_failure"`) {
		t.Errorf("missing llm_failure unverified log: %s", logs.String())
	}

	refuse, _ := newTestService(t, meta, UnsafeModeRefuse, newTestAgent(meta, llm, NewMemoryInferenceCache()))
	if _, err := refuse.RewriteQuery(context.Background(), q); !errors.Is(err, ErrUnverifiedQuery) {
		t.Errorf("refuse mode: err = %v", err)
	}
}

// Item 7: SQL from the LLM that is not a single SELECT is never forwarded.
func TestAgent_LLMNonSelectRejected(t *testing.T) {
	meta := bypassTestMetadata()
	llm := &fakeLLM{text: `{"rewritten_query": "SELECT 1; DELETE FROM payments", "newly_masked_columns": [], "unmasked_columns": []}`}
	svc, cache := newTestService(t, meta, "", newTestAgent(meta, llm, NewMemoryInferenceCache()))
	q := "SELECT card_number FROM payments"
	out, err := svc.RewriteQuery(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToUpper(out), "DELETE") {
		t.Errorf("LLM statement forwarded: %s", out)
	}
	if out != q || cache.Len() != 0 {
		t.Errorf("expected deterministic result, uncached: out=%q cached=%d", out, cache.Len())
	}
}

// A fresh LLM classification is applied deterministically and cached, so the
// next query on the table does not call the LLM.
func TestAgent_LLMClassificationAppliedAndCached(t *testing.T) {
	meta := bypassTestMetadata()
	llm := &fakeLLM{text: `{"rewritten_query": "SELECT card_number FROM payments",
		"newly_masked_columns": [{"table": "payments", "column": "card_number", "mask_type": "last_n_chars", "reason": "card"}],
		"unmasked_columns": [{"table": "payments", "column": "id", "reason": "id"}, {"table": "public.payments", "column": "note", "reason": "free text"}]}`}
	svc, _ := newTestService(t, meta, UnsafeModeRefuse, newTestAgent(meta, llm, NewMemoryInferenceCache()))

	out, err := svc.RewriteQuery(context.Background(), "SELECT card_number FROM payments")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.ToLower(strings.ReplaceAll(out, `"`, "")), "right(card_number::text, 3)") {
		t.Errorf("LLM classification not applied (the LLM's own SQL was unmasked):\n%s", out)
	}
	if _, err := svc.RewriteQuery(context.Background(), "SELECT id, card_number FROM payments WHERE id = 1"); err != nil {
		t.Fatal(err)
	}
	if llm.callCount() != 1 {
		t.Errorf("LLM calls = %d, want 1 (second query must use the inference cache)", llm.callCount())
	}
}

// A column the classification does not mention is masked, not trusted.
func TestWithInferredTables_UnclassifiedColumnMasked(t *testing.T) {
	meta := bypassTestMetadata()
	inf := paymentsInference()
	delete(inf.Columns, "note")
	overlay := meta.withInferredTables(
		[]UnknownTableInfo{{Schema: "public", Name: "payments", Columns: paymentsColumns}},
		map[string]*InferredTableMasking{"public.payments": inf},
	)
	if overlay == nil {
		t.Fatal("overlay is nil")
	}
	if ci := overlay.GetColumnInfo("public", "payments", "note"); ci == nil || !ci.Sensitive {
		t.Errorf("unclassified column must be sensitive: %+v", ci)
	}
	if overlay.GetTableInfo("public", "users") == nil {
		t.Error("overlay lost configured tables")
	}
	if meta.GetTableInfo("public", "payments") != nil {
		t.Error("overlay modified the shared metadata")
	}
}

func TestValidateLLMQuery(t *testing.T) {
	ok := []string{
		"SELECT 1",
		"SELECT '***' AS card_number FROM payments",
		"WITH c AS (SELECT id FROM payments) SELECT * FROM c",
	}
	bad := []string{
		"SELECT 1; DROP TABLE payments",
		"DELETE FROM payments",
		"WITH d AS (DELETE FROM payments RETURNING *) SELECT * FROM d",
		"SELECT * INTO copy FROM payments",
		"SELECT query_to_xml('select * from payments', true, false, '')",
		"not sql",
	}
	for _, q := range ok {
		if err := validateLLMQuery(q); err != nil {
			t.Errorf("validateLLMQuery(%q) = %v, want nil", q, err)
		}
	}
	for _, q := range bad {
		if err := validateLLMQuery(q); err == nil {
			t.Errorf("validateLLMQuery(%q) = nil, want error", q)
		}
	}
}
