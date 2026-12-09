package masking

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pgproxy/internal/config"
)

const serviceTestYAML = `
tables:
  - name: users
    columns:
      - name: ssn
        sensitive: true
        mask_type: last_n_chars
        params:
          n: 9
inference_patterns:
  - pattern: "(?i)phone"
    likely_mask: phone
    params:
      show_last: 0
    confidence: high
settings:
  unknown_table_behavior: llm_inference
  unsafe_mode: refuse
`

func writeMaskingYAML(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "masking.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// NewService loads the YAML, reads the configured tables' columns from the
// database, takes the unsafe mode from the YAML and builds the LLM agent.
// An out-of-range reveal parameter is accepted with a warning and clamped.
func TestNewService_FromYAMLAndCatalog(t *testing.T) {
	logs := captureLogs(t)
	db, _ := newFakeSQL(t, catalogHandler(map[string][]string{
		"public.users":    {"id", "ssn"},
		"public.payments": paymentsColumns,
	}))
	proxyCfg := &config.Config{PortkeyBaseURL: "https://portkey.invalid"}
	svc, err := NewService(context.Background(), db, ServiceConfig{
		Enabled:      true,
		ConfigPath:   writeMaskingYAML(t, serviceTestYAML),
		DatabaseName: "appdb",
	}, proxyCfg)
	if err != nil {
		t.Fatal(err)
	}
	if svc.unsafeMode != UnsafeModeRefuse {
		t.Errorf("unsafe mode = %q, want refuse from the YAML", svc.unsafeMode)
	}
	if svc.agent == nil {
		t.Fatal("LLM agent not created")
	}
	for _, want := range []string{"masking param out of range", "masking inference pattern param out of range"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("missing warning %q", want)
		}
	}

	out, err := svc.RewriteQuery(context.Background(), "SELECT * FROM users")
	if err != nil {
		t.Fatal(err)
	}
	norm := strings.ToLower(strings.ReplaceAll(out, `"`, ""))
	if !strings.Contains(norm, "right(users.ssn::text, 4)") || !strings.Contains(norm, "users.id") {
		t.Errorf("star not expanded from catalog columns, or n not clamped to 4:\n%s", out)
	}

	// The agent reads an unknown table's columns from the database.
	llm := &fakeLLM{text: `{"rewritten_query": "SELECT 1",
		"newly_masked_columns": [{"table": "payments", "column": "card_number", "mask_type": "full"}],
		"unmasked_columns": [{"table": "payments", "column": "id"}, {"table": "payments", "column": "note"}]}`}
	svc.agent.llm = llm
	out, err = svc.RewriteQuery(context.Background(), "SELECT * FROM payments")
	if err != nil {
		t.Fatalf("unknown table: %v", err)
	}
	if !strings.Contains(out, "'***' AS card_number") || !strings.Contains(out, "payments.note") {
		t.Errorf("catalog columns not used for the unknown table:\n%s", out)
	}
}

// Without an LLM endpoint the service still starts; unknown tables then take
// the unverified path.
func TestNewService_WithoutLLMClient(t *testing.T) {
	db, _ := newFakeSQL(t, catalogHandler(map[string][]string{"public.users": {"id", "ssn"}}))
	svc, err := NewService(context.Background(), db, ServiceConfig{
		Enabled:    true,
		ConfigPath: writeMaskingYAML(t, serviceTestYAML),
	}, &config.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if svc.agent != nil {
		t.Fatal("agent created without a Portkey URL")
	}
	if _, err := svc.RewriteQuery(context.Background(), "SELECT * FROM payments"); !errors.Is(err, ErrUnverifiedQuery) {
		t.Errorf("err = %v, want ErrUnverifiedQuery", err)
	}
}

// System catalog queries are forwarded unchanged and cached.
func TestService_SystemQuerySkippedAndCached(t *testing.T) {
	svc, cache := newTestService(t, bypassTestMetadata(), UnsafeModeRefuse, nil)
	q := "SELECT relname FROM pg_class"
	out, err := svc.RewriteQuery(context.Background(), q)
	if err != nil || out != q {
		t.Fatalf("out=%q err=%v", out, err)
	}
	if cache.Len() != 1 {
		t.Errorf("cache entries = %d, want 1", cache.Len())
	}
}

// A query that does not parse cannot be proven safe.
func TestService_ParseErrorIsUnverified(t *testing.T) {
	q := "SELEC ssn FROM users WHERE x = 'secret-literal'"
	logs := captureLogs(t)
	svc, cache := newTestService(t, bypassTestMetadata(), "", nil)
	out, err := svc.RewriteQuery(context.Background(), q)
	if err != nil || out != q || cache.Len() != 0 {
		t.Fatalf("allow mode: out=%q err=%v cached=%d", out, err, cache.Len())
	}
	if !strings.Contains(logs.String(), `"reason":"parse_error"`) {
		t.Errorf("missing parse_error reason: %s", logs.String())
	}
	if strings.Contains(logs.String(), "secret-literal") {
		t.Error("log leaked a query literal")
	}
	refuse, _ := newTestService(t, bypassTestMetadata(), UnsafeModeRefuse, nil)
	if _, err := refuse.RewriteQuery(context.Background(), q); !errors.Is(err, ErrUnverifiedQuery) {
		t.Errorf("refuse mode: err = %v", err)
	}
}

func TestService_UnknownTableBehaviors(t *testing.T) {
	q := "SELECT u.ssn, p.card_number FROM users u JOIN payments p ON p.id = u.id"

	block := bypassTestMetadata()
	block.UnknownTableBehavior = "block"
	svc, cache := newTestService(t, block, "", nil)
	if _, err := svc.RewriteQuery(context.Background(), q); err == nil || !strings.Contains(err.Error(), "public.payments") {
		t.Errorf("block: err = %v, want the unknown table named", err)
	}
	if cache.Len() != 0 {
		t.Error("blocked query was cached")
	}

	pass := bypassTestMetadata()
	pass.UnknownTableBehavior = "passthrough"
	svc, _ = newTestService(t, pass, UnsafeModeRefuse, nil)
	out, err := svc.RewriteQuery(context.Background(), q)
	if err != nil {
		t.Fatalf("passthrough: %v", err)
	}
	if refs := exposedRefs(t, out, isSSN); len(refs) > 0 {
		t.Errorf("passthrough must still mask known tables:\n%s", out)
	}
	if !strings.Contains(out, "p.card_number") {
		t.Errorf("passthrough changed the unknown table's column:\n%s", out)
	}
}

func TestAgent_NoUnknownTablesFallsBack(t *testing.T) {
	llm := &fakeLLM{}
	a := newTestAgent(bypassTestMetadata(), llm, nil)
	out := a.CompleteMasking(context.Background(), "SELECT 1", &RewriteResult{RewrittenQuery: "SELECT 1"})
	if out.Verified || out.Reason != "no_unknown_tables" || out.Query != "SELECT 1" {
		t.Errorf("outcome = %+v", out)
	}
	if llm.callCount() != 0 {
		t.Error("LLM called with nothing to classify")
	}
}

// When the query cannot be normalized, nothing is sent to the LLM.
func TestAgent_UnnormalizableQuerySendsNothing(t *testing.T) {
	llm := &fakeLLM{}
	a := newTestAgent(bypassTestMetadata(), llm, nil)
	res := &RewriteResult{
		OriginalQuery:  "SELECT card_number FROM payments",
		RewrittenQuery: "SELECT card_number FROM payments WHERE note = 'x' AND (",
		UnknownTables:  []UnknownTableInfo{{Schema: "public", Name: "payments"}},
	}
	out := a.CompleteMasking(context.Background(), res.OriginalQuery, res)
	if out.Verified || out.Reason != "llm_failure" {
		t.Errorf("outcome = %+v", out)
	}
	if llm.callCount() != 0 {
		t.Error("unnormalized query was sent to the LLM")
	}
}

// An LLM answer that is not JSON is an LLM failure: not cached, retried.
func TestAgent_UnparseableLLMAnswerNotCached(t *testing.T) {
	meta := bypassTestMetadata()
	llm := &fakeLLM{text: "I cannot help with that."}
	logs := captureLogs(t)
	inf := NewMemoryInferenceCache()
	svc, cache := newTestService(t, meta, "", newTestAgent(meta, llm, inf))
	q := "SELECT card_number FROM payments"
	for i := 0; i < 2; i++ {
		if out, err := svc.RewriteQuery(context.Background(), q); err != nil || out != q {
			t.Fatalf("out=%q err=%v", out, err)
		}
	}
	if llm.callCount() != 2 || cache.Len() != 0 {
		t.Errorf("LLM calls = %d (want 2), cached = %d (want 0)", llm.callCount(), cache.Len())
	}
	if !strings.Contains(logs.String(), `"reason":"llm_failure"`) {
		t.Errorf("missing llm_failure reason: %s", logs.String())
	}
}

// With raw queries enabled, SQL the LLM wrote is forwarded only when the
// classification is incomplete and the SQL is a single plain SELECT.
func TestAgent_RawModeRejectsInvalidLLMSQL(t *testing.T) {
	meta := bypassTestMetadata()
	llm := &fakeLLM{text: `{"rewritten_query": "SELECT 1; DELETE FROM payments", "newly_masked_columns": [], "unmasked_columns": []}`}
	a := newTestAgent(meta, llm, nil)
	a.sendRawQuery = true
	logs := captureLogs(t)
	svc, cache := newTestService(t, meta, "", a)
	q := "SELECT card_number FROM payments"
	out, err := svc.RewriteQuery(context.Background(), q)
	if err != nil || out != q || cache.Len() != 0 {
		t.Fatalf("out=%q err=%v cached=%d", out, err, cache.Len())
	}
	if !strings.Contains(logs.String(), `"reason":"llm_invalid_sql"`) {
		t.Errorf("missing llm_invalid_sql reason: %s", logs.String())
	}
}

// A value aggregate over a column the LLM classified as sensitive is still
// not provably safe once the classification is applied.
func TestAgent_ClassificationThatLeavesQueryUnverified(t *testing.T) {
	meta := bypassTestMetadata()
	llm := &fakeLLM{text: `{"rewritten_query": "SELECT 1",
		"newly_masked_columns": [{"table": "payments", "column": "card_number", "mask_type": "full"}],
		"unmasked_columns": [{"table": "payments", "column": "id"}, {"table": "payments", "column": "note"}]}`}
	logs := captureLogs(t)
	svc, cache := newTestService(t, meta, "", newTestAgent(meta, llm, NewMemoryInferenceCache()))
	q := "SELECT sum(card_number) FROM payments"
	if out, err := svc.RewriteQuery(context.Background(), q); err != nil || out != q {
		t.Fatalf("out=%q err=%v", out, err)
	}
	if cache.Len() != 0 {
		t.Error("unverified result was cached")
	}
	if !strings.Contains(logs.String(), `"reason":"llm_classification_incomplete"`) {
		t.Errorf("missing reason: %s", logs.String())
	}

	refuse, _ := newTestService(t, meta, UnsafeModeRefuse, newTestAgent(meta, llm, NewMemoryInferenceCache()))
	if _, err := refuse.RewriteQuery(context.Background(), q); !errors.Is(err, ErrUnverifiedQuery) {
		t.Errorf("refuse mode: err = %v", err)
	}
}

// InferTableMasking strips control and formatting characters from catalog
// names, quotes names that need it, and maps the LLM's quoted answer back to
// the catalog names.
func TestAgent_InferTableMasking(t *testing.T) {
	llm := &promptLLM{text: `Here you go: {"sensitive_columns": [{"column": "\"Card Number\"", "mask_type": "last_n_chars", "reason": "card", "confidence": "high"}],
		"non_sensitive_columns": [{"column": "id", "reason": "key"}]}`}
	meta := bypassTestMetadata()
	meta.InferencePatterns = DefaultMaskingConfig().InferencePatterns
	a := &MaskingAgent{llm: llm, metadata: meta}

	inf, err := a.InferTableMasking(context.Background(), "public", "pay\nments", []string{"id", "Card Number", "x\u202ey"})
	if err != nil {
		t.Fatal(err)
	}
	prompt := llm.sent()
	if strings.Contains(prompt, "pay\nments") || strings.Contains(prompt, "\u202e") {
		t.Errorf("control or formatting characters from catalog names reached the prompt: %q", prompt)
	}
	if !strings.Contains(prompt, "Table: public.payments\n") || !strings.Contains(prompt, `- "Card Number"`) {
		t.Errorf("catalog names not quoted in the prompt: %q", prompt)
	}
	if !strings.Contains(prompt, "Inference patterns for guidance") {
		t.Error("inference patterns missing from the prompt")
	}
	if inf.Schema != "public" || inf.Table != "pay\nments" || inf.MetadataHash == "" {
		t.Errorf("inference = %+v", inf)
	}
	card := inf.Columns["Card Number"]
	if card == nil || !card.IsSensitive || card.MaskType != MaskLastNChars || card.Confidence != "high" {
		t.Errorf("sensitive column = %+v (columns %v)", card, inf.Columns)
	}
	if id := inf.Columns["id"]; id == nil || id.IsSensitive {
		t.Errorf("non-sensitive column = %+v", id)
	}
}

func TestAgent_InferTableMaskingErrors(t *testing.T) {
	a := &MaskingAgent{llm: &fakeLLM{err: errors.New("down")}, metadata: bypassTestMetadata()}
	if _, err := a.InferTableMasking(context.Background(), "public", "t", nil); err == nil {
		t.Error("no columns accepted")
	}
	if _, err := a.InferTableMasking(context.Background(), "public", "t", []string{"a"}); err == nil {
		t.Error("LLM error not returned")
	}
	a.llm = &fakeLLM{text: "no json here"}
	if _, err := a.InferTableMasking(context.Background(), "public", "t", []string{"a"}); err == nil {
		t.Error("non-JSON answer accepted")
	}
}

// NewMaskingAgent wires the Portkey client and the raw-query opt-in.
func TestNewMaskingAgent(t *testing.T) {
	cfg := &config.Config{PortkeyBaseURL: "https://portkey.invalid", LLMSendRawQuery: true}
	a, err := NewMaskingAgent(context.Background(), nil, bypassTestMetadata(), cfg, nil, "db")
	if err != nil {
		t.Fatal(err)
	}
	if !a.sendRawQuery || a.dbName != "db" || a.llm == nil {
		t.Errorf("agent = %+v", a)
	}
	if _, err := NewMaskingAgent(context.Background(), nil, nil, &config.Config{PortkeyBaseURL: "http://portkey.invalid"}, nil, ""); err == nil {
		t.Error("plain http Portkey URL accepted")
	}
}
