package masking

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/bedrockruntime/types"

	"pgproxy/internal/agent"
)

// promptLLM records the prompt text it is sent and returns a fixed answer.
type promptLLM struct {
	mu     sync.Mutex
	prompt strings.Builder
	text   string
}

func (p *promptLLM) Converse(ctx context.Context, systemPrompt string, messages []agent.ConversationMessage, tools []agent.ToolDefinition) (*agent.ConverseResponse, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, m := range messages {
		for _, b := range m.Content {
			if t, ok := b.(*types.ContentBlockMemberText); ok {
				p.prompt.WriteString(t.Value)
			}
		}
	}
	return &agent.ConverseResponse{TextContent: p.text}, nil
}

func (p *promptLLM) sent() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.prompt.String()
}

// The masking prompt carries the normalized query, never its literals. The
// LLM's own SQL is written against that normalized text, so when its
// classification does not cover every table the query goes to the
// unverified path rather than forwarding SQL with unbound $n placeholders.
func TestMaskingPrompt_NormalizedQueryAndNoLLMSQLFallback(t *testing.T) {
	meta := bypassTestMetadata()
	// The LLM classifies nothing usable but returns SQL.
	llm := &promptLLM{text: `{"rewritten_query": "SELECT '***' AS card_number FROM payments WHERE note = $1", "newly_masked_columns": [], "unmasked_columns": []}`}
	a := newTestAgent(meta, nil, nil)
	a.llm = llm
	logs := captureLogs(t)
	svc, _ := newTestService(t, meta, "", a)

	q := "SELECT card_number FROM payments WHERE note = 'patient has HIV'"
	out, err := svc.RewriteQuery(context.Background(), q)
	if err != nil {
		t.Fatalf("read failed: %v", err)
	}
	if strings.Contains(llm.sent(), "patient has HIV") {
		t.Errorf("literal sent to the LLM: %s", llm.sent())
	}
	if !strings.Contains(llm.sent(), "$1") {
		t.Errorf("normalized query not sent: %s", llm.sent())
	}
	if strings.Contains(out, "$1") {
		t.Errorf("LLM SQL with placeholders was forwarded: %s", out)
	}
	if !strings.Contains(logs.String(), `"reason":"llm_classification_incomplete"`) {
		t.Errorf("missing unverified log: %s", logs.String())
	}

	// LLM_SEND_RAW_QUERY=true keeps the previous behaviour.
	raw := &promptLLM{text: llm.text}
	a2 := newTestAgent(meta, nil, nil)
	a2.llm = raw
	a2.sendRawQuery = true
	svc2, _ := newTestService(t, meta, "", a2)
	if _, err := svc2.RewriteQuery(context.Background(), q); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(raw.sent(), "patient has HIV") {
		t.Error("raw opt-in did not send the query verbatim")
	}
}
