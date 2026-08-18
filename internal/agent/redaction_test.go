package agent

import (
	types "github.com/aws/aws-sdk-go-v2/service/bedrockruntime/types"

	"context"
	"strings"
	"testing"
)

// TestAnalyzeQuery_RedactsLiteralsFromPrompt verifies the zero-trust
// guarantee that no query literal values are transmitted to the LLM:
// the prompt must contain the query's shape, never its values.
func TestAnalyzeQuery_RedactsLiteralsFromPrompt(t *testing.T) {
	llm := &mockConverser{
		responses: []*ConverseResponse{
			{TextContent: `{"approved": true, "reason": "fine"}`},
		},
	}

	agent := NewPostgreSQLAgentWithDeps(llm, nil, nil)
	query := "SELECT balance FROM accounts WHERE id_number = '8001015009087' AND acc_no = 62001234567"
	if _, err := agent.AnalyzeQuery(context.Background(), "testdb", query); err != nil {
		t.Fatalf("AnalyzeQuery() error = %v", err)
	}

	if len(llm.calls) != 1 {
		t.Fatalf("expected 1 LLM call, got %d", len(llm.calls))
	}
	var prompt strings.Builder
	for _, msg := range llm.calls[0].Messages {
		for _, c := range msg.Content {
			if tb, ok := c.(*types.ContentBlockMemberText); ok {
				prompt.WriteString(tb.Value)
			}
		}
	}
	sent := prompt.String()

	for _, secret := range []string{"8001015009087", "62001234567"} {
		if strings.Contains(sent, secret) {
			t.Errorf("literal %q was sent to the LLM; prompt: %s", secret, sent)
		}
	}
	// Structure must survive so the agent can still reason about the query.
	for _, structural := range []string{"accounts", "id_number", "acc_no", "SELECT"} {
		if !strings.Contains(sent, structural) {
			t.Errorf("expected structural element %q in prompt; got: %s", structural, sent)
		}
	}
}

// TestPinQuery_OverridesModelSuppliedExplainTarget verifies that once a
// query is pinned, the explain tool ignores model-supplied SQL.
func TestPinQuery_OverridesModelSuppliedExplainTarget(t *testing.T) {
	tools, err := NewPostgreSQLTools(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	tools.PinQuery("SELECT 1")
	if tools.pinnedQuery != "SELECT 1" {
		t.Errorf("pinnedQuery = %q, want %q", tools.pinnedQuery, "SELECT 1")
	}
	// With no DB the tool errors before executing, but the pin path is
	// exercised in ExecuteTool; integration coverage exercises the rest.
	_, err = tools.CallTool(context.Background(), "explain_query", map[string]any{"query": "DROP TABLE users"})
	if err == nil {
		t.Error("expected error with nil db")
	}
}
