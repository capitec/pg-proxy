package agent

import (
	"context"
	"errors"
	"testing"
)

// mockConverser implements Converser for testing
type mockConverser struct {
	responses []*ConverseResponse
	errors    []error
	callIndex int
	calls     []mockConverseCall
}

type mockConverseCall struct {
	SystemPrompt string
	Messages     []ConversationMessage
	Tools        []ToolDefinition
}

func (m *mockConverser) Converse(ctx context.Context, systemPrompt string, messages []ConversationMessage, tools []ToolDefinition) (*ConverseResponse, error) {
	m.calls = append(m.calls, mockConverseCall{
		SystemPrompt: systemPrompt,
		Messages:     messages,
		Tools:        tools,
	})

	if m.callIndex >= len(m.responses) {
		return nil, errors.New("no more mock responses")
	}

	resp := m.responses[m.callIndex]
	var err error
	if m.callIndex < len(m.errors) {
		err = m.errors[m.callIndex]
	}
	m.callIndex++
	return resp, err
}

func TestParseDecision(t *testing.T) {
	tests := []struct {
		name         string
		input        string
		wantApproved bool
		wantReason   string
		wantErr      bool
	}{
		{
			name:         "simple approved",
			input:        `{"approved": true, "reason": "Query looks fine"}`,
			wantApproved: true,
			wantReason:   "Query looks fine",
			wantErr:      false,
		},
		{
			name:         "simple rejected",
			input:        `{"approved": false, "reason": "Missing index", "suggested_fix": "CREATE INDEX..."}`,
			wantApproved: false,
			wantReason:   "Missing index",
			wantErr:      false,
		},
		{
			name: "json embedded in text",
			input: `Here is my analysis:

{"approved": true, "reason": "Efficient query", "details": "Uses index scan"}

Let me know if you need more info.`,
			wantApproved: true,
			wantReason:   "Efficient query",
			wantErr:      false,
		},
		{
			name:         "json with markdown code block",
			input:        "```json\n{\"approved\": false, \"reason\": \"Cartesian product detected\"}\n```",
			wantApproved: false,
			wantReason:   "Cartesian product detected",
			wantErr:      false,
		},
		{
			name:    "no json in response",
			input:   "This query looks fine to me.",
			wantErr: true,
		},
		{
			name:    "empty string",
			input:   "",
			wantErr: true,
		},
		{
			name:    "malformed json",
			input:   `{"approved": true, "reason":}`,
			wantErr: true,
		},
		{
			name:    "incomplete json",
			input:   `{"approved": true`,
			wantErr: true,
		},
		{
			name:         "nested braces in details",
			input:        `{"approved": true, "reason": "OK", "details": "Function call: func(){}"}`,
			wantApproved: true,
			wantReason:   "OK",
			wantErr:      false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			decision, err := parseDecision(tt.input)

			if tt.wantErr {
				if err == nil {
					t.Errorf("expected error, got nil")
				}
				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if decision.Approved != tt.wantApproved {
				t.Errorf("Approved = %v, want %v", decision.Approved, tt.wantApproved)
			}

			if decision.Reason != tt.wantReason {
				t.Errorf("Reason = %q, want %q", decision.Reason, tt.wantReason)
			}
		})
	}
}

func TestParseDecision_AllFields(t *testing.T) {
	input := `{
		"approved": false,
		"reason": "Sequential scan on large table",
		"details": "The users table has 1M rows but no index on email column",
		"suggested_fix": "CREATE INDEX idx_users_email ON users(email);"
	}`

	decision, err := parseDecision(input)
	if err != nil {
		t.Fatalf("parseDecision() error = %v", err)
	}

	if decision.Approved {
		t.Error("expected Approved = false")
	}
	if decision.Reason != "Sequential scan on large table" {
		t.Errorf("Reason = %q", decision.Reason)
	}
	if decision.Details == "" {
		t.Error("expected Details to be populated")
	}
	if decision.SuggestedFix == "" {
		t.Error("expected SuggestedFix to be populated")
	}
}

// Tests for the agent loop using mocks

func TestAnalyzeQuery_DirectApproval(t *testing.T) {
	// LLM returns approval immediately without tool calls
	llm := &mockConverser{
		responses: []*ConverseResponse{
			{
				TextContent: `{"approved": true, "reason": "Simple query looks fine"}`,
				ToolCalls:   nil,
			},
		},
	}


	agent := NewPostgreSQLAgentWithDeps(llm, nil, nil)
	decision, err := agent.AnalyzeQuery(context.Background(), "testdb", "SELECT 1")

	if err != nil {
		t.Fatalf("AnalyzeQuery() error = %v", err)
	}
	if !decision.Approved {
		t.Error("expected query to be approved")
	}
	if decision.Reason != "Simple query looks fine" {
		t.Errorf("Reason = %q", decision.Reason)
	}

	// Verify LLM was called once
	if len(llm.calls) != 1 {
		t.Errorf("expected 1 LLM call, got %d", len(llm.calls))
	}
}

func TestAnalyzeQuery_WithToolCalls(t *testing.T) {
	// LLM calls a tool, then returns decision
	llm := &mockConverser{
		responses: []*ConverseResponse{
			{
				TextContent: "",
				ToolCalls: []ToolCall{
					{ID: "call1", Name: "get_schema", Input: map[string]any{"table": "users"}},
				},
			},
			{
				TextContent: `{"approved": false, "reason": "Missing index on email"}`,
				ToolCalls:   nil,
			},
		},
	}


	agent := NewPostgreSQLAgentWithDeps(llm, nil, nil)
	decision, err := agent.AnalyzeQuery(context.Background(), "testdb", "SELECT * FROM users WHERE email = 'test'")

	if err != nil {
		t.Fatalf("AnalyzeQuery() error = %v", err)
	}
	if decision.Approved {
		t.Error("expected query to be rejected")
	}

	// Verify LLM was called twice (initial + after tool result)
	if len(llm.calls) != 2 {
		t.Errorf("expected 2 LLM calls, got %d", len(llm.calls))
	}
}

func TestAnalyzeQuery_MultipleToolCalls(t *testing.T) {
	// LLM calls multiple tools in sequence
	llm := &mockConverser{
		responses: []*ConverseResponse{
			{
				ToolCalls: []ToolCall{
					{ID: "call1", Name: "get_schema", Input: map[string]any{"table": "users"}},
				},
			},
			{
				ToolCalls: []ToolCall{
					{ID: "call2", Name: "get_indexes", Input: map[string]any{"table": "users"}},
				},
			},
			{
				ToolCalls: []ToolCall{
					{ID: "call3", Name: "explain_query", Input: map[string]any{"query": "SELECT * FROM users"}},
				},
			},
			{
				TextContent: `{"approved": true, "reason": "Query uses index efficiently"}`,
			},
		},
	}


	agent := NewPostgreSQLAgentWithDeps(llm, nil, nil)
	decision, err := agent.AnalyzeQuery(context.Background(), "testdb", "SELECT * FROM users")

	if err != nil {
		t.Fatalf("AnalyzeQuery() error = %v", err)
	}
	if !decision.Approved {
		t.Error("expected query to be approved")
	}
}

func TestAnalyzeQuery_ToolError(t *testing.T) {
	// Tool returns error, which should be passed back to LLM
	llm := &mockConverser{
		responses: []*ConverseResponse{
			{
				ToolCalls: []ToolCall{
					{ID: "call1", Name: "get_schema", Input: map[string]any{"table": "nonexistent"}},
				},
			},
			{
				TextContent: `{"approved": true, "reason": "Table doesn't exist but query is syntactically valid"}`,
			},
		},
	}


	agent := NewPostgreSQLAgentWithDeps(llm, nil, nil)
	decision, err := agent.AnalyzeQuery(context.Background(), "testdb", "SELECT * FROM nonexistent")

	if err != nil {
		t.Fatalf("AnalyzeQuery() error = %v", err)
	}

	// Agent should still return a decision (LLM handles the error gracefully)
	if decision == nil {
		t.Error("expected a decision even with tool error")
	}
}

func TestAnalyzeQuery_LLMError(t *testing.T) {
	llm := &mockConverser{
		responses: []*ConverseResponse{nil},
		errors:    []error{errors.New("LLM service unavailable")},
	}


	agent := NewPostgreSQLAgentWithDeps(llm, nil, nil)
	_, err := agent.AnalyzeQuery(context.Background(), "testdb", "SELECT 1")

	if err == nil {
		t.Error("expected error when LLM fails")
	}
	if !errors.Is(err, errors.New("")) && err.Error() != "converse failed: LLM service unavailable" {
		// Check error message contains the expected text
		if err.Error() != "converse failed: LLM service unavailable" {
			t.Errorf("unexpected error: %v", err)
		}
	}
}

func TestAnalyzeQuery_MaxIterations(t *testing.T) {
	// LLM keeps returning tool calls forever
	responses := make([]*ConverseResponse, MaxIterations+1)
	for i := range responses {
		responses[i] = &ConverseResponse{
			ToolCalls: []ToolCall{
				{ID: "call", Name: "get_schema", Input: map[string]any{}},
			},
		}
	}

	llm := &mockConverser{responses: responses}


	agent := NewPostgreSQLAgentWithDeps(llm, nil, nil)
	_, err := agent.AnalyzeQuery(context.Background(), "testdb", "SELECT 1")

	if err == nil {
		t.Error("expected error when max iterations exceeded")
	}
	if !contains(err.Error(), "maximum iterations") {
		t.Errorf("expected max iterations error, got: %v", err)
	}

	// Verify it stopped at MaxIterations
	if len(llm.calls) != MaxIterations {
		t.Errorf("expected %d LLM calls, got %d", MaxIterations, len(llm.calls))
	}
}

func TestAnalyzeQuery_ParallelToolCalls(t *testing.T) {
	// LLM returns multiple tool calls in a single response
	llm := &mockConverser{
		responses: []*ConverseResponse{
			{
				ToolCalls: []ToolCall{
					{ID: "call1", Name: "get_schema", Input: map[string]any{"table": "users"}},
					{ID: "call2", Name: "get_indexes", Input: map[string]any{"table": "users"}},
				},
			},
			{
				TextContent: `{"approved": true, "reason": "All good"}`,
			},
		},
	}


	agent := NewPostgreSQLAgentWithDeps(llm, nil, nil)
	decision, err := agent.AnalyzeQuery(context.Background(), "testdb", "SELECT * FROM users")

	if err != nil {
		t.Fatalf("AnalyzeQuery() error = %v", err)
	}
	if !decision.Approved {
		t.Error("expected approval")
	}
}

func contains(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || len(s) > 0 && containsHelper(s, substr))
}

func containsHelper(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}
