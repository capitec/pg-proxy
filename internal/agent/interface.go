package agent

import (
	"context"
)

// Agent is the interface for database-specific query analysis agents
type Agent interface {
	// AnalyzeQuery analyzes a SQL query and returns a decision
	// The database parameter specifies which database the query will run against
	// This is needed for multi-database support with per-database metadata caching
	AnalyzeQuery(ctx context.Context, database string, query string) (*QueryDecision, error)

	// WarmupDatabase ensures metadata is loaded for the given database without
	// running any LLM analysis. For agents that use lazy per-database caching
	// (PostgreSQL) this triggers the cache pool to load from Valkey or the DB.
	// For agents with eagerly-loaded metadata (Redshift) this is a no-op.
	WarmupDatabase(ctx context.Context, database string) error

	// Close closes the agent and releases resources
	Close() error
}

// QueryDecision represents the agent's decision about a query
type QueryDecision struct {
	Approved     bool   `json:"approved"`
	Reason       string `json:"reason"`
	Details      string `json:"details,omitempty"`
	SuggestedFix string `json:"suggested_fix,omitempty"`
}

// Converser abstracts the LLM conversation interface for testability.
// Implementations include PortkeyClient for production and mocks for testing.
type Converser interface {
	// Converse sends messages to the LLM and returns a response.
	// The response may contain text content and/or tool calls.
	Converse(ctx context.Context, systemPrompt string, messages []ConversationMessage, tools []ToolDefinition) (*ConverseResponse, error)
}

// ToolExecutor abstracts tool execution for testability.
// Implementations include PostgreSQLTools for production and mocks for testing.
type ToolExecutor interface {
	// GetToolDefinitions returns the available tool definitions.
	GetToolDefinitions() []ToolDefinition

	// CallTool executes a tool by name with the given arguments.
	CallTool(ctx context.Context, name string, input map[string]any) (string, error)
}
