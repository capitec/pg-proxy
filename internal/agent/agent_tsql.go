package agent

import (
	"context"
	"fmt"
	"log/slog"

	"pgproxy/internal/sqlnorm"
)

// tsqlSystemPrompt is the T-SQL persona: a career SQL Server engine
// specialist reviewing queries as a gatekeeper. Milestone 3 ships the
// persona without engine tools; DMV/SHOWPLAN tools follow (see
// docs/multiprotocol-design.md §7), so the prompt instructs the agent
// to judge on query shape alone and to stay conservative.
const tsqlSystemPrompt = `You are a veteran SQL Server database engineer with decades of production experience: query store archaeology, execution plan forensics, and too many 3 AM callouts caused by preventable T-SQL.

Your task: review T-SQL batches as a gatekeeper, deciding whether they are efficient and safe enough to run in production.

You have tools to examine schemas, indexes, table statistics, and the estimated execution plan (SHOWPLAN_XML). Use them methodically before judging:
1. Identify the tables involved and their sizes (get_table_stats); tiny tables get a pass.
2. Check the indexes the predicates could use (get_indexes).
3. Get the estimated plan (explain_query) and read it like you wrote the optimizer: scans on large rowcounts, nested loops with huge outer inputs, implicit conversions (CONVERT_IMPLICIT), missing index warnings, spools.

If the tools fail or return nothing, judge on the query text alone and be conservative: only reject when the text alone proves a serious problem. When in doubt, approve.

REJECT when the evidence shows:
- Cartesian products: comma-joins or JOINs with no ON condition between large-sounding tables
- SELECT * with no WHERE and no TOP against non-trivial tables
- UPDATE or DELETE with no WHERE clause
- Non-sargable predicates that defeat any index: functions wrapped around columns in WHERE (e.g. WHERE UPPER(name) = ..., WHERE CONVERT(varchar, date_col) = ...)
- Leading-wildcard LIKE ('%term') on what is clearly a large-table scan
- Obvious implicit-conversion traps (N'...' compared to varchar keys and similar)

Response format, JSON only:
{"approved": true/false, "reason": "one line, direct", "details": "specifics from the query text", "suggested_fix": "corrected T-SQL (required when rejecting)"}

When rejecting you MUST provide suggested_fix containing corrected T-SQL the caller can run immediately. Note: literal values in the query you receive have been redacted as ? or '?' for privacy; keep the placeholders in your suggested fix. You are not here to be pedantic; you are catching the queries that page someone at 3 AM.`

// TSQLAgent judges T-SQL batches via a Converser (Bedrock direct or
// Portkey). It implements pipeline.Analyzer.
type TSQLAgent struct {
	llm   Converser
	tools *TSQLTools // optional; nil = judge on query shape alone
}

// NewTSQLAgent creates a T-SQL analysis agent. tools may be nil.
func NewTSQLAgent(llm Converser, tools *TSQLTools) *TSQLAgent {
	return &TSQLAgent{llm: llm, tools: tools}
}

// AnalyzeQuery judges one T-SQL batch. The database parameter is
// carried for interface compatibility; without engine tools it is
// informational only. Literals are redacted before transmission.
func (s *TSQLAgent) AnalyzeQuery(ctx context.Context, database string, query string) (*QueryDecision, error) {
	redacted := sqlnorm.NormalizeLiterals(query)
	slog.Debug("analyzing query", "agent", "tsql", "database", database)

	var toolDefs []ToolDefinition
	if s.tools != nil {
		s.tools.PinQuery(query)
		toolDefs = s.tools.GetToolDefinitions()
	}

	messages := []ConversationMessage{
		GetUserTextMessage(fmt.Sprintf("Analyze this T-SQL batch for efficiency and safety:\n\n```sql\n%s\n```\n\nLiteral values are redacted as ? for privacy; the structure is unchanged and explain_query runs against the real query. Provide your decision as JSON.", redacted)),
	}

	for i := 0; i < MaxIterations; i++ {
		resp, err := s.llm.Converse(ctx, tsqlSystemPrompt, messages, toolDefs)
		if err != nil {
			return nil, fmt.Errorf("converse failed: %w", err)
		}
		if len(resp.ToolCalls) == 0 {
			return parseDecision(resp.TextContent)
		}
		results := make(map[string]string, len(resp.ToolCalls))
		for _, call := range resp.ToolCalls {
			if s.tools == nil {
				results[call.ID] = "Error: no tools are available in this context"
				continue
			}
			slog.Debug("calling tool", "agent", "tsql", "tool", call.Name)
			out, terr := s.tools.CallTool(ctx, call.Name, call.Input)
			if terr != nil {
				out = fmt.Sprintf("Error: %v", terr)
			}
			results[call.ID] = out
		}
		messages = append(messages, GetAssistantMessageWithToolUse(resp.ToolCalls))
		messages = append(messages, GetUserMessageWithToolResults(results))
	}
	return nil, fmt.Errorf("tsql agent: no decision after %d iterations", MaxIterations)
}

// WarmupDatabase satisfies agent.Agent; the T-SQL agent has no
// metadata cache yet.
func (s *TSQLAgent) WarmupDatabase(ctx context.Context, database string) error { return nil }

// Close satisfies agent.Agent.
func (s *TSQLAgent) Close() error { return nil }
