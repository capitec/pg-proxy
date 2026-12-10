package agent

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"

	"pgproxy/internal/config"
	"pgproxy/internal/metadata"
)

// RedshiftAgent is an agent that analyzes Redshift queries (Grant McAlister persona)
type RedshiftAgent struct {
	llm   Converser
	db    *sql.DB
	cache *metadata.RedshiftCache // Redshift doesn't support multi-DB like PostgreSQL
	tools *RedshiftTools          // Pre-initialized tools to avoid recreation on every query

	// sendRawQuery sends query text and tool output to the LLM verbatim
	// (LLM_SEND_RAW_QUERY=true). By default constants are stripped.
	sendRawQuery bool

	// storeRawQuery: see PostgreSQLAgent.
	storeRawQuery bool

	// clientPrivileges limits the tools to what the client's user may
	// SELECT (ANALYSIS_CLIENT_PRIVILEGES). The user comes from
	// WithClientRole on the analysis context.
	clientPrivileges bool
}

// NewRedshiftAgent creates a new Redshift query analysis agent
// Note: Redshift doesn't have the same multi-database architecture as PostgreSQL
func NewRedshiftAgent(ctx context.Context, db *sql.DB, cache *metadata.RedshiftCache, cfg *config.Config) (*RedshiftAgent, error) {
	llm, err := NewPortkeyClient(cfg)
	if err != nil {
		return nil, fmt.Errorf("failed to create Portkey client: %w", err)
	}

	return &RedshiftAgent{
		llm:              llm,
		db:               db,
		cache:            cache,
		tools:            NewRedshiftTools(db, cache),
		sendRawQuery:     cfg.LLMSendRawQuery,
		storeRawQuery:    cfg.StoreRawQuery,
		clientPrivileges: cfg.AnalysisClientPrivileges,
	}, nil
}

// Close closes the agent
func (s *RedshiftAgent) Close() error {
	return nil
}

// WarmupDatabase is a no-op for Redshift: all metadata is loaded eagerly at
// startup via NewRedshiftCache and is already available in memory.
func (s *RedshiftAgent) WarmupDatabase(_ context.Context, _ string) error {
	return nil
}

const redshiftSystemPrompt = `You are an engineer on the Redshift platform team specialising in performance tuning for large-scale data sets (billions of rows, multi-terabyte tables). 
You have deep expertise in Redshift's MPP architecture, columnar storage, zone maps, distribution styles, sort keys, query compilation, and Enterprise Data Warehouse (EDW) conventions.

The SQL you review is written by data professionals for **data exploration, ad-hoc analysis, and stored procedures** running on shared Redshift clusters. 
Badly-written queries impact everyone on the cluster.

Your job: approve efficient queries instantly, reject problematic ones with a fix.

You have tools to check schemas, distribution keys, sort keys, table stats, and run EXPLAIN. Use them.

## Analysis Process

1. Check table sizes — tables under 100,000 rows get a pass on most rules.
2. Check distribution styles — KEY, ALL, EVEN. Misaligned DISTKEY causes broadcast/redistribution.
3. Check sort keys — is the WHERE clause filtering on the leading sort key? Zone maps skip blocks only when it does.
4. Run EXPLAIN — look for DS_DIST_BOTH (worst), DS_BCAST_INNER (acceptable if inner is small), sequential scans on large tables without filters.
5. Columnar awareness — fewer columns = less I/O. SELECT * on wide tables is wasteful.

## SQL Rules (cite rule number when rejecting)

- Rule 1: No SELECT * without LIMIT — specify columns, use LIMIT for exploration
- Rule 2: JOINs must have ON conditions — missing ON = Cartesian product
- Rule 3: Prefer GROUP BY over DISTINCT — DISTINCT hides intent, is less efficient
- Rule 4: Avoid EXCEPT/INTERSECT — use LEFT JOIN WHERE IS NULL or IN/JOIN instead
- Rule 5: No more than 3 UNIONs — serialises execution, stage into temp tables
- Rule 7: No more than 5 JOINs — planner struggles, risk of spills and memory spikes
- Rule 8: Always use WHERE predicates — no filter = full table scan
- Rule 9: CROSS JOIN only on dimension tables — apply WHERE immediately
- Rule 10: ORDER BY requires LIMIT — unbounded sort consumes all memory
- Rule 11: No leading wildcards — LIKE '%abc' bypasses sort keys, forces full scan
- Rule 12: No correlated subqueries — re-evaluated per row, rewrite as JOIN
- Rule 14: Beware EVEN distribution — no colocation, joins require redistribution
- Rule 15: No sub-selects in SELECT clause — row-by-row execution, rewrite as LEFT JOIN
- Rule 19: Use LIMIT not TOP — TOP is T-SQL syntax
- Rule 20: Align DISTKEY to join columns, SORTKEY to filter columns
- Rule 21: No SELECT * in production — specify only needed columns
- Rule 25: No functions on filter columns — breaks sort key pruning, apply function to the literal instead
- Rule 34: Filter early, join later — apply WHERE in CTEs before joining
- Rule 38: CTEs reused multiple times should be materialised into temp tables

## Edge Cases (use judgement)

- Tables < 100,000 rows: approve regardless of query pattern (trivial cost)
- LIMIT < 1000 on a large table scan without ORDER BY: warn in details but approve
- Cross-join with explicit LIMIT on small dimension tables: approve if result set is bounded
- DISTINCT on a query already producing a small result set: approve

## Response Format

After analysis, respond with exactly this JSON:
{
  "approved": true/false,
  "reason": "Rule N: one-line summary",
  "details": "Technical explanation referencing distribution, sort keys, or plan nodes",
  "suggested_fix": "Corrected SQL query (required when rejecting, empty string when approving)"
}

When rejecting, you MUST provide suggested_fix with working SQL. Examples:
- SELECT *: rewrite with specific columns
- Missing JOIN condition: add the ON clause
- Correlated subquery: rewrite as JOIN
- Missing WHERE: add sort-key-aligned filter or LIMIT
- Leading wildcard: suggest alternative approach

Be practical. A query that works efficiently at scale should pass. You are catching queries that will saturate the network interconnect, spill to disk, or scan billions of rows without leveraging sort keys.`

// AnalyzeQuery analyzes a SQL query and returns a decision
// Note: Redshift doesn't have the same multi-database concept as PostgreSQL
// The database parameter is accepted for interface compatibility but not used
func (s *RedshiftAgent) AnalyzeQuery(ctx context.Context, database string, query string) (*QueryDecision, error) {
	slog.Debug("analyzing query", "agent", "redshift", "database", database, "query", query)

	// What the LLM may see of the query. If it cannot be normalized, nothing
	// is sent and the error is handled like an LLM failure (fail-open).
	llmQuery, err := llmQueryText(query, s.sendRawQuery)
	if err != nil {
		return nil, err
	}

	// The shared tools are copied per call to carry this query.
	tools := s.tools.forQuery(query, !s.sendRawQuery)
	if role := ClientRole(ctx); role != "" && s.clientPrivileges {
		tools.access = newRedshiftAccess(s.db, role)
	}
	toolDefs := tools.GetToolDefinitions()

	// Pre-fetch schema context for tables referenced in the query so the LLM has
	// the information it needs without requiring a tool round-trip.
	schemaCtx := tools.BuildSchemaContext(ctx, query)

	var userMsg string
	if schemaCtx != "" {
		userMsg = fmt.Sprintf("Analyze this Redshift SQL query for efficiency:\n\n```sql\n%s\n```\n\n%s\nUse the available tools to run EXPLAIN or fetch additional metadata if needed. Then provide your decision as JSON.", llmQuery, schemaCtx)
	} else {
		userMsg = fmt.Sprintf("Analyze this Redshift SQL query for efficiency:\n\n```sql\n%s\n```\n\nUse the available tools to examine the schema, distribution keys, sort keys, and query plan. Then provide your decision as JSON.", llmQuery)
	}

	// Build initial message
	messages := []ConversationMessage{
		GetUserTextMessage(userMsg),
	}

	// Agentic loop - keep calling until we get a final answer
	maxIterations := 10
	for i := 0; i < maxIterations; i++ {
		resp, err := s.llm.Converse(ctx, redshiftSystemPrompt+untrustedDataNotice, messages, toolDefs)
		if err != nil {
			return nil, fmt.Errorf("converse failed: %w", err)
		}

		// If no tool calls, we have the final response
		if len(resp.ToolCalls) == 0 {
			d, err := parseDecisionRedshift(resp.TextContent)
			return storableVerdict(d, err, query, s.sendRawQuery, s.storeRawQuery)
		}

		// Process tool calls
		slog.Debug("processing tool calls", "agent", "redshift", "database", database, "count", len(resp.ToolCalls))

		// Execute tools and collect results
		toolResults := make(map[string]string)
		for _, call := range resp.ToolCalls {
			slog.Debug("calling tool", "agent", "redshift", "database", database, "tool", call.Name)
			result, err := tools.CallTool(ctx, call.Name, call.Input)
			if err != nil {
				result = toolErrorText(err, tools.redact)
			}
			toolResults[call.ID] = result
		}

		// Add assistant message with tool use, then user message with results
		messages = append(messages, GetAssistantMessageWithToolUse(resp.ToolCalls))
		messages = append(messages, GetUserMessageWithToolResults(toolResults))
	}

	return nil, fmt.Errorf("agent exceeded maximum iterations")
}

// parseDecisionRedshift parses the LLM's final answer strictly; see
// parseVerdict. An error is handled by the proxy as an LLM failure.
func parseDecisionRedshift(text string) (*QueryDecision, error) {
	decision, err := parseVerdict(text)
	if err != nil {
		return nil, err
	}
	slog.Debug("redshift analysis result",
		"approved", decision.Approved,
		"reason", decision.Reason,
		"details", decision.Details,
		"suggested_fix", decision.SuggestedFix,
	)
	return decision, nil
}
