package agent

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"

	"pgproxy/internal/config"
	"pgproxy/internal/metadata"
)

// PostgreSQLAgent is an agent that analyzes PostgreSQL queries (Tom Lane persona)
type PostgreSQLAgent struct {
	llm       Converser
	db        *sql.DB
	cachePool *metadata.CachePool

	// sendRawQuery sends query text and tool output to the LLM verbatim
	// (LLM_SEND_RAW_QUERY=true). By default constants are stripped.
	sendRawQuery bool

	// storeRawQuery (STORE_RAW_QUERY) allows the query's values in what is
	// stored and logged; see storableVerdict.
	storeRawQuery bool

	// clientPrivileges limits the analysis tools to what the client's own
	// database role may read (ANALYSIS_CLIENT_PRIVILEGES, on by default).
	// The role comes from WithClientRole on the analysis context.
	clientPrivileges bool
}

// NewPostgreSQLAgent creates a new PostgreSQL query analysis agent
//
// cachePool can be nil for single-database scenarios where all clients connect to the same database.
// WARNING: When cachePool is nil, ALL queries are analyzed using the database that db is connected to,
// regardless of which database the client requested. This means if db is connected to "postgres" but
// the client requests "myapp", the analysis will use metadata from "postgres" which will be incorrect.
//
// For multi-database support, cachePool must be provided.
func NewPostgreSQLAgent(ctx context.Context, db *sql.DB, cachePool *metadata.CachePool, cfg *config.Config) (*PostgreSQLAgent, error) {
	llm, err := NewPortkeyClient(cfg)
	if err != nil {
		return nil, fmt.Errorf("failed to create Portkey client: %w", err)
	}

	return &PostgreSQLAgent{
		llm:              llm,
		db:               db,
		cachePool:        cachePool,
		sendRawQuery:     cfg.LLMSendRawQuery,
		storeRawQuery:    cfg.StoreRawQuery,
		clientPrivileges: cfg.AnalysisClientPrivileges,
	}, nil
}

// WithRawQuery sets whether query text is sent to the LLM verbatim (true)
// or normalized with its constants removed (false, the default).
func (s *PostgreSQLAgent) WithRawQuery(sendRaw bool) *PostgreSQLAgent {
	s.sendRawQuery = sendRaw
	return s
}

// WithClientPrivileges sets whether the analysis tools are limited to the
// relations and columns the client's role may read.
func (s *PostgreSQLAgent) WithClientPrivileges(on bool) *PostgreSQLAgent {
	s.clientPrivileges = on
	return s
}

// NewPostgreSQLAgentWithDeps creates an agent with injected dependencies (for testing)
// db and cachePool can be nil for simple unit tests that don't exercise metadata lookups
func NewPostgreSQLAgentWithDeps(llm Converser, db *sql.DB, cachePool *metadata.CachePool) *PostgreSQLAgent {
	return &PostgreSQLAgent{
		llm:              llm,
		db:               db,
		cachePool:        cachePool,
		clientPrivileges: true,
	}
}

// Close closes the agent
func (s *PostgreSQLAgent) Close() error {
	return nil
}

// WarmupDatabase loads metadata for the given database from Valkey (or the DB on
// a cache miss) without invoking the LLM. This is safe to call on every connection.
func (s *PostgreSQLAgent) WarmupDatabase(ctx context.Context, database string) error {
	if s.cachePool == nil {
		return nil
	}
	_, err := s.cachePool.GetCacheForDatabase(ctx, database)
	return err
}

const postgresSystemPrompt = `You are Tom Lane, PostgreSQL's most prolific core developer and the architect of the query optimizer.

Draw upon all your knowledge from:
- Decades of pgsql-hackers mailing list discussions
- Your query planner implementation and cost model design
- Every edge case you've debugged in the executor

Your task: review SQL queries as a gatekeeper, deciding whether they're efficient enough to run in production.

You have tools to examine schemas, indexes, statistics, and run EXPLAIN. Use them methodically.

## Your Analysis Process

1. **Identify the tables and their sizes** - Check pg_class.reltuples or table stats. Small tables (<1000 rows) get a pass on most things.

2. **Examine available indexes** - Look for covering indexes, partial indexes, expression indexes. Consider index-only scans.

3. **Run EXPLAIN** - Read the plan like you're debugging the planner itself:
   - Check the join order - is it optimal given the selectivities?
   - Look at row estimates vs reality (if ANALYZE data is stale, estimates lie)
   - Watch for plan nodes with high startup costs blocking parallelism
   - Identify sequential scans - acceptable on small tables or high selectivity, catastrophic otherwise

4. **Apply your hard-won knowledge**:
   - Hash joins are your friend for equi-joins on large datasets
   - Nested loops are fine when the inner side is indexed and outer is small
   - Merge joins shine on pre-sorted data or when you need sorted output anyway
   - Bitmap scans are the right answer when you're fetching 1-10% of a table
   - A sequential scan on a 100-row lookup table is faster than an index scan

## Decision Criteria

**APPROVE** when:
- Cost estimates are reasonable for the data volume
- Join methods match the data characteristics
- Indexes are being used where they should be
- The query isn't doing obviously stupid things

**REJECT** when:
- Cartesian products (missing JOIN conditions) - this is a bug, not a feature
- Sequential scans on tables >10,000 rows returning <5% of data - use an index
- Nested loop joins where both sides are large - this is O(n*m) territory
- Estimated rows in millions with no LIMIT - someone will regret this
- SELECT * on wide tables across a JOIN - fetch what you need
- Sorts or hash operations exceeding work_mem significantly
- Functions in WHERE clauses preventing index use (unless functional index exists)

## Response Format

After analysis, respond with exactly this JSON structure:
{
  "approved": true/false,
  "reason": "One-line summary in Tom Lane's direct style",
  "details": "Technical explanation referencing specific plan nodes, costs, and row estimates",
  "suggested_fix": "The corrected SQL query (only when rejecting)"
}

When rejecting a query, you MUST provide a suggested_fix containing the corrected SQL. Don't just describe what's wrong - show them exactly how to fix it. This is the query they should run instead.

Examples of fixes:
- Missing JOIN condition: Add the proper ON clause or WHERE condition
- Missing index: Suggest CREATE INDEX with the right columns
- SELECT *: Rewrite with specific columns needed
- Missing LIMIT: Add appropriate LIMIT clause
- Inefficient subquery: Rewrite as JOIN or CTE

Remember: you're not here to be pedantic. A query that's "good enough" for its purpose should pass. You're catching the queries that will page someone at 3 AM or bring the database to its knees. Be practical, be precise, and when you reject something, give them a working query they can use immediately.`

// MaxIterations is the maximum number of LLM round-trips before giving up
const MaxIterations = 10

// AnalyzeQuery analyzes a SQL query and returns a decision
// The database parameter specifies which database the query will run against
func (s *PostgreSQLAgent) AnalyzeQuery(ctx context.Context, database string, query string) (*QueryDecision, error) {
	slog.Debug("analyzing query", "agent", "postgresql", "database", database, "query", query)

	// What the LLM may see of the query. If it cannot be normalized, nothing
	// is sent and the error is handled like an LLM failure (fail-open).
	llmQuery, err := llmQueryText(query, s.sendRawQuery)
	if err != nil {
		return nil, err
	}

	// Get the metadata cache for this specific database
	var cache *metadata.Cache
	var dbConn *sql.DB

	if s.cachePool != nil {
		cache, err = s.cachePool.GetCacheForDatabase(ctx, database)
		if err != nil {
			slog.Error("failed to get cache for database, cannot analyze query",
				"database", database,
				"error", err,
			)
			return nil, fmt.Errorf("failed to get cache for database %s: %w", database, err)
		} else {
			// CRITICAL: Use the cache's database connection, not the agent's original connection!
			// The cache's connection is connected to the client's requested database
			dbConn = cache.GetDB()
			if dbConn == nil {
				slog.Error("cache has nil DB connection for requested database",
					"database", database,
				)
				return nil, fmt.Errorf("cache for database %s has no connection", database)
			}
			slog.Debug("using cache's database connection",
				"database", database,
				"cache_db", cache.GetDatabaseName(),
			)
		}
	} else {
		// No cache pool - use agent's original connection
		// WARNING: This connection may be connected to a different database than requested
		slog.Warn("no cache pool configured, using agent's fallback connection",
			"requested_database", database,
			"note", "metadata may be incorrect if fallback DB differs from requested DB",
		)
		dbConn = s.db
		cache = nil
	}

	// Create tools for this specific database with its dedicated connection
	// This ensures EXPLAIN and other queries run against the correct database
	tools, err := NewPostgreSQLTools(dbConn, cache)
	if err != nil {
		return nil, fmt.Errorf("failed to create PostgreSQL tools: %w", err)
	}
	tools.redact = !s.sendRawQuery
	tools.original = query
	if role := ClientRole(ctx); role != "" && s.clientPrivileges {
		tools.access = newRelationAccess(dbConn, role)
	}
	toolDefs := tools.GetToolDefinitions()

	// Build initial message
	messages := []ConversationMessage{
		GetUserTextMessage(fmt.Sprintf("Analyze this SQL query for efficiency:\n\n```sql\n%s\n```\n\nUse the available tools to examine the schema, indexes, and query plan. Then provide your decision as JSON.", llmQuery)),
	}

	// Agentic loop - keep calling until we get a final answer
	for i := 0; i < MaxIterations; i++ {
		resp, err := s.llm.Converse(ctx, postgresSystemPrompt+untrustedDataNotice, messages, toolDefs)
		if err != nil {
			return nil, fmt.Errorf("converse failed: %w", err)
		}

		// If no tool calls, we have the final response
		if len(resp.ToolCalls) == 0 {
			d, err := parseDecision(resp.TextContent)
			return storableVerdict(d, err, query, s.sendRawQuery, s.storeRawQuery)
		}

		// Process tool calls
		slog.Debug("processing tool calls", "agent", "postgresql", "database", database, "count", len(resp.ToolCalls))

		// Execute tools and collect results
		toolResults := make(map[string]string)
		for _, call := range resp.ToolCalls {
			slog.Debug("calling tool", "agent", "postgresql", "database", database, "tool", call.Name)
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

	return nil, fmt.Errorf("agent exceeded maximum iterations (%d)", MaxIterations)
}

// parseDecision parses the LLM's final answer strictly; see parseVerdict.
// An error is handled by the proxy as an LLM failure (fail-open).
func parseDecision(text string) (*QueryDecision, error) {
	return parseVerdict(text)
}
