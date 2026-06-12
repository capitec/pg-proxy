-- Remove latency columns from query_issues table
-- These metrics are now tracked in the separate query_metrics table
ALTER TABLE query_issues DROP COLUMN IF EXISTS llm_latency_ms;
ALTER TABLE query_issues DROP COLUMN IF EXISTS backend_latency_ms;
ALTER TABLE query_issues DROP COLUMN IF EXISTS total_latency_ms;

-- Drop indexes that were for latency queries
DROP INDEX IF EXISTS idx_query_issues_llm_latency;
DROP INDEX IF EXISTS idx_query_issues_backend_latency;
DROP INDEX IF EXISTS idx_query_issues_total_latency;

-- Update comments
COMMENT ON TABLE query_issues IS 'Stores SQL query analysis issues detected by PGProxy AI agent (use query_metrics for performance data)';
