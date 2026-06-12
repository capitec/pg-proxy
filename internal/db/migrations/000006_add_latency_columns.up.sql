-- DEPRECATED: These columns are removed by migration 000008
-- This migration is kept for historical purposes and databases at intermediate states
-- Performance metrics are now tracked in the separate query_metrics table (migration 000007)
--
-- Add latency tracking columns for performance monitoring (TEMPORARY)
ALTER TABLE query_issues ADD COLUMN IF NOT EXISTS llm_latency_ms INTEGER;
ALTER TABLE query_issues ADD COLUMN IF NOT EXISTS backend_latency_ms INTEGER;
ALTER TABLE query_issues ADD COLUMN IF NOT EXISTS total_latency_ms INTEGER;

-- Add indexes for latency queries
CREATE INDEX IF NOT EXISTS idx_query_issues_llm_latency ON query_issues(llm_latency_ms) WHERE llm_latency_ms IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_query_issues_backend_latency ON query_issues(backend_latency_ms) WHERE backend_latency_ms IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_query_issues_total_latency ON query_issues(total_latency_ms) WHERE total_latency_ms IS NOT NULL;

-- Add comments
COMMENT ON COLUMN query_issues.llm_latency_ms IS 'Time taken for AI/LLM analysis in milliseconds';
COMMENT ON COLUMN query_issues.backend_latency_ms IS 'Time for backend database to start returning data in milliseconds';
COMMENT ON COLUMN query_issues.total_latency_ms IS 'Total end-to-end query execution time in milliseconds';
