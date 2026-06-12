-- Restore latency columns to query_issues table (backwards compatibility)
ALTER TABLE query_issues ADD COLUMN IF NOT EXISTS llm_latency_ms INTEGER;
ALTER TABLE query_issues ADD COLUMN IF NOT EXISTS backend_latency_ms INTEGER;
ALTER TABLE query_issues ADD COLUMN IF NOT EXISTS total_latency_ms INTEGER;

-- Restore indexes
CREATE INDEX IF NOT EXISTS idx_query_issues_llm_latency ON query_issues(llm_latency_ms) WHERE llm_latency_ms IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_query_issues_backend_latency ON query_issues(backend_latency_ms) WHERE backend_latency_ms IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_query_issues_total_latency ON query_issues(total_latency_ms) WHERE total_latency_ms IS NOT NULL;
