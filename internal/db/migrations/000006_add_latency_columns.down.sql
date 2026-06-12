-- Remove latency tracking columns
DROP INDEX IF EXISTS idx_query_issues_total_latency;
DROP INDEX IF EXISTS idx_query_issues_backend_latency;
DROP INDEX IF EXISTS idx_query_issues_llm_latency;

ALTER TABLE query_issues DROP COLUMN IF EXISTS total_latency_ms;
ALTER TABLE query_issues DROP COLUMN IF EXISTS backend_latency_ms;
ALTER TABLE query_issues DROP COLUMN IF EXISTS llm_latency_ms;
