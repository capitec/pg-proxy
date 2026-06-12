-- Remove routed_to column
DROP INDEX IF EXISTS idx_query_issues_routed_to;
ALTER TABLE query_issues DROP COLUMN IF EXISTS routed_to;
