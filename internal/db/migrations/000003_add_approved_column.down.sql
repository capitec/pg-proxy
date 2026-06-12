-- Remove approved column
DROP INDEX IF EXISTS idx_query_issues_approved;
ALTER TABLE query_issues DROP COLUMN IF EXISTS approved;
