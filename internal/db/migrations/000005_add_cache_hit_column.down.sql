-- Remove cache_hit column
ALTER TABLE query_issues DROP COLUMN IF EXISTS cache_hit;
