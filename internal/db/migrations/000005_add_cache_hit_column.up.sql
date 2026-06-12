-- Add cache_hit column to track whether a query decision came from cache
ALTER TABLE query_issues ADD COLUMN IF NOT EXISTS cache_hit BOOLEAN NOT NULL DEFAULT FALSE;
