-- Add routed_to column for shunt mode tracking
ALTER TABLE query_issues ADD COLUMN IF NOT EXISTS routed_to VARCHAR(10);

-- Add index for filtering by routing destination
CREATE INDEX IF NOT EXISTS idx_query_issues_routed_to ON query_issues(routed_to) WHERE routed_to IS NOT NULL;
