-- Add approved column to track all query analysis results (not just rejections)
ALTER TABLE query_issues ADD COLUMN IF NOT EXISTS approved BOOLEAN NOT NULL DEFAULT FALSE;

-- Index for filtering by approval status
CREATE INDEX IF NOT EXISTS idx_query_issues_approved ON query_issues(approved);

-- Update comment
COMMENT ON COLUMN query_issues.approved IS 'Whether the query was approved (true) or rejected (false) by the AI agent';
