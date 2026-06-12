-- Create query_issues table for logging SQL analysis issues
CREATE TABLE IF NOT EXISTS query_issues (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    -- Timing
    timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    
    -- Query details
    query TEXT NOT NULL,
    fingerprint VARCHAR(64) NOT NULL,
    query_hash VARCHAR(64) GENERATED ALWAYS AS (md5(query)) STORED,
    
    -- Analysis result
    reason TEXT NOT NULL,
    details TEXT,
    suggested_fix TEXT,
    severity VARCHAR(20) NOT NULL CHECK (severity IN ('info', 'warning', 'critical')),
    
    -- Context
    client_ip INET,
    database_name VARCHAR(255),
    username VARCHAR(255),
    application_name VARCHAR(255),
    
    -- Outcome
    was_blocked BOOLEAN NOT NULL DEFAULT FALSE,
    
    -- Agent metadata
    agent_persona VARCHAR(100),
    analysis_duration_ms INTEGER,
    cache_hit BOOLEAN DEFAULT FALSE
);

-- Performance indexes
CREATE INDEX idx_query_issues_fingerprint ON query_issues(fingerprint);
CREATE INDEX idx_query_issues_timestamp ON query_issues(timestamp DESC);
CREATE INDEX idx_query_issues_severity ON query_issues(severity);
CREATE INDEX idx_query_issues_was_blocked ON query_issues(was_blocked);
CREATE INDEX idx_query_issues_client_ip ON query_issues(client_ip);
CREATE INDEX idx_query_issues_database ON query_issues(database_name);

-- Composite index for common queries
CREATE INDEX idx_query_issues_fingerprint_timestamp ON query_issues(fingerprint, timestamp DESC);

-- Partial index for blocked queries (commonly filtered)
CREATE INDEX idx_query_issues_blocked_only ON query_issues(timestamp DESC) WHERE was_blocked = true;

-- Comment on table
COMMENT ON TABLE query_issues IS 'Stores SQL query analysis issues detected by PGProxy AI agent';
COMMENT ON COLUMN query_issues.fingerprint IS 'Normalized query hash for grouping similar queries';
COMMENT ON COLUMN query_issues.severity IS 'Issue severity: info, warning, or critical';
COMMENT ON COLUMN query_issues.was_blocked IS 'Whether the query was blocked (true) or just logged (false)';
