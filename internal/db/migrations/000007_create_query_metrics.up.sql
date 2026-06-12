-- Create query_metrics table for performance tracking
-- This table is separate from query_issues to allow async metrics collection
-- and different retention policies
CREATE TABLE IF NOT EXISTS query_metrics (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    -- Timing
    timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    -- Query identification (correlates with query_issues)
    fingerprint VARCHAR(64) NOT NULL,
    query_text TEXT,  -- Optional: full query for reference

    -- Context
    database_name VARCHAR(255),
    client_ip INET,
    username VARCHAR(255),

    -- Latency metrics (in milliseconds)
    llm_latency_ms INTEGER,              -- Time for AI analysis
    backend_latency_ms INTEGER,          -- Time for backend to start responding
    total_latency_ms INTEGER NOT NULL,   -- Total end-to-end time

    -- Additional metrics
    rows_returned BIGINT,                -- Number of rows returned (if available)
    query_status VARCHAR(20),            -- success, error, timeout, blocked
    error_message TEXT                   -- If query failed
);

-- Performance indexes
CREATE INDEX idx_query_metrics_fingerprint ON query_metrics(fingerprint);
CREATE INDEX idx_query_metrics_timestamp ON query_metrics(timestamp DESC);
CREATE INDEX idx_query_metrics_database ON query_metrics(database_name);
CREATE INDEX idx_query_metrics_client_ip ON query_metrics(client_ip);

-- Index for slow query analysis
CREATE INDEX idx_query_metrics_total_latency ON query_metrics(total_latency_ms DESC) WHERE total_latency_ms > 1000;
CREATE INDEX idx_query_metrics_llm_latency ON query_metrics(llm_latency_ms DESC) WHERE llm_latency_ms IS NOT NULL;
CREATE INDEX idx_query_metrics_backend_latency ON query_metrics(backend_latency_ms DESC) WHERE backend_latency_ms IS NOT NULL;

-- Composite index for common time-series queries
CREATE INDEX idx_query_metrics_time_db ON query_metrics(timestamp DESC, database_name);

-- Comments
COMMENT ON TABLE query_metrics IS 'Performance metrics for executed queries (separate from issue reporting)';
COMMENT ON COLUMN query_metrics.fingerprint IS 'Query fingerprint - joins with query_issues.fingerprint';
COMMENT ON COLUMN query_metrics.llm_latency_ms IS 'Time spent in AI analysis (may be 0 if cached)';
COMMENT ON COLUMN query_metrics.backend_latency_ms IS 'Time from sending query to first response from backend';
COMMENT ON COLUMN query_metrics.total_latency_ms IS 'Total time from client request to first response';
COMMENT ON COLUMN query_metrics.query_status IS 'Outcome: success, error, timeout, or blocked';
