-- Create aggregated statistics table for dashboard/reporting
CREATE TABLE IF NOT EXISTS query_issue_stats (
    id SERIAL PRIMARY KEY,
    
    -- Time bucket (hourly aggregation)
    hour_bucket TIMESTAMPTZ NOT NULL,
    
    -- Dimensions
    fingerprint VARCHAR(64) NOT NULL,
    severity VARCHAR(20) NOT NULL,
    database_name VARCHAR(255),
    
    -- Metrics
    total_count INTEGER NOT NULL DEFAULT 0,
    blocked_count INTEGER NOT NULL DEFAULT 0,
    logged_count INTEGER NOT NULL DEFAULT 0,
    
    -- Sample query (first seen in this bucket)
    sample_query TEXT,
    sample_reason TEXT,
    
    -- Timestamps
    first_seen TIMESTAMPTZ NOT NULL,
    last_seen TIMESTAMPTZ NOT NULL,
    
    -- Unique constraint for upsert
    CONSTRAINT uq_stats_bucket_fingerprint UNIQUE (hour_bucket, fingerprint, severity, database_name)
);

-- Indexes for statistics queries
CREATE INDEX idx_stats_hour_bucket ON query_issue_stats(hour_bucket DESC);
CREATE INDEX idx_stats_fingerprint ON query_issue_stats(fingerprint);
CREATE INDEX idx_stats_total_count ON query_issue_stats(total_count DESC);

-- Materialized view for top issues (refreshed periodically)
CREATE MATERIALIZED VIEW IF NOT EXISTS top_query_issues AS
SELECT 
    fingerprint,
    severity,
    COUNT(*) as total_occurrences,
    COUNT(*) FILTER (WHERE was_blocked) as blocked_count,
    MAX(timestamp) as last_seen,
    MIN(timestamp) as first_seen,
    mode() WITHIN GROUP (ORDER BY reason) as common_reason,
    (SELECT query FROM query_issues qi2 WHERE qi2.fingerprint = qi.fingerprint ORDER BY timestamp DESC LIMIT 1) as latest_query
FROM query_issues qi
WHERE timestamp > NOW() - INTERVAL '7 days'
GROUP BY fingerprint, severity
ORDER BY total_occurrences DESC
LIMIT 100;

CREATE UNIQUE INDEX idx_top_issues_fingerprint ON top_query_issues(fingerprint, severity);

-- Function to refresh the materialized view
CREATE OR REPLACE FUNCTION refresh_top_query_issues()
RETURNS void AS $$
BEGIN
    REFRESH MATERIALIZED VIEW CONCURRENTLY top_query_issues;
END;
$$ LANGUAGE plpgsql;

COMMENT ON TABLE query_issue_stats IS 'Hourly aggregated statistics for query issues';
COMMENT ON MATERIALIZED VIEW top_query_issues IS 'Top 100 query issues from the last 7 days';
