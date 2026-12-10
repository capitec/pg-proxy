# Database Schema Documentation

This document describes the database schema for PGProxy's reporting and metrics system.

## Overview

PGProxy uses **two separate tables** for different purposes:

1. **`query_issues`** - AI analysis decisions and audit trail
2. **`query_metrics`** - Performance metrics and latency tracking

Both are written only with `REPORTER_TYPE=postgres` (to `REPORTER_DB_URL`).
The default, `REPORTER_TYPE=log`, writes issues to the log and records no
metrics at all.

This separation allows for:
- Different access patterns (built-in retention applies one value to both; see Data Retention)
- Optimized queries for each use case
- Clean separation of concerns (what happened vs. how long it took)

## Table: `query_issues`

**Purpose**: Tracks AI analysis decisions, blocked queries, and audit trail

```sql
CREATE TABLE query_issues (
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
    approved BOOLEAN NOT NULL DEFAULT FALSE,
    cache_hit BOOLEAN DEFAULT FALSE,
    routed_to VARCHAR(10),  -- 'fast', 'shunt', or NULL

    -- Agent metadata (columns exist but the proxy never writes them; always NULL)
    agent_persona VARCHAR(100),
    analysis_duration_ms INTEGER
);
```

`query` holds the query **fingerprint** (constants replaced) by default; the
full query text is stored only with `STORE_RAW_QUERY=true`.

### Indexes

```sql
-- Primary lookup indexes
CREATE INDEX idx_query_issues_fingerprint ON query_issues(fingerprint);
CREATE INDEX idx_query_issues_timestamp ON query_issues(timestamp DESC);
CREATE INDEX idx_query_issues_severity ON query_issues(severity);
CREATE INDEX idx_query_issues_was_blocked ON query_issues(was_blocked);
CREATE INDEX idx_query_issues_approved ON query_issues(approved);

-- Context indexes
CREATE INDEX idx_query_issues_client_ip ON query_issues(client_ip);
CREATE INDEX idx_query_issues_database ON query_issues(database_name);

-- Composite indexes
CREATE INDEX idx_query_issues_fingerprint_timestamp ON query_issues(fingerprint, timestamp DESC);

-- Partial indexes (filtered)
CREATE INDEX idx_query_issues_blocked_only ON query_issues(timestamp DESC)
    WHERE was_blocked = true;
CREATE INDEX idx_query_issues_routed_to ON query_issues(routed_to)
    WHERE routed_to IS NOT NULL;
```

### Use Cases

- **Audit Trail**: Who ran what query, when, and what was the decision?
- **Issue Tracking**: What queries have problems and need fixing?
- **Blocking Reports**: Which queries were blocked and why?
- **AI Decision Analysis**: How is the AI agent performing?
- **Shunt Mode Routing**: Which queries went to which node?

## Table: `query_metrics`

**Purpose**: Tracks performance metrics and latency measurements

```sql
CREATE TABLE query_metrics (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    -- Timing
    timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    -- Query identification (correlates with query_issues)
    fingerprint VARCHAR(64) NOT NULL,
    query_text TEXT,

    -- Context
    database_name VARCHAR(255),
    client_ip INET,
    username VARCHAR(255),

    -- Latency metrics (milliseconds)
    llm_latency_ms INTEGER,              -- Time for AI analysis (NULL if cache hit)
    backend_latency_ms INTEGER,          -- Time for backend to start responding (NULL if blocked)
    total_latency_ms INTEGER NOT NULL,   -- Total end-to-end time

    -- Additional metrics
    rows_returned BIGINT,                -- Number of rows returned (if available)
    query_status VARCHAR(20),            -- success, error, blocked ('timeout' is defined but never written)
    error_message TEXT                   -- If query failed
);
```

### Indexes

```sql
-- Primary lookup indexes
CREATE INDEX idx_query_metrics_fingerprint ON query_metrics(fingerprint);
CREATE INDEX idx_query_metrics_timestamp ON query_metrics(timestamp DESC);
CREATE INDEX idx_query_metrics_database ON query_metrics(database_name);
CREATE INDEX idx_query_metrics_client_ip ON query_metrics(client_ip);

-- Performance analysis indexes (filtered)
CREATE INDEX idx_query_metrics_total_latency ON query_metrics(total_latency_ms DESC)
    WHERE total_latency_ms > 1000;
CREATE INDEX idx_query_metrics_llm_latency ON query_metrics(llm_latency_ms DESC)
    WHERE llm_latency_ms IS NOT NULL;
CREATE INDEX idx_query_metrics_backend_latency ON query_metrics(backend_latency_ms DESC)
    WHERE backend_latency_ms IS NOT NULL;

-- Time-series index
CREATE INDEX idx_query_metrics_time_db ON query_metrics(timestamp DESC, database_name);
```

### Use Cases

- **Performance Monitoring**: How long do queries take?
- **Latency Analysis**: Is LLM or backend the bottleneck?
- **SLA Tracking**: What percentage of queries meet performance targets?
- **Time-Series Dashboards**: Latency trends over time
- **Cache Efficiency**: Compare cached vs non-cached query performance

## Field Comparison

| Field | query_issues | query_metrics | Notes |
|-------|-------------|---------------|-------|
| **id** | ✅ | ✅ | Different IDs per table |
| **timestamp** | ✅ | ✅ | When event occurred |
| **query** / **query_text** | ✅ Fingerprint | ⚠️ Optional | Fingerprint by default, full text only with `STORE_RAW_QUERY=true`; metrics may omit |
| **fingerprint** | ✅ | ✅ | **Join key between tables** |
| **database_name** | ✅ | ✅ | Client's database |
| **username** | ✅ | ✅ | User or JWT email |
| **client_ip** | ✅ | ✅ | Client IP address |
| | | | |
| **reason** | ✅ | ❌ | AI's decision reason |
| **details** | ✅ | ❌ | Detailed analysis |
| **suggested_fix** | ✅ | ❌ | How to fix the issue |
| **severity** | ✅ | ❌ | info/warning/critical |
| **approved** | ✅ | ❌ | AI approval decision |
| **was_blocked** | ✅ | ❌ | Whether query was blocked |
| **cache_hit** | ✅ | ❌ | Decision from cache |
| **routed_to** | ✅ | ❌ | fast/shunt node |
| | | | |
| **llm_latency_ms** | ❌ | ✅ | LLM analysis time |
| **backend_latency_ms** | ❌ | ✅ | Backend response time |
| **total_latency_ms** | ❌ | ✅ | End-to-end time |
| **query_status** | ❌ | ✅ | success/error/blocked |
| **error_message** | ❌ | ✅ | Backend error details |
| **rows_returned** | ❌ | ✅ | Result set size |

## Joining Tables

### Example: Slow Queries with Issues

```sql
SELECT
    i.fingerprint,
    i.database_name,
    i.reason,
    i.severity,
    i.approved,
    AVG(m.total_latency_ms) as avg_latency_ms,
    AVG(m.llm_latency_ms) as avg_llm_ms,
    AVG(m.backend_latency_ms) as avg_backend_ms,
    COUNT(DISTINCT m.id) as execution_count
FROM query_issues i
INNER JOIN query_metrics m ON i.fingerprint = m.fingerprint
WHERE i.timestamp > NOW() - INTERVAL '1 hour'
  AND m.timestamp > NOW() - INTERVAL '1 hour'
  AND m.total_latency_ms > 1000  -- Slow queries
GROUP BY i.fingerprint, i.database_name, i.reason, i.severity, i.approved
ORDER BY avg_latency_ms DESC;
```

### Example: Performance Impact of Blocked Queries

```sql
-- How much latency did we save by blocking inefficient queries?
WITH blocked_metrics AS (
    SELECT
        i.fingerprint,
        AVG(m.llm_latency_ms) as avg_analysis_ms,
        COUNT(DISTINCT m.id) as times_blocked
    FROM query_issues i
    INNER JOIN query_metrics m ON i.fingerprint = m.fingerprint
    WHERE i.was_blocked = true
      AND m.query_status = 'blocked'
      AND i.timestamp > NOW() - INTERVAL '24 hours'
      AND m.timestamp > NOW() - INTERVAL '24 hours'
    GROUP BY i.fingerprint
)
SELECT
    COUNT(*) as unique_blocked_patterns,
    SUM(times_blocked) as total_blocks,
    AVG(avg_analysis_ms) as avg_analysis_time_ms
FROM blocked_metrics;
```

## Migration History

| Migration | Purpose |
|-----------|---------|
| `000001` | Create `query_issues` base table |
| `000002` | Create stats tables (not covered here) |
| `000003` | Add `approved` column to `query_issues` |
| `000004` | Add `routed_to` column for shunt mode |
| `000005` | Add `cache_hit` column |
| `000006` | ⚠️ **Deprecated** - Added latency columns (removed by 000008) |
| `000007` | Create `query_metrics` table |
| `000008` | **Clean up** - Remove latency columns from `query_issues` |

## Data Retention Recommendations

### Built-in retention: `REPORTER_RETENTION_DAYS`

The proxy can delete old rows itself. Set `REPORTER_RETENTION_DAYS` to a
number of days (default `0` = keep everything). One value applies to **both**
`query_issues` (or your `REPORTER_TABLE_NAME`) and `query_metrics`; the check
runs at startup and then hourly, deleting in batches of 10,000 rows. It only
runs with `REPORTER_TYPE=postgres`.

If you want different periods per table (as recommended below), leave
`REPORTER_RETENTION_DAYS` at 0 and schedule your own deletes, for example with
`pg_cron`.

### query_issues
**Retention**: 90-180 days
- Important audit trail
- Legal/compliance requirements
- Issue history for debugging

```sql
-- Cleanup job (run daily)
DELETE FROM query_issues
WHERE timestamp < NOW() - INTERVAL '90 days';
```

### query_metrics
**Retention**: 7-30 days
- High-volume time-series data
- Useful for recent performance analysis
- Can be archived to data warehouse if needed

```sql
-- Cleanup job (run daily)
DELETE FROM query_metrics
WHERE timestamp < NOW() - INTERVAL '30 days';
```

### Automated Cleanup with pg_cron

```sql
-- Install pg_cron extension
CREATE EXTENSION pg_cron;

-- Schedule daily cleanup at 3 AM
SELECT cron.schedule(
    'cleanup-query-issues',
    '0 3 * * *',
    $$DELETE FROM query_issues WHERE timestamp < NOW() - INTERVAL '90 days'$$
);

SELECT cron.schedule(
    'cleanup-query-metrics',
    '0 3 * * *',
    $$DELETE FROM query_metrics WHERE timestamp < NOW() - INTERVAL '30 days'$$
);
```

## Best Practices

### 1. Use Appropriate Table for Your Query

| Question | Use This Table |
|----------|---------------|
| "What did the AI decide?" | `query_issues` |
| "Why was this blocked?" | `query_issues` |
| "How long did this take?" | `query_metrics` |
| "What's the P95 latency?" | `query_metrics` |
| "Which queries have problems?" | `query_issues` |
| "Is the backend slow?" | `query_metrics` |

### 2. Join Tables for Comprehensive Analysis

```sql
-- Full picture: Issues + Performance
SELECT
    i.fingerprint,
    i.approved,
    i.severity,
    i.reason,
    COUNT(DISTINCT i.id) as issue_records,
    COUNT(DISTINCT m.id) as execution_records,
    AVG(m.total_latency_ms) as avg_latency_ms
FROM query_issues i
LEFT JOIN query_metrics m ON i.fingerprint = m.fingerprint
WHERE i.timestamp > NOW() - INTERVAL '1 hour'
GROUP BY i.fingerprint, i.approved, i.severity, i.reason;
```

### 3. Partition Large Tables

For high-volume deployments (>10M rows):

```sql
-- Partition query_metrics by month
CREATE TABLE query_metrics_partitioned (
    LIKE query_metrics INCLUDING ALL
) PARTITION BY RANGE (timestamp);

CREATE TABLE query_metrics_2026_03 PARTITION OF query_metrics_partitioned
    FOR VALUES FROM ('2026-03-01') TO ('2026-04-01');
```

## Troubleshooting

### Issues Not Recording Username
- Check: Is connection context being stored during startup?
- Check: Is JWT auth providing email correctly?
- Query: `SELECT username, COUNT(*) FROM query_issues GROUP BY username`

### Metrics Not Recording
- Check: Is `MetricsReporter` initialized in main.go?
- Check: Does `query_metrics` table exist?
- Query: `SELECT COUNT(*) FROM query_metrics WHERE timestamp > NOW() - INTERVAL '5 minutes'`

### Missing Backend Latency
- Expected for: Blocked queries, cache-only queries
- Check: Are queries actually reaching the backend?
- Query: `SELECT query_status, COUNT(*), AVG(backend_latency_ms) FROM query_metrics GROUP BY query_status`

## Related Documentation

- [docs/metrics-guide.md](metrics-guide.md) - Comprehensive metrics queries and examples
- [ARCHITECTURE.md](../ARCHITECTURE.md) - System architecture
- [README.md](../README.md) - Quick start guide
