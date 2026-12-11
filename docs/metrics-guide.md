# Query Metrics Guide

This guide covers the query performance metrics system in PGProxy, including database schema, configuration, and practical query examples.

## Overview

PGProxy tracks comprehensive performance metrics for all queries in a separate `query_metrics` table. This provides detailed visibility into:

- **LLM Analysis Latency** - Time spent in Claude AI analysis
- **Backend Latency** - Time for PostgreSQL to start responding
- **Total End-to-End Latency** - Complete request-to-response time
- **Query Outcomes** - Success, errors, blocked queries

The metrics system is **separate from issue reporting** (`query_issues` table), allowing:
- Separate tables (note: the built-in `REPORTER_RETENTION_DAYS` applies one value to both)
- Async metrics collection without blocking
- Different access patterns optimized for time-series analysis

## Database Schema

PGProxy uses **two tables** with different purposes:

| Table | Purpose | Contains |
|-------|---------|----------|
| `query_issues` | AI decisions & audit | What was decided and why |
| `query_metrics` | Performance data | How long things took |

Both tables share the **`fingerprint`** field as a join key to correlate issues with performance.

### Table: `query_issues` (Issue Reporting)

```sql
CREATE TABLE query_issues (
    -- Core
    id UUID PRIMARY KEY,
    timestamp TIMESTAMPTZ NOT NULL,
    query TEXT NOT NULL,
    fingerprint VARCHAR(64) NOT NULL,

    -- AI Analysis Result
    reason TEXT NOT NULL,               -- Why was this flagged/approved?
    details TEXT,                       -- Detailed AI analysis
    suggested_fix TEXT,                 -- How to fix the issue
    severity VARCHAR(20) NOT NULL,      -- info, warning, critical

    -- Context
    client_ip INET,
    database_name VARCHAR(255),
    username VARCHAR(255),
    application_name VARCHAR(255),

    -- Outcome
    approved BOOLEAN NOT NULL,          -- AI approved or rejected?
    was_blocked BOOLEAN NOT NULL,       -- Actually blocked in blocking mode?
    cache_hit BOOLEAN DEFAULT FALSE,    -- Decision came from cache?
    routed_to VARCHAR(10),              -- Shunt mode: 'fast' or 'shunt'

    -- Metadata
    agent_persona VARCHAR(100),
    analysis_duration_ms INTEGER
);
```

**Note**: `query_issues` does NOT contain query execution latency. Use `query_metrics` for performance data.

### Table: `query_metrics` (Performance Tracking)

```sql
CREATE TABLE query_metrics (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    -- Timing
    timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    -- Query identification
    fingerprint VARCHAR(64) NOT NULL,      -- Normalized query hash (joins with query_issues)
    query_text TEXT,                       -- Fingerprint by default; full text only with STORE_RAW_QUERY=true

    -- Context
    database_name VARCHAR(255),
    client_ip INET,
    username VARCHAR(255),

    -- Latency metrics (milliseconds)
    llm_latency_ms INTEGER,                -- Time for AI analysis (NULL if cache hit)
    backend_latency_ms INTEGER,            -- Time for backend to start responding (NULL if blocked)
    total_latency_ms INTEGER NOT NULL,     -- Total end-to-end time

    -- Additional metrics
    rows_returned BIGINT,                  -- Number of rows returned (if available)
    query_status VARCHAR(20),              -- success, error, blocked ('timeout' is never written)
    error_message TEXT                     -- If query failed
);
```

### Indexes

```sql
-- Performance indexes
CREATE INDEX idx_query_metrics_fingerprint ON query_metrics(fingerprint);
CREATE INDEX idx_query_metrics_timestamp ON query_metrics(timestamp DESC);
CREATE INDEX idx_query_metrics_database ON query_metrics(database_name);
CREATE INDEX idx_query_metrics_client_ip ON query_metrics(client_ip);

-- Slow query analysis
CREATE INDEX idx_query_metrics_total_latency ON query_metrics(total_latency_ms DESC)
    WHERE total_latency_ms > 1000;
CREATE INDEX idx_query_metrics_llm_latency ON query_metrics(llm_latency_ms DESC)
    WHERE llm_latency_ms IS NOT NULL;
CREATE INDEX idx_query_metrics_backend_latency ON query_metrics(backend_latency_ms DESC)
    WHERE backend_latency_ms IS NOT NULL;

-- Time-series queries
CREATE INDEX idx_query_metrics_time_db ON query_metrics(timestamp DESC, database_name);
```

## Data Flow

```
Query Received
    ↓
    ├─→ AI Analysis
    │   ├─→ Decision (approved/rejected)
    │   ├─→ Reason & suggested fix
    │   └─→ Log to query_issues ✅
    │
    ├─→ Execute (if approved) or Block
    │   ├─→ Track LLM latency
    │   ├─→ Track backend latency
    │   ├─→ Track total latency
    │   └─→ Log to query_metrics ✅
    │
    └─→ Return to client
```

**Key Points**:
- **Issue reporting happens during analysis** (before backend execution)
- **Metrics reporting happens after backend responds** (complete timing data)
- **Blocked queries**: Recorded in both tables (with `query_status='blocked'` in metrics)
- **Successful queries**: Recorded in both tables (with full latency in metrics)

## Configuration

### Proxy Setup

```go
package main

import (
    "context"
    "pgproxy/internal/proxy"
    "pgproxy/internal/reporter"
)

func main() {
    ctx := context.Background()

    // Create metrics reporter
    metricsReporter, err := reporter.NewPostgresMetricsReporter(ctx, reporter.PostgresMetricsConfig{
        DB:          reporterDB,
        TableName:   "query_metrics",
        AutoMigrate: true,
    })
    if err != nil {
        log.Fatal(err)
    }

    // Configure proxy with metrics
    proxy := proxy.New(proxy.Config{
        ListenAddr:      ":5432",
        BackendAddr:     "postgres:5433",
        Mode:            config.ModeBlocking,
        Analyzer:        agent,
        Cache:           cache,
        Reporter:        issueReporter,      // For query_issues table
        MetricsReporter: metricsReporter,    // For query_metrics table ← Add this
    })

    log.Fatal(proxy.ListenAndServe())
}
```

### Environment Variables

Metrics are recorded **only with `REPORTER_TYPE=postgres`**. The default,
`REPORTER_TYPE=log`, disables them (startup logs "metrics reporter disabled").
They use the same database as issue reporting:

```bash
REPORTER_TYPE=postgres
REPORTER_DB_URL=postgres://user:pass@reporter-host:5432/reports?sslmode=verify-full
# Optional: show full query text instead of the fingerprint in query_text
# STORE_RAW_QUERY=true
# Optional: delete rows older than N days from both tables, checked hourly
# REPORTER_RETENTION_DAYS=30
```

`query_text` previews in the examples below show the fingerprint (constants
replaced) unless `STORE_RAW_QUERY=true`.

## Quick Reference: Which Table Should I Query?

| Your Question | Query This Table | Example Field |
|---------------|-----------------|---------------|
| "How long did this query take?" | `query_metrics` | `total_latency_ms` |
| "Why was this query rejected?" | `query_issues` | `reason`, `details` |
| "What's the P95 latency?" | `query_metrics` | `PERCENTILE_CONT(0.95)` |
| "What's the suggested fix?" | `query_issues` | `suggested_fix` |
| "Is the backend or LLM slower?" | `query_metrics` | `llm_latency_ms`, `backend_latency_ms` |
| "Which queries are critical issues?" | `query_issues` | `severity = 'critical'` |
| "What queries are being blocked?" | `query_issues` | `was_blocked = true` |
| "How many queries failed?" | `query_metrics` | `query_status = 'error'` |
| "Which queries went to shunt node?" | `query_issues` | `routed_to = 'shunt'` |
| "Show me slow queries WITH issues" | **Join both** | See section 6 below |
| "How many times was this query run?" | `query_issues` | See section 10 below |

## Query Examples

### 1. Slow Query Analysis

#### Find Slowest Queries (Overall)
```sql
SELECT
    fingerprint,
    AVG(total_latency_ms) as avg_ms,
    MAX(total_latency_ms) as max_ms,
    MIN(total_latency_ms) as min_ms,
    COUNT(*) as executions,
    MAX(timestamp) as last_seen
FROM query_metrics
WHERE timestamp > NOW() - INTERVAL '1 hour'
GROUP BY fingerprint
ORDER BY avg_ms DESC
LIMIT 10;
```

#### Top 10 Slowest Individual Executions
```sql
SELECT
    timestamp,
    database_name,
    total_latency_ms,
    llm_latency_ms,
    backend_latency_ms,
    query_status,
    LEFT(query_text, 100) as query_preview
FROM query_metrics
WHERE timestamp > NOW() - INTERVAL '24 hours'
ORDER BY total_latency_ms DESC
LIMIT 10;
```

### 2. LLM vs Backend Performance

#### Average Latency Breakdown by Database
```sql
SELECT
    database_name,
    COUNT(*) as total_queries,
    AVG(llm_latency_ms) as avg_llm_ms,
    AVG(backend_latency_ms) as avg_backend_ms,
    AVG(total_latency_ms) as avg_total_ms,
    -- Percentage breakdown
    ROUND(100.0 * AVG(llm_latency_ms) / NULLIF(AVG(total_latency_ms), 0), 1) as llm_pct,
    ROUND(100.0 * AVG(backend_latency_ms) / NULLIF(AVG(total_latency_ms), 0), 1) as backend_pct
FROM query_metrics
WHERE llm_latency_ms IS NOT NULL
  AND backend_latency_ms IS NOT NULL
  AND timestamp > NOW() - INTERVAL '1 hour'
GROUP BY database_name
ORDER BY avg_total_ms DESC;
```

#### Queries Where LLM is the Bottleneck
```sql
SELECT
    fingerprint,
    COUNT(*) as executions,
    AVG(llm_latency_ms) as avg_llm_ms,
    AVG(backend_latency_ms) as avg_backend_ms,
    AVG(total_latency_ms) as avg_total_ms
FROM query_metrics
WHERE llm_latency_ms > backend_latency_ms  -- LLM slower than backend
  AND timestamp > NOW() - INTERVAL '1 hour'
GROUP BY fingerprint
ORDER BY avg_llm_ms DESC
LIMIT 20;
```

#### Queries Where Backend is the Bottleneck
```sql
SELECT
    fingerprint,
    database_name,
    COUNT(*) as executions,
    AVG(llm_latency_ms) as avg_llm_ms,
    AVG(backend_latency_ms) as avg_backend_ms,
    AVG(total_latency_ms) as avg_total_ms
FROM query_metrics
WHERE backend_latency_ms > llm_latency_ms  -- Backend slower than LLM
  AND timestamp > NOW() - INTERVAL '1 hour'
GROUP BY fingerprint, database_name
ORDER BY avg_backend_ms DESC
LIMIT 20;
```

### 3. Cache Efficiency

#### Compare Cached vs Non-Cached Query Performance
```sql
WITH cache_performance AS (
    SELECT
        CASE
            WHEN llm_latency_ms = 0 OR llm_latency_ms IS NULL THEN 'cache_hit'
            ELSE 'cache_miss'
        END as cache_status,
        COUNT(*) as query_count,
        AVG(total_latency_ms) as avg_total_ms,
        AVG(backend_latency_ms) as avg_backend_ms
    FROM query_metrics
    WHERE timestamp > NOW() - INTERVAL '1 hour'
      AND query_status = 'success'
    GROUP BY cache_status
)
SELECT
    cache_status,
    query_count,
    ROUND(avg_total_ms, 2) as avg_total_ms,
    ROUND(avg_backend_ms, 2) as avg_backend_ms,
    ROUND(100.0 * query_count / SUM(query_count) OVER (), 1) as pct_of_total
FROM cache_performance
ORDER BY cache_status;
```

### 4. Percentile Analysis

#### Time-Series Latency Percentiles (Hourly)
```sql
SELECT
    DATE_TRUNC('hour', timestamp) as hour,
    COUNT(*) as query_count,
    ROUND(PERCENTILE_CONT(0.50) WITHIN GROUP (ORDER BY total_latency_ms), 2) as p50_ms,
    ROUND(PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY total_latency_ms), 2) as p95_ms,
    ROUND(PERCENTILE_CONT(0.99) WITHIN GROUP (ORDER BY total_latency_ms), 2) as p99_ms,
    ROUND(MAX(total_latency_ms), 2) as max_ms
FROM query_metrics
WHERE timestamp > NOW() - INTERVAL '24 hours'
GROUP BY hour
ORDER BY hour DESC;
```

#### Percentiles by Database
```sql
SELECT
    database_name,
    COUNT(*) as query_count,
    ROUND(PERCENTILE_CONT(0.50) WITHIN GROUP (ORDER BY total_latency_ms), 2) as p50_ms,
    ROUND(PERCENTILE_CONT(0.75) WITHIN GROUP (ORDER BY total_latency_ms), 2) as p75_ms,
    ROUND(PERCENTILE_CONT(0.90) WITHIN GROUP (ORDER BY total_latency_ms), 2) as p90_ms,
    ROUND(PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY total_latency_ms), 2) as p95_ms,
    ROUND(PERCENTILE_CONT(0.99) WITHIN GROUP (ORDER BY total_latency_ms), 2) as p99_ms
FROM query_metrics
WHERE timestamp > NOW() - INTERVAL '1 hour'
GROUP BY database_name
ORDER BY p99_ms DESC;
```

### 5. Query Status Analysis

#### Query Outcomes Summary
```sql
SELECT
    query_status,
    COUNT(*) as count,
    ROUND(100.0 * COUNT(*) / SUM(COUNT(*)) OVER (), 2) as percentage,
    AVG(total_latency_ms) as avg_latency_ms,
    MAX(total_latency_ms) as max_latency_ms
FROM query_metrics
WHERE timestamp > NOW() - INTERVAL '1 hour'
GROUP BY query_status
ORDER BY count DESC;
```

#### Blocked Query Analysis
```sql
SELECT
    fingerprint,
    database_name,
    COUNT(*) as blocked_count,
    AVG(llm_latency_ms) as avg_analysis_time_ms,
    MAX(timestamp) as last_blocked
FROM query_metrics
WHERE query_status = 'blocked'
  AND timestamp > NOW() - INTERVAL '24 hours'
GROUP BY fingerprint, database_name
ORDER BY blocked_count DESC
LIMIT 20;
```

#### Failed Queries with Error Messages
```sql
SELECT
    timestamp,
    database_name,
    client_ip,
    total_latency_ms,
    error_message,
    LEFT(query_text, 100) as query_preview
FROM query_metrics
WHERE query_status = 'error'
  AND timestamp > NOW() - INTERVAL '1 hour'
ORDER BY timestamp DESC
LIMIT 50;
```

### 6. Joining with Query Issues

**Why Join?** Each table has different data:
- `query_issues`: AI reasoning, suggested fixes, severity
- `query_metrics`: Latency measurements, query status

Join them via **`fingerprint`** to get the complete picture.

#### Get Complete Query Information (Issues + Performance)
```sql
-- For a specific query pattern, get both AI analysis and performance data
WITH latest_issue AS (
    SELECT DISTINCT ON (fingerprint)
        fingerprint,
        reason,
        details,
        suggested_fix,
        severity,
        approved,
        was_blocked
    FROM query_issues
    WHERE fingerprint = 'your_fingerprint_here'
    ORDER BY fingerprint, timestamp DESC
)
SELECT
    m.timestamp,
    m.database_name,
    m.username,
    -- Performance metrics
    m.llm_latency_ms,
    m.backend_latency_ms,
    m.total_latency_ms,
    m.query_status,
    -- AI analysis
    i.reason,
    i.severity,
    i.suggested_fix,
    i.approved,
    i.was_blocked
FROM query_metrics m
LEFT JOIN latest_issue i ON m.fingerprint = i.fingerprint
WHERE m.fingerprint = 'your_fingerprint_here'
  AND m.timestamp > NOW() - INTERVAL '24 hours'
ORDER BY m.timestamp DESC
LIMIT 50;
```

#### Queries That Are Both Slow AND Have Issues
```sql
SELECT
    m.fingerprint,
    m.database_name,
    COUNT(DISTINCT m.id) as execution_count,
    AVG(m.total_latency_ms) as avg_latency_ms,
    MAX(m.total_latency_ms) as max_latency_ms,
    COUNT(DISTINCT i.id) as issue_count,
    STRING_AGG(DISTINCT i.severity::text, ', ') as severities,
    STRING_AGG(DISTINCT i.reason, ' | ') as issue_reasons
FROM query_metrics m
LEFT JOIN query_issues i ON m.fingerprint = i.fingerprint
WHERE m.total_latency_ms > 1000  -- Queries slower than 1 second
  AND m.timestamp > NOW() - INTERVAL '24 hours'
GROUP BY m.fingerprint, m.database_name
HAVING COUNT(DISTINCT i.id) > 0  -- Only queries with issues
ORDER BY avg_latency_ms DESC
LIMIT 20;
```

#### Compare Approved vs Rejected Query Performance
```sql
SELECT
    i.approved,
    COUNT(DISTINCT m.id) as execution_count,
    AVG(m.total_latency_ms) as avg_total_ms,
    AVG(m.llm_latency_ms) as avg_llm_ms,
    AVG(m.backend_latency_ms) as avg_backend_ms
FROM query_metrics m
INNER JOIN query_issues i ON m.fingerprint = i.fingerprint
WHERE m.timestamp > NOW() - INTERVAL '1 hour'
  AND i.timestamp > NOW() - INTERVAL '1 hour'
GROUP BY i.approved;
```

#### Debug Slow Query: Get AI Analysis + Timing Breakdown
```sql
-- When you find a slow query in query_metrics, get the AI's opinion
SELECT
    m.fingerprint,
    m.timestamp,
    m.database_name,
    -- Timing breakdown
    m.llm_latency_ms,
    m.backend_latency_ms,
    m.total_latency_ms,
    ROUND(100.0 * m.llm_latency_ms / NULLIF(m.total_latency_ms, 0), 1) as llm_pct,
    ROUND(100.0 * m.backend_latency_ms / NULLIF(m.total_latency_ms, 0), 1) as backend_pct,
    -- AI Analysis
    i.reason as ai_reason,
    i.details as ai_details,
    i.suggested_fix,
    i.severity,
    i.approved,
    -- Query
    LEFT(m.query_text, 100) as query_preview
FROM query_metrics m
LEFT JOIN query_issues i ON m.fingerprint = i.fingerprint
WHERE m.total_latency_ms > 5000  -- Queries slower than 5 seconds
  AND m.timestamp > NOW() - INTERVAL '1 hour'
ORDER BY m.total_latency_ms DESC
LIMIT 10;
```

### 7. Client Analysis

#### Top Clients by Query Volume
```sql
SELECT
    client_ip,
    COUNT(*) as query_count,
    AVG(total_latency_ms) as avg_latency_ms,
    SUM(CASE WHEN query_status = 'blocked' THEN 1 ELSE 0 END) as blocked_count,
    SUM(CASE WHEN query_status = 'error' THEN 1 ELSE 0 END) as error_count
FROM query_metrics
WHERE timestamp > NOW() - INTERVAL '1 hour'
GROUP BY client_ip
ORDER BY query_count DESC
LIMIT 20;
```

#### Slowest Clients
```sql
SELECT
    client_ip,
    database_name,
    COUNT(*) as query_count,
    AVG(total_latency_ms) as avg_latency_ms,
    MAX(total_latency_ms) as max_latency_ms
FROM query_metrics
WHERE timestamp > NOW() - INTERVAL '1 hour'
  AND query_status = 'success'
GROUP BY client_ip, database_name
HAVING COUNT(*) > 10  -- Filter low-volume clients
ORDER BY avg_latency_ms DESC
LIMIT 20;
```

### 8. Time-Series Dashboards

#### Query Volume and Latency Over Time (5-minute intervals)
```sql
SELECT
    DATE_TRUNC('minute', timestamp) -
        (EXTRACT(MINUTE FROM timestamp)::INTEGER % 5) * INTERVAL '1 minute' as time_bucket,
    COUNT(*) as query_count,
    AVG(total_latency_ms) as avg_latency_ms,
    MAX(total_latency_ms) as max_latency_ms,
    SUM(CASE WHEN query_status = 'blocked' THEN 1 ELSE 0 END) as blocked_count,
    SUM(CASE WHEN query_status = 'error' THEN 1 ELSE 0 END) as error_count
FROM query_metrics
WHERE timestamp > NOW() - INTERVAL '1 hour'
GROUP BY time_bucket
ORDER BY time_bucket DESC;
```

#### Database Activity Heatmap (Hourly, Last 7 Days)
```sql
SELECT
    DATE_TRUNC('hour', timestamp) as hour,
    database_name,
    COUNT(*) as query_count,
    AVG(total_latency_ms) as avg_latency_ms
FROM query_metrics
WHERE timestamp > NOW() - INTERVAL '7 days'
GROUP BY hour, database_name
ORDER BY hour DESC, query_count DESC;
```

### 9. Aggregate Statistics (Using Built-in Method)

Using the Go API:

```go
ctx := context.Background()

// Get aggregate stats for last hour
since := time.Now().Add(-1 * time.Hour)
stats, err := metricsReporter.GetAverageLatency(ctx, since)
if err != nil {
    log.Fatal(err)
}

fmt.Printf("Total Queries: %d\n", stats.TotalQueries)
fmt.Printf("Avg LLM Latency: %.2f ms\n", stats.AvgLLMLatencyMs)
fmt.Printf("Avg Backend Latency: %.2f ms\n", stats.AvgBackendLatency)
fmt.Printf("Avg Total Latency: %.2f ms\n", stats.AvgTotalLatency)
fmt.Printf("P50: %.2f ms\n", stats.P50TotalLatency)
fmt.Printf("P95: %.2f ms\n", stats.P95TotalLatency)
fmt.Printf("P99: %.2f ms\n", stats.P99TotalLatency)
```

### 10. Query Execution Counts

`query_issues` records a row on every query execution (both cache hits and fresh LLM analyses), making it the right source for execution counts. `query_metrics` can be joined in to add latency data.

#### Execution Count per Query Pattern

```sql
SELECT
    fingerprint,
    MAX(query) AS sample_query,
    COUNT(*) AS execution_count,
    SUM(CASE WHEN cache_hit THEN 1 ELSE 0 END) AS cache_hits,
    SUM(CASE WHEN NOT cache_hit THEN 1 ELSE 0 END) AS llm_analyses,
    MAX(timestamp) AS last_seen
FROM query_issues
GROUP BY fingerprint
ORDER BY execution_count DESC;
```

#### Execution Count with Average Latency

```sql
SELECT
    qi.fingerprint,
    MAX(qi.query) AS sample_query,
    COUNT(*) AS execution_count,
    AVG(qm.total_latency_ms) AS avg_latency_ms,
    MAX(qm.total_latency_ms) AS max_latency_ms
FROM query_issues qi
LEFT JOIN query_metrics qm USING (fingerprint)
GROUP BY qi.fingerprint
ORDER BY execution_count DESC;
```

**Note**: `execution_count` here reflects every time the query pattern was seen by the proxy, including cache hits. The first execution (LLM analysis) is counted in `llm_analyses`; all subsequent cache-served executions are in `cache_hits`.

## Best Practices

### 1. Retention Policies

The proxy can do this itself: `REPORTER_RETENTION_DAYS=N` deletes rows older
than N days from **both** `query_metrics` and `query_issues` (one value for
both), at startup and then hourly. Default `0` keeps everything.

For different periods per table, leave it at 0 and schedule your own deletes:

```sql
-- Delete metrics older than 30 days
DELETE FROM query_metrics
WHERE timestamp < NOW() - INTERVAL '30 days';

-- Or use pg_cron for scheduled cleanup:
SELECT cron.schedule(
    'cleanup-old-metrics',
    '0 2 * * *',  -- Daily at 2 AM
    $$DELETE FROM query_metrics WHERE timestamp < NOW() - INTERVAL '30 days'$$
);
```

### 2. Monitoring Alerts

Set up alerts for anomalies:

```sql
-- Alert if P95 latency > 5 seconds in last 10 minutes
SELECT
    PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY total_latency_ms) as p95_ms
FROM query_metrics
WHERE timestamp > NOW() - INTERVAL '10 minutes'
HAVING PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY total_latency_ms) > 5000;

-- Alert if blocked query rate > 10% in last 5 minutes
SELECT
    100.0 * SUM(CASE WHEN query_status = 'blocked' THEN 1 ELSE 0 END) / COUNT(*) as blocked_pct
FROM query_metrics
WHERE timestamp > NOW() - INTERVAL '5 minutes'
HAVING 100.0 * SUM(CASE WHEN query_status = 'blocked' THEN 1 ELSE 0 END) / COUNT(*) > 10;
```

### 3. Materialized Views for Dashboards

Create materialized views for frequently-accessed aggregates:

```sql
CREATE MATERIALIZED VIEW mv_hourly_metrics AS
SELECT
    DATE_TRUNC('hour', timestamp) as hour,
    database_name,
    COUNT(*) as query_count,
    AVG(total_latency_ms) as avg_latency_ms,
    PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY total_latency_ms) as p95_latency_ms,
    SUM(CASE WHEN query_status = 'blocked' THEN 1 ELSE 0 END) as blocked_count
FROM query_metrics
GROUP BY hour, database_name;

CREATE INDEX idx_mv_hourly_metrics_hour ON mv_hourly_metrics(hour DESC);

-- Refresh every hour
SELECT cron.schedule(
    'refresh-hourly-metrics',
    '5 * * * *',
    'REFRESH MATERIALIZED VIEW CONCURRENTLY mv_hourly_metrics'
);
```

### 4. Partitioning for Large Datasets

For high-volume systems, partition by time:

```sql
-- Create partitioned table
CREATE TABLE query_metrics_partitioned (
    LIKE query_metrics INCLUDING ALL
) PARTITION BY RANGE (timestamp);

-- Create monthly partitions
CREATE TABLE query_metrics_2025_01 PARTITION OF query_metrics_partitioned
    FOR VALUES FROM ('2025-01-01') TO ('2025-02-01');

CREATE TABLE query_metrics_2025_02 PARTITION OF query_metrics_partitioned
    FOR VALUES FROM ('2025-02-01') TO ('2025-03-01');
```

## Metrics vs Issues Table

| Feature | `query_metrics` | `query_issues` |
|---------|----------------|----------------|
| **Purpose** | Performance tracking | Issue reporting & audit |
| **Data Volume** | All queries | Only analyzed queries |
| **Latency Fields** | ✅ Full (LLM, backend, total) | ❌ None - use join |
| **Query Text** | Fingerprint (full text with `STORE_RAW_QUERY=true`) | Fingerprint (full text with `STORE_RAW_QUERY=true`) |
| **AI Decision** | Via `query_status` | `approved`, `was_blocked` |
| **Reason & Details** | ❌ | ✅ AI analysis reasoning |
| **Suggested Fixes** | ❌ | ✅ |
| **Severity** | ❌ | ✅ |
| **Routing Info** | ❌ | ✅ `routed_to` (shunt mode) |
| **Cache Hit** | ❌ | ✅ |
| **Retention** | Suggested: short (7-30 days) | Suggested: long (90+ days); built-in `REPORTER_RETENTION_DAYS` is one value for both |
| **Use Case** | Dashboards, time-series | Debugging, auditing |
| **Join Key** | `fingerprint` | `fingerprint` |

**Key Design**: The tables are **intentionally separate** to optimize for different access patterns:
- `query_metrics`: Time-series queries, aggregations, percentiles
- `query_issues`: Detailed issue investigation, AI reasoning, suggested fixes

**When to join**: When you need both performance data AND AI reasoning for the same query pattern.

## Schema Evolution

| Migration | Change |
|-----------|--------|
| `000001-000005` | Created `query_issues` with core fields |
| `000006` | ⚠️ Added latency to `query_issues` (deprecated) |
| `000007` | ✅ Created `query_metrics` for performance data |
| `000008` | ✅ Removed latency from `query_issues` (clean separation) |

**Current State**: Clean two-table design with no overlap in concerns.

**Note**: If you previously ran migration 000006, migration 000008 will automatically clean up the temporary latency columns from `query_issues`. No manual intervention required.

### Data Flow Diagram

```
Client Query Request
        ↓
    [Proxy Receives Query]
        ↓
    ┌───────────────────┐
    │  AI Analysis      │
    │  - Decision       │
    │  - Reason         │
    │  - Suggested fix  │
    └───────────────────┘
        ↓
    [Log to query_issues] ✅
        ↓
   Approved? ──NO──→ [Block & Return Error]
        │                     ↓
       YES               [Log to query_metrics]
        │                query_status='blocked'
        ↓
    [Forward to Backend]
        ↓
    [Backend Responds]
        ↓
    [Log to query_metrics] ✅
    - LLM latency
    - Backend latency
    - Total latency
    - Query status
        ↓
    [Return to Client]
```

**Key Insight**: Both tables get data for EVERY query, but at different times:
1. **query_issues**: Logged during analysis (has AI decision)
2. **query_metrics**: Logged after execution (has timing data)

## Troubleshooting

### Metrics Not Being Recorded

1. **Check if metricsReporter is configured:**
   ```go
   if proxy.metricsReporter == nil {
       log.Warn("Metrics reporter not configured")
   }
   ```

2. **Check database connectivity:**
   ```sql
   SELECT COUNT(*) FROM query_metrics WHERE timestamp > NOW() - INTERVAL '5 minutes';
   ```

3. **Check for errors in logs:**
   ```bash
   grep "failed to report metrics" /var/log/pgproxy.log
   ```

### Missing Backend Latency

Backend latency will be `NULL` for:
- **Blocked queries** (never sent to backend)
- **System queries** (skipped analysis)
- **Queries that fail before reaching backend**

This is expected behavior.

### High LLM Latency

If LLM latency is consistently high:

1. Check cache hit rate
2. Verify network connectivity to the Portkey gateway (`PORTKEY_BASE_URL`)
3. Note the analysis timeout is a fixed 60s constant, not configurable; on timeout the query follows `ANALYSIS_FAILURE_MODE` (default: allowed through)
4. Review query complexity

```sql
-- Cache hit rate
SELECT
    COUNT(*) FILTER (WHERE llm_latency_ms < 10) as likely_cache_hits,
    COUNT(*) as total_queries,
    100.0 * COUNT(*) FILTER (WHERE llm_latency_ms < 10) / COUNT(*) as cache_hit_pct
FROM query_metrics
WHERE timestamp > NOW() - INTERVAL '1 hour';
```

## Related Documentation

- [ARCHITECTURE.md](../ARCHITECTURE.md) - System architecture
- [README.md](../README.md) - Quick start guide
- [docs/authentication.md](authentication.md) - JWT authentication
- [docs/masking-design.md](masking-design.md) - Data masking

## API Reference

See `internal/reporter/metrics.go` for the full API:

- `MetricsReporter.ReportMetrics()` - Log query metrics
- `MetricsReporter.GetMetrics()` - Retrieve recent metrics
- `MetricsReporter.GetMetricsByFingerprint()` - Per-query metrics
- `MetricsReporter.GetAverageLatency()` - Aggregate statistics
