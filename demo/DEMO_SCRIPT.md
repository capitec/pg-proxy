# PGProxy Demo Script

## Prerequisites

```bash
# Start the containers (from project root)
docker-compose up -d

# Verify containers are running
docker-compose ps

# Build the proxy binary
go build -o pgproxy ./cmd/pgproxy
```

## Terminal Setup

Open 3 terminal windows:
1. **Terminal 1**: Proxy logs
2. **Terminal 2**: psql (through proxy on port 5432)
3. **Terminal 3**: psql (direct to postgres on port 5433)

---

## Demo 0: Show Raw Data (Direct Connection)

**Terminal 3** - Direct connection to PostgreSQL (no proxy):

```bash
PGPASSWORD=testpass psql -h localhost -p 5433 -U testuser -d testdb
```

```sql
-- Show unmasked user data
SELECT id, username, email FROM users LIMIT 5;

-- You see real email addresses:
--  id | username |        email
-- ----+----------+---------------------
--   1 | user1    | user1@example.com
--   2 | user2    | user2@example.com
```

**Key Point**: "This is the raw data in our database - emails are fully visible."

---

## Demo 1: Shunt Mode (Passthrough)

**Terminal 1** - Start proxy in shunt mode:

```bash
source demo/1-shunt/.env
./pgproxy
```

**Terminal 2** - Connect through proxy:

```bash
PGPASSWORD=testpass psql -h localhost -p 5432 -U testuser -d testdb
```

```sql
SELECT id, username, email FROM users LIMIT 5;
```

**Key Point**: "In shunt mode, the proxy passes queries through unchanged - useful for baseline testing or when you need to bypass masking."

**Stop the proxy (Ctrl+C in Terminal 1)**

---

## Demo 2: Config-Based Masking

**Terminal 1** - Start proxy with masking config:

```bash
source demo/2-masking/.env
./pgproxy
```

**Terminal 2** - Same query through proxy:

```sql
-- Simple query
SELECT id, username, email FROM users LIMIT 5;

-- Notice: email is now masked!
--  id | username |        email
-- ----+----------+----------------------
--   1 | user1    | u***1@e******.com
--   2 | user2    | u***2@e******.com
```

Show more features:

```sql
-- SELECT * works (auto-expands and masks)
SELECT * FROM users WHERE id = 1;

-- JOINs with masking
SELECT u.username, u.email, o.total_amount, o.status
FROM users u
JOIN orders o ON o.user_id = u.id
LIMIT 5;

-- Notice: email masked, total_amount masked (shows ****)

-- Views work too
SELECT * FROM order_summary LIMIT 5;
```

**Key Points**:
- "Masking is defined in YAML config - no code changes needed"
- "Works with SELECT *, JOINs, and views automatically"
- "Different mask types: email preserves format, full masks completely"

**Stop the proxy (Ctrl+C)**

---

## Demo 3: LLM-Assisted Analysis

**Terminal 1** - Start proxy with LLM mode:

```bash
# First, set your AWS credentials
export AWS_ACCESS_KEY_ID="..."
export AWS_SECRET_ACCESS_KEY="..."
export AWS_SESSION_TOKEN="..."

source demo/3-llm/.env
./pgproxy
```

**Terminal 2** - Query a table NOT in the config:

```sql
-- This triggers LLM analysis because 'users' is not in config
SELECT id, username, email FROM users LIMIT 3;
```

Watch Terminal 1 - you'll see:
```
INFO: Unknown table 'users' - invoking LLM analysis...
INFO: LLM identified sensitive columns: email
INFO: Query rewritten with masking
```

**Key Points**:
- "When we encounter a table not in our config, we ask the LLM"
- "LLM analyzes the schema and sample data to identify PII"
- "Results are cached - second query is instant"

Demonstrate caching:

```sql
-- Run the same query again
SELECT id, username, email FROM users LIMIT 3;
```

Watch logs - should show "cache hit" with no LLM call.

**Stop the proxy (Ctrl+C)**

---

## Demo 4: Config Generator

**Terminal 1** - Generate config automatically:

```bash
# Set AWS credentials
export AWS_ACCESS_KEY_ID="..."
export AWS_SECRET_ACCESS_KEY="..."
export AWS_SESSION_TOKEN="..."

source demo/4-config-gen/.env
./pgproxy
```

The proxy will:
1. Connect to the database
2. Scan all tables in the 'public' schema
3. Use LLM to analyze each table for sensitive data
4. Generate a YAML config file
5. Exit

**Show the generated config**:

```bash
cat demo/4-config-gen/generated_config.yaml
```

**Key Points**:
- "This bootstraps masking for an existing database"
- "LLM provides confidence levels - HIGH/MEDIUM/LOW"
- "Review the config before production use"
- "Works with tables AND views"

---

## Demo 5: Reporter Database (Audit Trail)

**Terminal 3** - Check what was logged:

```sql
-- Connect to reporter DB
\c testdb

-- See logged queries
SELECT
    timestamp,
    query,
    was_blocked,
    cache_hit,
    analysis_duration_ms
FROM query_issues
ORDER BY timestamp DESC
LIMIT 10;
```

**Key Point**: "Every query decision is logged for audit and compliance."

---

## Architecture Recap

```
                    ┌─────────────────┐
                    │   SQL Client    │
                    │  (psql, DBeaver)│
                    └────────┬────────┘
                             │
                             ▼
┌────────────────────────────────────────────────────┐
│                     PGProxy                         │
│  ┌──────────┐  ┌───────────┐  ┌─────────────────┐  │
│  │  Parser  │→ │  Rewriter │→ │ Mask Expressions │  │
│  │  (AST)   │  │   (AST)   │  │  (email, full)   │  │
│  └──────────┘  └───────────┘  └─────────────────┘  │
│        │              │                             │
│        ▼              ▼                             │
│  ┌──────────┐  ┌───────────┐                       │
│  │  Config  │  │  Bedrock  │ ← Unknown tables      │
│  │  (YAML)  │  │   (LLM)   │                       │
│  └──────────┘  └───────────┘                       │
│        │              │                             │
│        └──────┬───────┘                             │
│               ▼                                     │
│        ┌───────────┐                               │
│        │  Valkey   │ ← Cache LLM results           │
│        │  (Redis)  │                               │
│        └───────────┘                               │
└────────────────────────────────────────────────────┘
                             │
                             ▼
                    ┌─────────────────┐
                    │   PostgreSQL    │
                    │   (Real data)   │
                    └─────────────────┘
```

---

## Q&A Talking Points

1. **"What about Redshift?"**
   - Same PostgreSQL wire protocol
   - Config generator can scan Redshift schemas
   - Masking expressions use standard SQL

2. **"Performance impact?"**
   - Config-based: ~1-2ms overhead (just AST rewrite)
   - LLM-based: First query 1-3s, then cached
   - Cache TTL configurable

3. **"Can we block instead of mask?"**
   - Yes, `PROXY_MODE=blocking` rejects sensitive queries
   - Or per-table: `unknown_table_behavior: block`

4. **"How do we roll this out?"**
   - Start with config generator to audit existing schema
   - Review and tune the generated config
   - Deploy in non-blocking mode (mask, don't break)
   - Monitor reporter DB for issues

---

## Cleanup

```bash
# Stop containers
docker-compose down

# Remove data volumes (optional)
docker-compose down -v
```
