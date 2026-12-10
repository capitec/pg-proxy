# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

PGProxy is a PostgreSQL wire-protocol proxy that intercepts SQL queries and uses Claude (via AWS Bedrock) as an AI "SQL Engineer" to analyze query efficiency before execution. It supports three modes: blocking (reject bad queries), non-blocking (log issues), and shunt (route bad queries to slow node).

## Essential Development Commands

### Build and Run
```bash
# Build the main proxy binary
go build -o pgproxy ./cmd/pgproxy

# Build the load testing tool
go build -o loadgen ./cmd/loadgen

# Build the Valkey IAM token generator utility
go build -o valkey-token ./cmd/valkey-token

# Run proxy after setting up infrastructure
./pgproxy

# Generate Valkey IAM authentication token (outputs to stdout)
./valkey-token

# Generate token with debug info (token on stdout, details on stderr)
DEBUG=true ./valkey-token
```

### Testing Commands (Use Makefile)
```bash
# Run all tests (unit + BDD, excludes @real-bedrock tests)
make test

# Run only unit tests (no Docker infrastructure needed)
make test-unit

# Run only BDD integration tests (requires infrastructure)
make test-bdd

# Run ALL tests including real AWS Bedrock tests (requires AWS creds, costs money)
make test-all

# Generate combined test coverage report
make coverage

# Start test infrastructure (PostgreSQL + Valkey)
make infra-up

# Stop test infrastructure
make infra-down
```

### Individual Test Commands
```bash
# Unit tests for specific packages
go test -v ./internal/masking/...
go test -v ./internal/proxy/...
go test -v ./internal/config/...

# Run specific test by name
go test -v ./internal/masking/... -run TestQuoteIdentifier

# BDD tests with tags (requires make infra-up first)
INTEGRATION_TESTS=true GODOG_TAGS="@blocking" go test ./tests/... -v
INTEGRATION_TESTS=true GODOG_TAGS="@shunt" go test ./tests/... -v
INTEGRATION_TESTS=true GODOG_TAGS="@masking" go test ./tests/... -v

# Real Bedrock tests (costs money)
INTEGRATION_TESTS=true GODOG_TAGS="@real-bedrock" go test ./tests/... -v
```

### Infrastructure Management
```bash
# Start databases and cache
docker compose up -d postgres-fast postgres-shunt postgres-reporter valkey

# Full environment with proxy
docker compose up --build

# Connect through proxy (port 5432) vs direct (port 5433)
PGPASSWORD=testpass psql -h localhost -p 5432 -U testuser -d testdb
PGPASSWORD=testpass psql -h localhost -p 5433 -U testuser -d testdb
```

## Architecture Overview

### High-Level Flow
```
Client → Proxy (5432) → AI Analysis (Claude via Bedrock) → PostgreSQL Backend(s)
         ↓
   Query Caching (Valkey/Redis)
         ↓
   Issue Reporting (PostgreSQL/Log)
```

### Three Proxy Modes
1. **Blocking**: Reject inefficient queries with error responses
2. **Non-blocking**: Log issues but allow all queries through
3. **Shunt**: Route good queries to fast node, bad queries to slow node

### Two-Phase Proxy Design

**Phase 1: Startup/Authentication** (`proxyStartupPhase`)
- Raw byte proxying to handle all PostgreSQL auth types (SCRAM-SHA-256, MD5, cleartext)
- Continues until `ReadyForQuery` message received
- Supports JWT/OIDC authentication (validates client JWT, replaces client username/database with service account creds from PG_BACKEND_URL)

**Phase 2: Query Interception** (`proxyQueryPhase`)
- Uses pgproto3 for proper message parsing
- Intercepts `Query` and `Parse` messages for analysis
- Applies data masking and query routing

### Key Components

**`internal/proxy/`** - Core proxy with PostgreSQL wire protocol handling
- `proxy.go`: Main proxy logic with connection handling and dual-phase design
- Supports connection limiting, auth timeout, message size validation

**`internal/agent/`** - AI query analysis engine
- Agentic loop calling Claude with tools until decision reached
- Tools for schema/index/stats inspection and EXPLAIN analysis
- Separate PostgreSQL (`agent.go`, `tools.go`) and Redshift (`agent_redshift.go`, `tools_redshift.go`) implementations
- 30-second analysis timeout with fail-open design

**`internal/auth/`** - JWT/OIDC authentication
- Validates client JWTs against Keycloak/OIDC providers (supports issuer override for EntraID)
- Extracts user identity from `email`, `upn`, `preferred_username`, or `sub` claims
- Replaces client username/database with backend service account credentials
- Injects user email into `application_name` for audit trail

**`internal/masking/`** - Data masking system
- AST-based SQL query rewriting using pg_query_go
- Configurable masking rules (full, partial, email, hash)
- Auto-generation of masking config via AI schema analysis

**`internal/cache/`** - Query approval cache
- Redis/Valkey-compatible interface with TTL support
- Fingerprint-based caching of query decisions

**`internal/metadata/`** - PostgreSQL catalog cache
- Pre-cached table/index/stats metadata for agent tools
- Avoids live queries during analysis

**`internal/reporter/`** - Issue reporting and metrics system
- **`query_issues`** table: PostgreSQL, log, or disabled reporting for AI decisions
- **`query_metrics`** table: Performance metrics (LLM, backend, total latency)
- Tracks query issues with severity, client IP, routing decisions
- See `docs/metrics-guide.md` for detailed metrics usage and query examples

## Important Architecture Notes

### Architecture Documentation
For detailed system architecture diagrams and sequence flows, see `ARCHITECTURE.md`. This includes Mermaid diagrams for JWT authentication, shunt mode routing, data masking, and the two-phase proxy design.

### Config-Driven Architecture
Configuration loaded from environment variables (`.env` file). Key patterns:
- JWT authentication is optional (`OIDC_AUTH=true`)
- Masking is optional (`MASKING_ENABLED=true`)
- Analysis can be disabled (`ANALYSIS_ENABLED=false`)
- Multiple database backends supported (PostgreSQL, Redshift)

### Redshift Support
PGProxy has specialized support for Amazon Redshift:
- `internal/agent/agent_redshift.go` - Redshift-specific AI agent implementation
- `internal/agent/tools_redshift.go` - Redshift-specific analysis tools
- `internal/metadata/redshift.go` - Redshift metadata handling
- Redshift uses different system catalogs (`stv_*`, `svv_*`, `svl_*`) instead of `pg_catalog`
- The agent automatically detects Redshift and uses appropriate tools

### Fail-Open Design Philosophy
On analysis timeout/error, queries are **always allowed through** to prevent system outages. This is a critical safety design - never change this behavior.

### Message Size and Connection Limits
- Max message size: 100MB (PostgreSQL allows 1GB, but proxy is more conservative)
- Max concurrent connections: 1000
- Auth timeout: 30 seconds
- Analysis timeout: 60 seconds

## Data Masking System

Uses AST-based query rewriting with configurable rules:

```yaml
# masking_config.yaml
version: "1.0"
default_schema: public
tables:
  - schema: public
    table: users
    columns:
      - name: email
        mask_type: email        # j***@example.com
      - name: password_hash
        mask_type: full         # ***MASKED***
      - name: username
        mask_type: partial      # joh*** (first 3 chars)
        params:
          visible_chars: 3
```

Generate config automatically:
```bash
export CONFIG_GENERATOR_MODE=true
export CONFIG_GENERATOR_SCHEMAS=public
# Schema only by default; CONFIG_GENERATOR_ALLOW_SAMPLE_DATA=true also sends
# one row of real data per table to the LLM (logs a warning)
./pgproxy
```

## Testing Architecture

### BDD Tests (`tests/`)
Uses godog (Cucumber) for integration testing:
- Spins up real proxy binary (NOT via Docker, tests start it directly)
- Tests against live PostgreSQL databases
- Covers all three proxy modes and JWT auth
- Mock Bedrock service for cost-free testing (see `tests/support/context.go`)

### Mutation Testing
Use [gremlins](https://github.com/go-gremlins/gremlins) to verify test quality:

```bash
# Install gremlins
go install github.com/go-gremlins/gremlins/cmd/gremlins@latest

# Dry run (shows what mutations would be tested)
~/go/bin/gremlins unleash --dry-run ./internal/masking

# Run mutation tests (use timeout coefficient for reliability)
~/go/bin/gremlins unleash --timeout-coefficient 10 ./internal/masking
~/go/bin/gremlins unleash --timeout-coefficient 10 ./internal/config
~/go/bin/gremlins unleash --timeout-coefficient 10 ./internal/proxy
```

**Mutation Testing Results:**
- **Killed**: Tests caught the mutation (good)
- **Lived**: Tests didn't catch the mutation (test gap)
- **Not Covered**: Code not covered by tests
- **Test Efficacy**: Percentage of covered mutations caught by tests

Target: >75% test efficacy, >50% mutator coverage

### Test Tags
The BDD feature files use tags to organize tests by category:

**Analysis Modes:**
- `@blocking` - Blocking mode tests (tests/features/analysis/blocking.feature)
- `@non-blocking` - Non-blocking mode tests (tests/features/analysis/non_blocking.feature)
- `@shunt` - Shunt mode tests (tests/features/analysis/shunt.feature)
- `@cache` - Cache behavior tests (tests/features/analysis/cache_hits.feature)

**Data Masking:**
- `@masking` - Data masking tests (tests/features/masking/masking.feature)
- `@masking-llm` - LLM-based masking tests (tests/features/masking/masking_llm.feature)

**Config Generation:**
- `@config` - Config validation tests (tests/features/config_generation/config.feature)
- `@generator` - Config generator tests (tests/features/config_generation/generator.feature)

**AWS Integration:**
- `@real-bedrock` - Real AWS Bedrock tests (costs money) (tests/features/analysis/real_bedrock.feature)

**Query Types:**
- `@cartesian` - Cartesian product query tests
- `@missing-index` - Missing index tests
- `@select-star` - SELECT * query tests

### Test Infrastructure
- `postgres-fast` (5433) - Primary database
- `postgres-shunt` (5434) - Slow node for penalty queries
- `postgres-reporter` (5435) - Issue tracking database
- `valkey` (6379) - Query decision cache

## Common Patterns

### Query Analysis Flow
1. Intercept `Query`/`Parse` messages in query phase
2. Skip system queries (SET, SHOW, pg_catalog, transactions)
3. Generate fingerprint and check cache first
4. Call agent analysis with 30s timeout
5. Cache decision and report to audit system
6. Block/allow/route based on mode and decision

### Error Response Format
Blocked queries return PostgreSQL ErrorResponse:
- SQLState: `42501` (insufficient privilege)
- Severity: `ERROR`
- Message: Analysis reason
- Hint: Suggested fix from AI

### Tool Development Pattern
Agent tools in `internal/agent/tools.go`:
```go
{
    Name:        "tool_name",
    Description: "Clear description for Claude",
    Parameters:  map[string]ParameterDef{...},
    Required:    []string{},
}
```

### Shunt Mode Connection Management
- Lazy initialization of shunt connection
- Separate goroutines for fast/shunt server responses
- Enhanced error messages indicating shunt routing

## Environment Configuration

### Required for Development
```bash
PG_BACKEND_URL=postgres://testuser:testpass@localhost:5433/testdb?sslmode=disable
PROXY_MODE=blocking
```

### AWS Integration
```bash
BEDROCK_AWS_REGION=eu-west-1
AWS_ACCESS_KEY_ID=...
AWS_SECRET_ACCESS_KEY=...
BEDROCK_MODEL_ID=eu.anthropic.claude-sonnet-4-20250514-v1:0
```

### JWT Authentication
```bash
OIDC_AUTH=true
OIDC_DISCOVERY_URL=https://keycloak.example.com/auth/realms/myrealm/.well-known/openid-configuration

# Override issuer (required for EntraID where discovery URL differs from token issuer)
OIDC_ISSUER_OVERRIDE=https://sts.windows.net/{tenant-id}/

OIDC_AUDIENCE=my-app
OIDC_ALLOWED_ROLES=db_reader,analyst

# Service account credentials for backend (client credentials are replaced with these)
# The database in this URL is used for the proxy's own metadata connection
# JWT clients can access any database the service account has permissions for
PG_BACKEND_URL=postgres://pgproxy_service:secret@backend:5433/postgres?sslmode=require
```

**Key behavior (JWT auth)**:
- Client **username** is replaced with service account from `PG_BACKEND_URL`
- Client **database choice is preserved** - JWT users can access multiple databases
- Service account must have permissions on all databases clients need to access
- Database in `PG_BACKEND_URL` is used for proxy's metadata connection, NOT to override clients
- JWT user identity preserved in `application_name=jwt:user@example.com` for audit trail

**Example flow**:
```
Client: username=alice, database=civic_qa
  ↓ JWT validation
Forwarded to backend: username=pgproxy_service, database=civic_qa ✅
                      application_name=jwt:alice@company.com
```

### PostgreSQL IAM Authentication
```bash
# Enable IAM authentication for RDS/Aurora PostgreSQL (instead of password-based auth)
PG_IAM_AUTH=true
PG_IAM_USERNAME=pgproxy_iam_user  # Database user with rds_iam role
PG_AWS_REGION=eu-west-1  # Region where RDS/Aurora instance is deployed
PG_BACKEND_URL=postgres://pgproxy_iam_user@mydb.123456.eu-west-1.rds.amazonaws.com:5432/mydb?sslmode=require

# Cross-account role assumption (when RDS is in a different AWS account)
PG_ASSUME_ROLE_ARN=arn:aws:iam::987654321098:role/RDSAccessRole
PG_ASSUME_ROLE_EXTERNAL_ID=unique-pg-external-id
PG_ASSUME_ROLE_SESSION_NAME=pgproxy-postgres-production
PG_ASSUME_ROLE_DURATION=3600
```

**Key features**:
- Uses AWS SDK RDS auth to generate authentication tokens
- Tokens are valid for 15 minutes and automatically refreshed
- Supports cross-account access via STS role assumption
- Requires TLS connection to RDS/Aurora (sslmode=require or verify-full)
- Password in connection string is ignored and replaced with IAM token
- Compatible with RDS PostgreSQL and Aurora PostgreSQL

**Setup requirements**:
1. Create IAM database user: `CREATE USER pgproxy_iam_user WITH LOGIN; GRANT rds_iam TO pgproxy_iam_user;`
2. Grant database permissions: `GRANT CONNECT ON DATABASE mydb TO pgproxy_iam_user;`
3. Create IAM policy allowing `rds-db:connect` action
4. Attach policy to IAM role/user running the proxy

### Valkey IAM Authentication
```bash
# Enable IAM authentication for ElastiCache/Valkey (instead of password-based auth)
VALKEY_IAM_AUTH=true
VALKEY_IAM_USERNAME=pgproxy-cache-user
VALKEY_AWS_REGION=eu-west-1  # Region where ElastiCache cluster is deployed
VALKEY_URL=redis://your-elasticache-endpoint.cache.amazonaws.com:6379

# Cross-account role assumption (when Valkey is in a different AWS account)
VALKEY_ASSUME_ROLE_ARN=arn:aws:iam::987654321098:role/ValkeyAccessRole
VALKEY_ASSUME_ROLE_EXTERNAL_ID=unique-valkey-external-id
VALKEY_ASSUME_ROLE_SESSION_NAME=pgproxy-valkey-production
VALKEY_ASSUME_ROLE_DURATION=3600
```

**Key features**:
- Uses AWS Signature Version 4 to generate authentication tokens
- Tokens automatically refresh every 15 minutes
- Supports cross-account access via STS role assumption
- Requires TLS connection to ElastiCache (automatically enabled)
- Falls back to password-based auth when IAM is disabled

### Client TLS Configuration
```bash
# Enable TLS for client connections (default: false)
TLS_ENABLED=true
TLS_CERT_PATH=/path/to/server.crt
TLS_KEY_PATH=/path/to/server.key

# Force all clients to use TLS (default: false)
# When enabled, non-TLS connections will be rejected
# Requires TLS_ENABLED=true
REQUIRE_CLIENT_TLS=true
```

**Key features**:
- PostgreSQL-native SSL negotiation (clients send SSL request before startup)
- Optional enforcement: accept or deny SSL requests based on configuration
- **Require Client TLS**: Force all client connections to use TLS encryption
- When `REQUIRE_CLIENT_TLS=true`, clients that don't initiate an SSL request are rejected
- Security compliance: ensure all client-to-proxy connections are encrypted
- Logging: Rejected non-TLS connections are logged with client IP for monitoring

**Behavior**:
- `TLS_ENABLED=false`: All SSL requests denied, clients connect without encryption
- `TLS_ENABLED=true, REQUIRE_CLIENT_TLS=false`: SSL optional, clients can choose
- `TLS_ENABLED=true, REQUIRE_CLIENT_TLS=true`: SSL mandatory, non-TLS clients rejected

### Metadata Caching
```bash
# Table metadata cache TTL (default: 1h)
# Caches both masking metadata and agent catalog metadata in Valkey
# Format: "30m", "1h", "2h", "24h" (any time.Duration format)
METADATA_CACHE_TTL=1h

# Set to 0 to disable metadata caching (not recommended - very slow)
# METADATA_CACHE_TTL=0
```

**Two metadata caching systems**:

1. **Masking Metadata Cache** (for data masking):
   - Caches table column information (names and data types) for tables in `masking_config.yaml`
   - Cache keys format: `{VALKEY_KEY_PREFIX}metadata:{dbname}:{schema}.{table}`
   - Only caches tables explicitly configured in masking config
   - Performance: Connection init reduced from seconds to milliseconds

2. **Agent Metadata Cache** (for AI query analysis):
   - Caches complete PostgreSQL catalog: tables, indexes, statistics, settings
   - Cache key format: `{VALKEY_KEY_PREFIX}agent-metadata:{dbname}`
   - Single comprehensive cache entry per database
   - Includes: all user tables/columns, indexes, `pg_stats`, `pg_settings`
   - Performance: Analyzer init from ~5 seconds to <100ms on cache hit
   - **Invalidation**: Call `InvalidateValkey()` after DDL operations

**Both systems**:
- Share the same Valkey connection as approval cache, and its key prefix
  (`VALKEY_KEY_PREFIX`, default `pgproxy:<backend host>:<port>:`), value
  signing (`VALKEY_HMAC_KEY`, rotated with `VALKEY_HMAC_PREVIOUS_KEYS`) and
  read size cap (`VALKEY_MAX_VALUE_BYTES`)
- Use the same TTL from `METADATA_CACHE_TTL`
- First startup queries database, subsequent startups hit cache
- Automatically enabled when `VALKEY_URL` is configured

**Multi-database support** ✅:

The proxy now supports **full multi-database caching**. Each database gets its own metadata cache that is created on-demand as clients connect.

**How it works**:
1. Client connects and requests database "db1" in their startup message
2. Proxy extracts the database name from the client's request
3. Agent creates/retrieves a metadata cache specifically for "db1"
4. Cache is stored in Valkey as `{VALKEY_KEY_PREFIX}agent-metadata:db1` (for example `pgproxy:db.prod.internal:5432:agent-metadata:db1`)
5. Next client connecting to "db1" hits the Valkey cache (fast!)
6. Client connecting to "db2" gets its own separate cache

**Per-database lazy loading**:
- Metadata caches are created **on-demand** as clients connect to different databases
- Each database gets its own dedicated PostgreSQL connection for metadata queries
- **Connection isolation**: When analyzing queries for "db1", tools use the connection to "db1"
- **Critical fix**: Tools use `cache.GetDB()` to ensure EXPLAIN and metadata queries run against the correct database
- Caches are stored separately in Valkey: `{VALKEY_KEY_PREFIX}agent-metadata:{dbname}`
- Connection pool maintains up to N database connections (configurable limits: 2 max open, 1 idle per DB)

**Multi-database scenarios**:

| Scenario | Behavior | Cache Accuracy |
|----------|----------|----------------|
| **JWT auth enabled** | Client DB may be overridden if `backendDatabase` configured | ✅ Cache matches actual DB used |
| **Clients use different DBs** | Each DB gets its own cache and connection | ✅ Perfect (per-DB caching) |
| **100 clients, 5 databases** | 5 caches created lazily, shared across clients | ✅ Perfect (efficient sharing) |

**Performance**:
- First connection to a database: ~5s (loads from PostgreSQL catalogs)
- Subsequent connections: <100ms (Valkey cache hit)
- Memory: One cache per unique database accessed
- Connections: One metadata connection per unique database

**Mid-session database changes**:
- PostgreSQL does **NOT support changing databases mid-session** (no `USE database` command like MySQL)
- Database is extracted from client's startup message and remains fixed for that connection's lifetime
- If a client needs a different database, they must **disconnect and reconnect**
- New connection → new startup phase → correct database extracted → correct cache retrieved
- This is a PostgreSQL architectural limitation, not a proxy limitation
- **Note**: Our implementation correctly handles this - each connection is bound to its startup database

**Verification logging**:
Enable debug logging to verify per-database caching:
```bash
LOG_LEVEL=debug ./pgproxy
```

Look for:
- `"analyzing query for specific database"` - shows which database is being used per query
- `"using existing metadata cache"` - cache hit for a database
- `"creating new metadata cache for database"` - lazy loading new database
- `"total_cached_databases"` - shows how many unique databases are cached
- `"database"` field in all query analysis logs

**Query fingerprinting improvements**:
- Uses `pganalyze/pg_query_go` for proper SQL AST parsing
- Normalizes constants: `WHERE id = 1` and `WHERE id = 999` produce same cache key
- Normalizes whitespace: handles spaces, tabs, newlines
- Normalizes SQL keyword case: `SELECT` and `select` match
- Normalizes IN clauses: `IN (1,2,3)` and `IN (5,10)` match
- Fallback to regex-based normalization for unparseable SQL

## Protocol Implementation Details

### Authentication Support
- Trust, cleartext password, MD5, SCRAM-SHA-256
- JWT tokens sent as password in cleartext auth
- Backend auth handled with configured credentials

### Wire Protocol Compliance
- Proper StartupMessage handling with SSL denial
- Message length validation and DoS protection
- ReadyForQuery state management
- Concurrent goroutine design with proper cleanup

### Audit Trail
With JWT auth, user email is injected as `application_name=jwt:user@example.com` for database visibility in `pg_stat_activity` and Redshift `stv_recents`.

## Additional Documentation

**Core Documentation:**
- `ARCHITECTURE.md` - Detailed system architecture with Mermaid diagrams
- `CODE_REVIEW.md` - Code review and quality analysis
- `README.md` - Quick start guide and feature overview

**Technical Design Docs:**
- `docs/authentication.md` - JWT/OIDC authentication design
- `docs/masking-design.md` - Data masking architecture
- `docs/tls-design.md` - TLS implementation design
- `docs/metrics-guide.md` - Query performance metrics and monitoring

**Examples:**
- `examples/masking_config.yaml` - Example masking configuration
- `test_queries.sh` - Shell script for testing proxy behavior
- `test_queries_v2.sh` - Enhanced query testing script

**Configuration:**
- `.env.example` - Example environment configuration
- `.env.test` - Test environment configuration