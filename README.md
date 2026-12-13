# PGProxy

A PostgreSQL proxy with query analysis and data masking capabilities.

## Features

- **JWT/OIDC Authentication**: Authenticate clients via Keycloak or Azure Entra ID JWT tokens instead of database passwords
- **Query Analysis**: AI-powered query efficiency analysis via Portkey LLM gateway (Claude on AWS Bedrock)
- **Data Masking**: Automatic masking of sensitive columns in SELECT query results
- **Three Proxy Modes**:
  - `blocking` - Block inefficient queries
  - `non-blocking` - Log issues but allow all queries through
  - `shunt` - Route bad queries to a separate "slow" database node
- **Config Generator**: Auto-generate masking configuration by scanning database schema with AI
- **Audit Trail**: JWT user identity injected into `application_name` for backend visibility
- **RDS / Aurora IAM Authentication**: Token-based auth with automatic refresh and cross-account STS support
- **ElastiCache / Valkey IAM Authentication**: AWS SigV4 token auth with automatic refresh
- **Client TLS**: Optional TLS termination with configurable enforcement; filters `SCRAM-SHA-256-PLUS` channel binding appropriately
- **Redshift Support**: Specialized AI agent with Redshift system catalogs (`stv_*`, `svv_*`)
- **Health Checks**: HTTP `/health` and `/ready` endpoints for Kubernetes / NLB probes
- **Metrics**: Per-query LLM, backend, and total latency recorded to `query_metrics` table
- **TCP Keepalives**: Prevents silent connection drops through NAT gateways and load balancers

## Prerequisites

- Go 1.26+
- PostgreSQL database
- Docker (for local development)
- Access to a Portkey AI gateway (for AI analysis); AWS credentials only for RDS, ElastiCache or Redshift IAM auth

## Quick Start

### 1. Start the test infrastructure

```bash
docker compose up -d postgres-fast postgres-shunt postgres-reporter valkey
```

This starts:
- PostgreSQL "fast" node on port 5433 (primary database)
- PostgreSQL "shunt" node on port 5434 (for rejected queries in shunt mode)
- PostgreSQL "reporter" node on port 5435 (stores `query_issues` + `query_metrics`)
- Valkey on port 6379 (query decision cache), password `VALKEY_PASSWORD`
  (default `pgproxy-dev`; connect with `redis://:pgproxy-dev@localhost:6379`)

All ports are bound to 127.0.0.1. The BDD tests use the same password, or
`TEST_VALKEY_URL` when set.

### 2. Configure environment

Copy and edit the environment file:

```bash
cp .env.example .env
# Edit .env with your settings
```

`.env` in the working directory is a development convenience. It is **not**
loaded when `APP_ENV` or `ENVIRONMENT` is `production` (or `prod`); production
configuration comes from the process environment. To load a file explicitly in
any environment, set `PGPROXY_ENV_FILE=/path/to/file` (a missing file is then a
startup error). Variables already in the environment always win over the file.

Key configuration options:

| Variable | Description | Default |
|----------|-------------|---------|
| `LISTEN_ADDR` | Proxy listen address | `:5432` |
| `HEALTH_CHECK_ADDR` | HTTP health check endpoint address | `:8080` |
| `PG_BACKEND_URL` | Backend PostgreSQL URL | **required** |
| `SHUNT_NODE_URL` | Slow node URL (required for shunt mode). The shunt session opens the client's database and runs `SET ROLE <client user>`, so the URL's role must be a member of each client role and the node must have the same database names | - |
| `SHUNT_RUN_AS_SERVICE_ACCOUNT` | Run shunted queries as the `SHUNT_NODE_URL` role instead of the client's role (pre-1.7.0 behaviour; logs a warning) | `false` |
| `PROXY_MODE` | `blocking`, `non-blocking`, or `shunt` | `blocking` |
| `MASKING_ENABLED` | Enable data masking | `false` |
| `MASKING_CONFIG_PATH` | Path to masking config. Empty = built-in defaults with no tables. Required by the config generator | - |
| `ANALYSIS_ENABLED` | Enable AI query analysis | `true` |
| `CONFIG_GENERATOR_MODE` | Run config generator instead of proxy | `false` |
| `CONFIG_GENERATOR_ALLOW_SAMPLE_DATA` | Config generator sends one row of real data per table to the LLM (otherwise schema only) | `false` |
| `OIDC_AUTH` | Enable JWT/OIDC authentication | `false` |
| `OIDC_DISCOVERY_URL` | OIDC discovery endpoint URL | - |
| `OIDC_ISSUER_OVERRIDE` | Override expected issuer claim (for EntraID) | - |
| `OIDC_AUDIENCE` | Expected JWT audience (comma-separated). Required when `OIDC_AUTH=true` | - |
| `OIDC_ALLOWED_ROLES` | Required roles (comma-separated; `*` = any role). Must be set with `OIDC_AUTH=true` unless `OIDC_REQUIRE_ALLOWLISTS=false` | - |
| `OIDC_REQUIRE_ALLOWLISTS` | Refuse to start unless `OIDC_ALLOWED_ROLES` and `OIDC_ALLOWED_DATABASES` are set (use `*` to allow all explicitly). `false` lets an empty list allow everything, with a startup warning | `true` (since 1.8.0) |
| `OIDC_CERT_PATH` | Custom CA certificate for OIDC provider | - |
| `TLS_ENABLED` | Enable TLS for client connections | `false` |
| `TLS_CERT_PATH` | Path to TLS certificate | - |
| `TLS_KEY_PATH` | Path to TLS private key | - |
| `REQUIRE_CLIENT_TLS` | Reject non-TLS client connections | `false` |
| `PG_IAM_AUTH` | Enable RDS IAM token authentication | `false` |
| `PG_IAM_USERNAME` | Database user with `rds_iam` role | - |
| `PG_AWS_REGION` | AWS region for RDS IAM tokens | - |
| `VALKEY_IAM_AUTH` | Enable ElastiCache/Valkey IAM authentication | `false` |
| `VALKEY_URL` | Valkey/Redis URL for query cache | - |
| `VALKEY_KEY_PREFIX` | Prefix of every Valkey key. Changing it empties the cache once (see [Valkey cache](#valkey-cache)) | `pgproxy:<backend host>:<port>:` |
| `VALKEY_HMAC_KEY` / `VALKEY_HMAC_KEY_FILE` | Key (at least 32 bytes) used to sign and verify every cached value | - (values trusted, startup warning) |
| `VALKEY_HMAC_PREVIOUS_KEYS` / `VALKEY_HMAC_PREVIOUS_KEYS_FILE` | Keys from before an HMAC key rotation (comma separated, or one per line in the file; each at least 32 bytes, at most 8). Values signed with them are still accepted; new values are signed with `VALKEY_HMAC_KEY` only. Requires `VALKEY_HMAC_KEY` | - |
| `VALKEY_MAX_VALUE_BYTES` | Largest Valkey value read; larger values are a cache miss | `67108864` (64 MiB) |
| `REDSHIFT_SSLMODE` | sslmode for Redshift IAM connections: `require`, `verify-ca` or `verify-full` | `verify-full` |
| `METADATA_CACHE_TTL` | TTL for schema metadata cache | `1h` |
| `PORTKEY_BASE_URL` | Portkey LLM gateway URL | `https://ai.portky.prd-plspla.asgard.capi/` |
| `PORTKEY_API_KEY` | Portkey API key | - |
| `PORTKEY_VIRTUAL_KEY` | Portkey virtual key | - |
| `PORTKEY_MODEL_ID` | Model sent to the gateway, `@<config-slug>/<model>`, e.g. `@plsear-prd/eu.anthropic.claude-sonnet-5-5`. Must be set | - |
| `PORTKEY_USER` | `_user` value in `x-portkey-metadata`, for cost attribution | `pgproxy` |
| `PORTKEY_CA_CERT_PATH` | PEM CA added to the system pool for the gateway's TLS. Unset = system pool only; a gateway with an internal CA (such as the default) needs it. A path that does not exist stops startup | - |
| `PG_BACKEND_CA_PATH` | PEM CA bundle for backend TLS verification (`verify-full`/`verify-ca`). Use AWS RDS CA bundle for RDS IAM deployments. | - |
| `MAX_CONNS_PER_IP_PER_MIN` | Max new connections per source IP per minute (0 = disabled) | `60` |
| `MAX_MESSAGE_SIZE_MB` | Max PostgreSQL protocol message size in MiB | `4` |
| `ALLOW_MD5_AUTH` | Allow MD5 password authentication (deprecated since PostgreSQL 10) | `false` |
| `STORE_RAW_QUERY` | Store raw SQL text in the reporter (otherwise the fingerprint). Debug-level logs contain raw SQL regardless | `false` |
| `VALKEY_TLS_SKIP_VERIFY` | Disable Valkey TLS certificate verification (dev only) | `false` |
| `OIDC_ALLOWED_DATABASES` | Comma-separated list of databases JWT users may access (`*` = any). Must be set with `OIDC_AUTH=true` unless `OIDC_REQUIRE_ALLOWLISTS=false` | - |
| `OIDC_CLIENT_ID` | This proxy's OIDC client ID. Client roles are read from `resource_access[OIDC_CLIENT_ID].roles`; a token's `azp`, when present, must match. When unset, client roles are read under the first `OIDC_AUDIENCE` and `azp` is not checked | first `OIDC_AUDIENCE` |
| `OIDC_ALLOW_HTTP_DISCOVERY` | Accept an `http://` discovery URL (development only) | `false` |
| `ALLOW_JWT_WITHOUT_TLS` | Accept a JWT over a client connection that is not TLS (only when TLS is terminated in front of the proxy) | `false` |
| `OIDC_ROLE_CLAIM` | Token claim that selects a per-user Postgres role (string or array). Empty = all JWT users share the service role | - |
| `OIDC_ROLE_MAP` | Optional `claimvalue=pgrole,...` mapping; unmapped values are used as the role name | - |
| `OIDC_ALLOWED_PG_ROLES` | Roles the proxy may `SET ROLE` to. Required with `OIDC_ROLE_CLAIM` | - |
| `MAX_SESSION_LIFETIME` | Close a JWT session after this long (e.g. `8h`), or at token expiry if sooner. `0` = at token expiry | `0` |
| `MASKING_UNSAFE_MODE` | `allow`: forward a query masking cannot prove safe and log `masking_unverified`. `refuse`: reject it | `allow` |
| `ANALYSIS_FAILURE_MODE` | `open`: allow a query when LLM analysis fails or times out. `closed`: refuse it | `open` |
| `ANALYSIS_CLIENT_PRIVILEGES` | Limit the analysis tools (catalog lookups and EXPLAIN, run as the service account) to the tables and columns the client's own role may `SELECT` (PostgreSQL and Redshift). Applies in password mode and to JWT users mapped to roles. A cached verdict's text is shown only to the role it was analysed for | `true` |
| `LLM_SEND_RAW_QUERY` | Send query text to the LLM verbatim. Otherwise the LLM gets the query with literals replaced by `$n`, and EXPLAIN output and catalog details with literals redacted | `false` |
| `PORTKEY_ALLOW_HTTP` | Accept a plain `http://` `PORTKEY_BASE_URL` (development only: the API key and every prompt cross it) | `false` |
| `REPORTER_RETENTION_DAYS` | Delete reporter rows (`query_issues`, `query_metrics`) older than this many days, checked hourly. `0` keeps everything | `0` |
| `ALLOW_INSECURE_BACKEND_PASSWORD` | Send the backend or shunt service-account password in cleartext over a connection without TLS | `false` |
| `BACKEND_DIAL_TIMEOUT` | TCP connect timeout to the backend or shunt node | `10s` |
| `BACKEND_STARTUP_TIMEOUT` | Limit on the whole backend startup (TLS, authentication, up to ReadyForQuery) | `30s` |
| `PROXY_PROTOCOL_TRUSTED_CIDRS` | Load balancers (comma-separated CIDRs or IPs) whose PROXY protocol v1/v2 header gives the real client address. They must send it; nobody else's is read. Needed behind an AWS NLB with `target_type=ip` | - |
| `METADATA_MAX_DATABASES` | Most databases whose metadata (each with a small pool) is kept; least recently used is evicted | `1000` |
| `VALKEY_CLUSTER_MODE` | Use the Valkey cluster client. Set `false` for a standalone server such as the compose Valkey; otherwise the proxy falls back to an in-memory cache with only a warning | `true` |
| `VALKEY_CACHE_NAME` | ElastiCache cluster name signed into the IAM token. Required when `VALKEY_IAM_AUTH=true` | - |
| `VALKEY_IAM_USERNAME` / `VALKEY_AWS_REGION` | ElastiCache IAM user and region (region falls back to `AWS_REGION`, then `eu-west-1`) | - |
| `VALKEY_ASSUME_ROLE_ARN` / `_EXTERNAL_ID` / `_SESSION_NAME` / `_DURATION` | Cross-account role for Valkey IAM (duration 900-43200 s) | - / - / `pgproxy-valkey-<host>-<pid>` / `3600` |
| `PG_ASSUME_ROLE_ARN` / `_EXTERNAL_ID` / `_SESSION_NAME` / `_DURATION` | Cross-account role for RDS IAM | - / - / - / `3600` |
| `DATABASE_TYPE` | `postgresql` or `redshift` | `postgresql` |
| `REDSHIFT_IAM_AUTH`, `REDSHIFT_IAM_USERNAME`, `REDSHIFT_AWS_REGION`, `REDSHIFT_CLUSTER_ID`, `REDSHIFT_DB_NAME`, `REDSHIFT_CREDENTIALS_DURATION`, `REDSHIFT_ASSUME_ROLE_*` | Redshift IAM credentials (see `.env.example`) | - |
| `REQUIRE_BACKEND_TLS` | Refuse to start unless `PG_BACKEND_URL`, `SHUNT_NODE_URL` and `REPORTER_DB_URL` use `sslmode=verify-full` or `verify-ca`. Set `false` only for local databases without TLS | `true` (since 1.8.0) |
| `BACKEND_AUTH_STRICT` | Refuse to send a cleartext or MD5 password to a backend or shunt node over plaintext or TLS that does not verify the certificate, or MD5 without `ALLOW_MD5_AUTH`. `false` allows it with a warning logged once | `true` (since 1.8.0) |
| `MAX_PREAUTH_CONNS` | Most connections that may be authenticating at once (0 = half the connection limit) | `0` |
| `MAX_CONNS_PER_IP` | Most open connections per client IP (0 = no limit) | `0` |
| `SHUTDOWN_DRAIN_TIMEOUT` | On SIGTERM, how long to wait for sessions to end before closing them | `25s` |
| `REPORTER_TYPE` | `postgres`, `log` or `none`. Metrics (`query_metrics`) are only recorded with `postgres` | `log` |
| `REPORTER_DB_URL` | Reporter database (migrations run automatically) | `PG_BACKEND_URL` |
| `REPORTER_TABLE_NAME` | Issues table name | `query_issues` |
| `QUERY_FILTER_PATTERNS` | Comma-separated regexes; matching queries skip LLM analysis | - |
| `LOG_LEVEL` | `debug`, `info`, `warn` or `error`. **Debug logs raw SQL**, including the unmasked original of masked queries | `info` |
| `LOG_FORMAT` | `text` or `json` | `text` |

### Valkey cache

Query approvals, agent and Redshift metadata, masking metadata and masking
inferences are cached in Valkey when `VALKEY_URL` is set. A Valkey problem never
becomes a client error: when Valkey is unreachable, or a value is missing,
too large or fails verification, the proxy uses its in-memory caches or loads
the data live.

- **Namespace.** Every key starts with `VALKEY_KEY_PREFIX`. By default it is
  `pgproxy:` followed by the backend host and port from `PG_BACKEND_URL`
  (for example `pgproxy:db.prod.internal:5432:`), so environments that share a
  cluster and have databases with the same name never share entries.
  **Changing the prefix empties the cache once**: entries under the old prefix
  are no longer read and expire with their TTLs. Upgrading from a release that
  used the fixed prefix `pgproxy:` has the same one-time effect.
- **Integrity.** With `VALKEY_HMAC_KEY` (or `VALKEY_HMAC_KEY_FILE`), every value
  is written with an HMAC-SHA256 tag over its key and contents and verified on
  read. An unsigned, tampered or moved value is a cache miss, logged at Warn at
  most once a minute. Without a key the proxy logs a startup warning that cache
  contents are trusted. Adding or removing the key empties the cache once.
  Proxies that share a prefix must share the key.
- **Key rotation.** `VALKEY_HMAC_PREVIOUS_KEYS` (or
  `VALKEY_HMAC_PREVIOUS_KEYS_FILE`) lists keys that are still accepted on read
  but never used to sign. Values are always written with `VALKEY_HMAC_KEY`, and
  a value signed with a key in neither setting is a cache miss. To change the
  key without emptying the cache, on every proxy that shares the prefix:
  1. Add the new key to `VALKEY_HMAC_PREVIOUS_KEYS` (the old key stays current).
  2. Make the new key `VALKEY_HMAC_KEY` and move the old one to
     `VALKEY_HMAC_PREVIOUS_KEYS`.
  3. After at least the longest cache TTL, remove the old key.

  Finishing each step everywhere before the next means every proxy accepts
  what every other one writes during a rolling deploy. Skipping step 1 is
  safe too; proxies not yet updated just miss on new values until they are.
  Startup fails if a previous key is shorter than 32 bytes, empty, duplicated,
  equal to the current key, more than 8 are given, or no current key is set.
- **Size.** Values larger than `VALKEY_MAX_VALUE_BYTES` (default 64 MiB) are a
  cache miss and are never transferred in full.

### Container image

The `Dockerfile` builds a distroless image (`gcr.io/distroless/cc-debian12`)
from base images pinned by digest. It has no shell, package manager or curl.

- The binary is `/app/pgproxy`, owned by root and read-only; the proxy runs as
  uid/gid 1001 with `/app` as working directory and `HOME`, so relative paths
  such as `masking_config.yaml` and mounted `~/.aws` files still resolve there.
- `/app` is not writable. `CONFIG_GENERATOR_MODE` writes `MASKING_CONFIG_PATH`,
  so point it at a mounted writable path when generating in a container.
- `pgproxy healthcheck` exits 0 when `GET /ready` on `HEALTH_CHECK_ADDR`
  succeeds. The image's `HEALTHCHECK` and docker-compose use it; Kubernetes
  probes can keep calling `/health` and `/ready` over HTTP.

### 3. Build and run

```bash
# Build
go build -o pgproxy ./cmd/pgproxy

# Run proxy
./pgproxy
```

### 4. Connect through the proxy

```bash
PGPASSWORD=testpass psql -h localhost -p 5432 -U testuser -d testdb
```

## Health Checks

PGProxy exposes HTTP endpoints on port 8080 (configurable via `HEALTH_CHECK_ADDR`) for load balancer health checks:

- **`GET /health`** - Liveness probe. Returns `200 OK` if the process is running.
- **`GET /ready`** - Readiness probe. Returns `200 OK` if the database connection is healthy, `503 Service Unavailable` otherwise.

### AWS NLB Configuration

For AWS Network Load Balancer health checks:

```hcl
resource "aws_lb_target_group" "pgproxy" {
  port        = 5432
  protocol    = "TCP"
  target_type = "ip"
  vpc_id      = var.vpc_id

  health_check {
    enabled             = true
    protocol            = "HTTP"
    port                = 8080
    path                = "/ready"
    interval            = 30
    timeout             = 5
    healthy_threshold   = 2
    unhealthy_threshold = 2
  }
}
```

### Testing Health Endpoints

```bash
# Liveness check
curl http://localhost:8080/health

# Readiness check
curl http://localhost:8080/ready
```

## JWT Authentication

PGProxy supports JWT/OIDC authentication via Keycloak (or any OIDC-compliant provider). When enabled, clients authenticate using a JWT token instead of the database password.

### How It Works

1. Client connects to the proxy and sends a startup message (with any username)
2. Proxy requests a password (cleartext)
3. Client sends the JWT token as the password
4. Proxy verifies the token locally against the provider's JWKS keys (signature, issuer, expiry, audience, roles); keys are fetched via the discovery URL and cached
5. If valid, proxy **replaces the client's username** with the service account from `PG_BACKEND_URL`. The client's database is kept, limited by `OIDC_ALLOWED_DATABASES`
6. Proxy authenticates to the backend using the service account credentials
7. The JWT user's email is injected into `application_name` for audit visibility

### Configuration

```bash
# Enable authentication
OIDC_AUTH=true

# OIDC discovery endpoint
# Keycloak: https://keycloak.example.com/auth/realms/myrealm/.well-known/openid-configuration
# EntraID:  https://login.microsoftonline.com/{tenant-id}/v2.0/.well-known/openid-configuration
OIDC_DISCOVERY_URL=https://keycloak.example.com/auth/realms/myrealm/.well-known/openid-configuration

# Override issuer validation (optional)
# Required for EntraID where discovery URL differs from token issuer
# EntraID example: https://sts.windows.net/{tenant-id}/
OIDC_ISSUER_OVERRIDE=

# Expected audience in the JWT
OIDC_AUDIENCE=my-app

# Required roles (comma-separated; "*" = any role). Required unless
# OIDC_REQUIRE_ALLOWLISTS=false
OIDC_ALLOWED_ROLES=db_reader,analyst

# Databases JWT users may connect to ("*" = any). Required unless
# OIDC_REQUIRE_ALLOWLISTS=false
OIDC_ALLOWED_DATABASES=analytics,reporting

# Custom CA certificate (if using internal CA)
OIDC_CERT_PATH=./certs/ca-bundle.pem

# A JWT is a bearer credential: startup fails without client TLS
# (or ALLOW_JWT_WITHOUT_TLS=true when TLS is terminated in front of the proxy)
TLS_ENABLED=true
TLS_CERT_PATH=./certs/server.crt
TLS_KEY_PATH=./certs/server.key
```

### Connecting with JWT

Use the JWT token as the password when connecting:

```bash
# Using psql
PGPASSWORD="eyJhbGciOiJSUzI1NiIs..." psql -h localhost -p 5432 -U anyuser -d anydb

# Using connection string
psql "postgres://anyuser:eyJhbGciOiJSUzI1NiIs...@localhost:5432/anydb"
```

**Important**: The username in the client connection is **ignored** when JWT auth is enabled; the proxy logs in as the service account from `PG_BACKEND_URL` (e.g., `postgres://pgproxy_service:secret@backend:5433/production`). The database the client asks for is used, if `OIDC_ALLOWED_DATABASES` allows it. The actual user identity comes from the JWT token's verified `email`, then `upn`, `preferred_username` and `sub`. A token with none of these is refused.

### Audit Trail (application_name)

When JWT authentication is enabled, the proxy automatically sets the backend connection's `application_name` to the authenticated user's email, prefixed with `jwt:`:

```
application_name = jwt:user@example.com
```

This provides visibility into who is running queries:

**PostgreSQL:**
```sql
SELECT usename, application_name, query
FROM pg_stat_activity
WHERE application_name LIKE 'jwt:%';
```

**Redshift:**
```sql
SELECT userid, application_name, querytxt
FROM stv_recents
WHERE application_name LIKE 'jwt:%';
```

This works with both PostgreSQL and Redshift backends, enabling DBAs to see which JWT user is executing each query in real-time.

### Security Rules in JWT Mode

- **TLS is required.** The token is a bearer credential, so the proxy refuses a JWT login on a connection that is not TLS, before asking for the token. `OIDC_AUTH=true` needs `TLS_ENABLED=true`, or `ALLOW_JWT_WITHOUT_TLS=true` when TLS is terminated in front of the proxy (a warning is logged at startup).
- **Tokens:** a `typ` claim, when present, must be `Bearer`. When `OIDC_CLIENT_ID` is set, an `azp` claim must equal it. Roles come from `realm_access.roles`, the top-level `roles` claim (EntraID app roles, issued only for the token's audience) and `resource_access[OIDC_CLIENT_ID].roles` (the first `OIDC_AUDIENCE` when `OIDC_CLIENT_ID` is unset); other clients' `resource_access` roles are ignored. The discovery URL must be `https` (`OIDC_ALLOW_HTTP_DISCOVERY=true` for development), and IdP redirects may not change host or drop to `http`.
- **Session lifetime:** a session is closed with `FATAL 57P01` when its token's `exp` passes, or after `MAX_SESSION_LIFETIME` if that is sooner.
- **Audit identity:** clients may not change `application_name` (`SET`, `RESET`, `set_config`). With masking on, they may not change `search_path` either, and a `search_path` startup parameter is dropped: masking resolves unqualified table names against the default path. `DO` blocks are refused because their bodies cannot be checked.
- **Shared service role (default):** every JWT user runs as the `PG_BACKEND_URL` role, so queries that read `pg_stat_activity`, `pg_stat_statements`, `pg_stat_get_activity()` or `pg_stat_get_backend_*()`, or call `pg_terminate_backend`, `pg_cancel_backend` or `pg_signal_backend`, are refused. These rules are lifted when per-user roles are configured.
- **FunctionCall** protocol messages are refused in JWT mode and whenever masking is on, because they skip analysis and masking.

### Per-User Roles (opt-in)

With `OIDC_ROLE_CLAIM` set, each session runs as a Postgres role chosen from the token:

```bash
OIDC_ROLE_CLAIM=groups                       # claim holding a string or an array of strings
OIDC_ROLE_MAP=analysts=pg_analyst,ops=pg_ops # optional; unmapped values are used as role names
OIDC_ALLOWED_PG_ROLES=pg_analyst,pg_ops      # required allowlist
```

The first claim value that maps to an allowed role is used. If none does, the login is refused. After logging in to the backend, and before the client gets its first `ReadyForQuery`, the proxy runs `SET ROLE "<role>"`. In shunt mode it does the same on the shunt connection. Clients may then not run `SET ROLE`, `RESET ROLE`, `SET SESSION AUTHORIZATION`, `set_config('role', ...)` or `DISCARD ALL`.

Grants: the service role in `PG_BACKEND_URL`, and the `SHUNT_NODE_URL` role in shunt mode, must be a member of every mapped role. `NOINHERIT` is recommended, so the service role has no privileges of its own beyond what each session's `SET ROLE` grants:

```sql
CREATE ROLE pgproxy_service LOGIN NOINHERIT PASSWORD '...';
CREATE ROLE pg_analyst NOLOGIN;
GRANT pg_analyst TO pgproxy_service;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO pg_analyst;
```

On a read replica, run these on the primary.

### Supported Authentication Methods

The proxy handles backend authentication automatically using credentials from `PG_BACKEND_URL`:

| Backend Auth Method | Supported |
|---------------------|-----------|
| Trust | Yes |
| Cleartext Password | Yes |
| MD5 | Yes (client-side requires `ALLOW_MD5_AUTH=true`) |
| SCRAM-SHA-256 | Yes |
| SCRAM-SHA-256-PLUS | Yes (via pgx v5.9+) |
| RDS IAM Token | Yes (`PG_IAM_AUTH=true`) |

## Data Masking

### Configuration

Create a `masking_config.yaml` file:

```yaml
tables:
  - schema: public
    name: users
    columns:
      - name: email
        sensitive: true
        mask_type: email
      - name: password_hash
        sensitive: true
        mask_type: full
      - name: username
        sensitive: true
        mask_type: first_n_chars
        params:
          n: 3
      - name: id
        sensitive: false

settings:
  unknown_table_behavior: passthrough  # llm_inference (default), block or passthrough
```

The loader ignores unknown keys, so a misspelled key (`table:` for `name:`, a
missing `sensitive: true`) silently leaves the column unmasked. Compare your file
with `examples/masking_config.yaml`.

### Mask Types

| Type | Description | Example |
|------|-------------|---------|
| `full` | Complete redaction | `***` |
| `first_n_chars` | Show first `n` characters (`params: {n: 3}`, 1-4) | `joh***` |
| `last_n_chars` | Show last `n` characters (`params: {n: 3}`, 1-4) | `***ith` |
| `email` | First character of the local part and of the domain, plus the TLD | `j***@e***.com` |
| `phone` | Digits only, all but the last `show_last` masked (`params: {show_last: 4}`, 1-4) | `******7890` (from `+1234567890`) |
| `hash` | MD5, truncated to 8 hex characters (deterministic) | `5f4dcc3b` |

### Auto-Generate Config

Use the config generator to scan your database and create a masking config:

```bash
# Set environment
export CONFIG_GENERATOR_MODE=true
export CONFIG_GENERATOR_SCHEMAS=public  # or "all" for all schemas
export MASKING_CONFIG_PATH=./masking_config.yaml

# Run generator
./pgproxy
```

The generator:
1. Scans all tables in specified schemas
2. Reads their schema: column names, data types, nullability and key constraints
3. Uses AI to identify sensitive columns
4. Outputs YAML config with confidence comments for review

By default no row data is read or sent to the LLM: the analysis uses the
schema only, and each table in the output carries a `REVIEW` comment saying so.
`CONFIG_GENERATOR_ALLOW_SAMPLE_DATA=true` additionally reads one row from every
table and includes its values in the prompt, which can improve the
classification but sends customer data (usually PII) to the LLM provider. Use
it only where that is acceptable; the generator logs a warning when it is on.

## Load Testing

Build and run the load generator:

```bash
# Build
go build -o loadgen ./cmd/loadgen

# Run against proxy (port 5432)
./loadgen -conn "postgres://testuser:testpass@localhost:5432/testdb?sslmode=disable" \
  -workers 10 -duration 30s

# Run against direct database (port 5433) for comparison
./loadgen -conn "postgres://testuser:testpass@localhost:5433/testdb?sslmode=disable" \
  -workers 10 -duration 30s
```

Options:
- `-conn`: PostgreSQL connection string
- `-workers`: Number of concurrent workers (default: 10)
- `-duration`: Test duration (default: 30s)
- `-rampup`: Ramp-up time (default: 5s)

## Development

### Quick Commands (Makefile)

The project includes a Makefile for common development tasks:

```bash
# Run all tests (unit + BDD, excludes @real-bedrock tests)
make test

# Run only unit tests (no Docker needed)
make test-unit

# Run only BDD integration tests
make test-bdd

# Run ALL tests including live-LLM (@real-bedrock) tests (requires PORTKEY_* settings, costs money)
make test-all

# Generate combined test coverage report (unit + BDD)
make coverage

# Start test infrastructure (PostgreSQL + Valkey)
make infra-up

# Stop and remove test infrastructure
make infra-down

# Clean up coverage files and test cache
make clean

# Show all available targets
make help
```

**Pre-commit workflow:**
```bash
# Before committing, run the full test suite
make test

# Or run coverage to see code coverage
make coverage
```

### Project Structure

```
pgproxy/
├── cmd/
│   ├── pgproxy/       # Main proxy binary
│   ├── loadgen/       # Load testing tool
│   └── valkey-token/  # ElastiCache IAM token generator
├── internal/
│   ├── agent/         # AI analysis agent (LLM via Portkey gateway)
│   ├── auth/          # JWT/OIDC authentication (Keycloak, EntraID)
│   ├── cache/         # Query approval cache
│   ├── config/        # Configuration
│   ├── db/            # Shared database helpers
│   ├── logging/       # slog setup (LOG_LEVEL, LOG_FORMAT)
│   ├── masking/       # Data masking logic
│   ├── metadata/      # Database metadata cache
│   ├── pgauth/        # Backend auth: RDS and Redshift IAM
│   ├── proxy/         # PostgreSQL proxy
│   ├── redact/        # Literal redaction for LLM prompts and logs
│   └── reporter/      # Issue reporting (query_issues) + metrics (query_metrics)
├── docker-compose.yml # Local PostgreSQL
├── init.sql           # Test data
└── masking_config.yaml
```

### Running Tests

#### Unit Tests

```bash
# Run all tests
go test ./...

# Run tests with verbose output
go test -v ./...

# Run tests for a specific package
go test -v ./internal/masking/...
go test -v ./internal/proxy/...
go test -v ./internal/config/...

# Run specific test by name
go test -v ./internal/masking/... -run TestQuoteIdentifier
```

#### Integration Tests (BDD)

We use [godog](https://github.com/cucumber/godog) for BDD-style integration tests. These tests spin up the actual proxy binary and run real queries against PostgreSQL.

**Prerequisites:**
- Docker (for test databases)
- The test databases running

**1. Start the test infrastructure:**

```bash
docker compose up -d postgres-fast postgres-shunt postgres-reporter valkey
```

This starts:
- `postgres-fast` (port 5433) - Primary "fast" database
- `postgres-shunt` (port 5434) - "Penalty box" for bad queries
- `postgres-reporter` (port 5435) - Stores query issues & performance metrics
- `valkey` (port 6379) - Cache for query decisions

Wait ~10 seconds for containers to be healthy:

```bash
docker compose ps
```

**2. Run the tests:**

```bash
# Run all tests EXCEPT live-LLM ones (no LLM costs)
INTEGRATION_TESTS=true GODOG_TAGS=~@real-bedrock go test ./tests/... -v

# Run ALL tests including live-LLM ones (requires PORTKEY_* settings, costs money)
INTEGRATION_TESTS=true go test ./tests/... -v
```

**3. Run specific test suites:**

```bash
# Just blocking mode tests
INTEGRATION_TESTS=true GODOG_TAGS=@blocking go test ./tests/... -v

# Just shunt mode tests
INTEGRATION_TESTS=true GODOG_TAGS=@shunt go test ./tests/... -v

# Just masking tests
INTEGRATION_TESTS=true GODOG_TAGS=@masking go test ./tests/... -v

# Just live-LLM tests (verifies AI analysis works; the tag name is historical)
INTEGRATION_TESTS=true GODOG_TAGS=@real-bedrock go test ./tests/... -v
```

**4. Generate test reports:**

```bash
# JUnit XML report (for CI systems)
INTEGRATION_TESTS=true GODOG_FORMAT=junit GODOG_TAGS=~@real-bedrock go test ./tests/... -v 2>&1 | tee test-report.xml

# Cucumber JSON report
INTEGRATION_TESTS=true GODOG_FORMAT=cucumber GODOG_TAGS=~@real-bedrock go test ./tests/... -v > test-report.json
```

**5. Cleanup:**

```bash
docker compose down -v
```

**Test structure:**

```
tests/
├── features/
│   ├── analysis/
│   │   ├── blocking.feature      # Blocking mode scenarios
│   │   ├── non_blocking.feature  # Non-blocking mode scenarios
│   │   ├── shunt.feature         # Shunt mode scenarios
│   │   ├── cache_hits.feature    # Approval cache (live LLM)
│   │   └── real_bedrock.feature  # Live LLM tests via Portkey
│   ├── masking/
│   │   ├── masking.feature       # Data masking scenarios
│   │   └── masking_llm.feature   # LLM masking inference (live LLM)
│   ├── config_generation/
│   │   ├── config.feature        # Config validation
│   │   └── generator.feature     # Config generator (live LLM)
│   └── security/
│       └── security.feature      # Wire-protocol and policy security cases
├── steps/
│   ├── common_steps.go           # Step definitions
│   └── security_steps.go         # Security step definitions
├── support/
│   ├── context.go                # Test helpers (starts the proxy; no LLM mock)
│   └── rawproto.go               # Raw wire-protocol client for security tests
└── integration_test.go           # Test runner
```

**Writing new tests:**

Tests use Gherkin syntax. Example:

```gherkin
@shunt @write-blocked
Scenario: INSERT queries are blocked in shunt mode
  Given the proxy is running in "shunt" mode
  And I am connected to the database through the proxy
  When I execute the query "INSERT INTO categories (name) VALUES ('Shunt Test')"
  Then the query should fail with error containing "blocked"
```

There is no LLM mock: scenarios that need an AI verdict are tagged
`@real-bedrock` and call the live gateway. Step definitions are in
`tests/steps/`.

#### Mutation Testing

We use [gremlins](https://github.com/go-gremlins/gremlins) for mutation testing to verify test quality.

```bash
# Install gremlins
go install github.com/go-gremlins/gremlins/cmd/gremlins@latest

# Dry run (shows what mutations would be tested)
~/go/bin/gremlins unleash --dry-run ./internal/masking

# Run mutation tests (with longer timeout for reliability)
~/go/bin/gremlins unleash --timeout-coefficient 10 ./internal/masking
~/go/bin/gremlins unleash --timeout-coefficient 10 ./internal/config
~/go/bin/gremlins unleash --timeout-coefficient 10 ./internal/proxy
```

**Mutation Testing Results Explained:**
- **Killed**: Tests caught the mutation (good)
- **Lived**: Tests didn't catch the mutation (test gap)
- **Not Covered**: Code not covered by tests
- **Test Efficacy**: Percentage of covered mutations caught by tests

Target: >75% test efficacy, >50% mutator coverage.

#### Test Coverage

```bash
# Generate unit test coverage report
go test -coverprofile=coverage.out ./...

# View coverage in browser
go tool cover -html=coverage.out

# View coverage by function
go tool cover -func=coverage.out
```

**Combined Coverage (Unit + BDD):**

The BDD tests exercise the proxy binary end-to-end. To measure coverage from BDD tests:

```bash
# Create coverage directory
mkdir -p coverage/bdd

# Run BDD tests with instrumented binary
GOCOVERDIR=$(pwd)/coverage/bdd INTEGRATION_TESTS=true GODOG_TAGS=~@real-bedrock go test ./tests/... -v

# Convert to text format
go tool covdata textfmt -i=coverage/bdd -o=coverage/bdd.out

# View BDD coverage
go tool cover -func=coverage/bdd.out
```

The unit tests and BDD tests provide complementary coverage:
- **Unit tests**: Test pure functions, mocked agent loops, auth validation
- **BDD tests**: Test proxy startup, wire protocol, masking pipeline, query routing

### Environment Variables

See `.env.example` for all available configuration options.

## Architecture

### Standard Mode (blocking/non-blocking)

```
Client -> PGProxy (port 5432) -> PostgreSQL (port 5433)
              |
              ├── JWT Authentication (optional)
              ├── Query Analysis (reads and writes; session, transaction-control and catalog-only queries skipped)
              ├── Data Masking (optional)
              └── Query Blocking (blocking mode only)
```

### With JWT Authentication

```
Client                    PGProxy                         Backend
  |                          |                               |
  |--- Startup Message ----->|                               |
  |<-- Password Request -----|                               |
  |--- JWT Token ----------->|                               |
  |                          |-- Verify JWT locally          |
  |                          |   (JWKS keys, cached)         |
  |                          |                               |
  |                          |-- Startup (user from URL) --->|
  |                          |   application_name=jwt:email  |
  |                          |<- Auth Request (SCRAM/MD5) ---|
  |                          |-- Auth Response ------------->|
  |                          |<- Auth OK --------------------|
  |<-- Auth OK --------------|                               |
  |                          |                               |
  |--- Query --------------->|--- Query -------------------->|
  |<-- Results --------------|<-- Results -------------------|
```

### Shunt Mode

```
Client -> PGProxy (port 5432) --[good queries]--> Fast Node (port 5433)
              |                |
              |                └-[bad queries]--> Shunt Node (port 5434)
              |
              ├── Query Analysis (SELECT; writes are refused)
              ├── Route decision cached
              └── Writes/transactions blocked
```

In shunt mode:
- **Good SELECT queries** → routed to the fast (primary) node
- **Bad SELECT queries** → routed to the shunt (slow) node
- **INSERT/UPDATE/DELETE** → blocked entirely
- **Transactions (BEGIN)** → blocked entirely

The proxy intercepts PostgreSQL wire protocol messages, analyzes/transforms queries, and forwards them to the appropriate backend database.

## Documentation

### Core Documentation
- [ARCHITECTURE.md](ARCHITECTURE.md) - Detailed system architecture with diagrams

### Technical Guides
- [docs/authentication.md](docs/authentication.md) - Password and JWT/OIDC authentication
- [docs/masking-design.md](docs/masking-design.md) - Data masking architecture
- [docs/tls-design.md](docs/tls-design.md) - TLS implementation details
- [docs/metrics-guide.md](docs/metrics-guide.md) - **Query performance metrics and monitoring**
- [docs/rollout-1.7.0.md](docs/rollout-1.7.0.md) - Upgrading a fleet from 1.6.0 to 1.7.0

### Configuration Examples
- [examples/masking_config.yaml](examples/masking_config.yaml) - Masking configuration
- [.env.example](.env.example) - Environment variables template
