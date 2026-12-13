# Changelog

All notable changes to PGProxy are documented here.
Versioning follows [Semantic Versioning](https://semver.org/): `MAJOR.MINOR.PATCH`.
Docker image tags take the form `VERSION-BUILDNUMBER` (e.g. `1.3.0-42`).

---

## [Unreleased]

---

## [1.8.0] - 2026-12-13

### Changed (breaking: check before upgrading)
Three security settings that were opt-in are now on by default. Each can still be turned off.

| Setting | New default | What it refuses | To keep the 1.7 behaviour |
|---|---|---|---|
| `REQUIRE_BACKEND_TLS` | `true` | Startup, unless `PG_BACKEND_URL`, `SHUNT_NODE_URL` and `REPORTER_DB_URL` use `sslmode=verify-full` or `verify-ca`. `disable`, `require`, `prefer` and a missing `sslmode` are refused. | `REQUIRE_BACKEND_TLS=false` |
| `BACKEND_AUTH_STRICT` | `true` | Sending the service-account password in cleartext or MD5 over plaintext or unverified TLS (JWT-mode backend logins and the shunt node), and MD5 without `ALLOW_MD5_AUTH`. SCRAM-SHA-256 is unaffected. | `BACKEND_AUTH_STRICT=false` |
| `OIDC_REQUIRE_ALLOWLISTS` | `true` | Startup with `OIDC_AUTH=true` unless `OIDC_ALLOWED_ROLES` and `OIDC_ALLOWED_DATABASES` are both set. `*` allows any explicitly. | `OIDC_REQUIRE_ALLOWLISTS=false` |

`MASKING_UNSAFE_MODE` stays `allow`, and `ANALYSIS_FAILURE_MODE` stays `open`: an LLM failure still never fails a read.

### Upgrading
- 1.7.x already logs every case 1.8.0 refuses. Before upgrading a deployment, search its 1.7.x logs for these warnings:
  - `sslmode=disable (or no sslmode)` or `certificate is NOT verified`: change the URL to `sslmode=verify-full`, and set `PG_BACKEND_CA_PATH` to the CA bundle when the CA is not a system root (the AWS RDS CA is not in the image), or set `REQUIRE_BACKEND_TLS=false`.
  - `OIDC_ALLOWED_DATABASES not set` or `OIDC_ALLOWED_ROLES not set`: set both lists (`*` for any), or set `OIDC_REQUIRE_ALLOWLISTS=false`.
  - `requested a cleartext password`, `requested an MD5 password` or `uses MD5 password authentication`: move the account to SCRAM-SHA-256 or verify the backend certificate, or set `BACKEND_AUTH_STRICT=false`.
- The first two fail at startup with a message naming the setting, so a bad rollout shows as a pod that does not become ready, not as failed queries. The third fails at login to the backend or shunt node.
- Startup errors and warnings now name the opt-out setting (for example `or set REQUIRE_BACKEND_TLS=false to allow it`).
- Local development: `docker-compose.yml`, `.env.example` and the test harness set `REQUIRE_BACKEND_TLS=false`, because the local databases have no TLS.

---

## [1.7.1] - 2026-12-12

### Fixed
- Connections refused because a limit is reached (`MAX_PREAUTH_CONNS`, `MAX_CONNS_PER_IP`, `MAX_CONNS_PER_IP_PER_MIN`, the 1000-connection limit) now get SQLSTATE `53300` (too_many_connections), as Postgres uses. They got `28P01` (invalid_password), so clients and monitoring reported a failed login.
- A client that opens a connection and never starts up is logged at WARN ("client did not start up in time"), not at ERROR as "SSL negotiation failed", so port scanners and health checks do not fill the error log.

### Documentation
- `docs/rollout-1.7.0.md`: how to upgrade a fleet from 1.6.0, with the settings to check first, canary order, what to watch and how to roll back, and the results of a local load test of 1.7.0 against 1.6.0.

---

## [1.7.0] - 2026-12-11

### Security
- Shunt mode: a later Parse (even a refused write such as `DELETE`) could replace the SQL a kept prepared statement ran on the shunt node. The statement is now copied.
- Shunted queries run as the client: on the client's database, with `SET ROLE <client user>` and its session `SET`s replayed. `RESET ROLE`, `DISCARD ALL` and role `set_config` are refused on the shunt node. `SHUNT_RUN_AS_SERVICE_ACCOUNT=true` keeps the old behaviour.
- Queries that looked like system queries but are expensive (`generate_series`, `pg_sleep`, user functions, recursive CTEs, cross joins, user tables named `pg_*`) are analysed instead of skipped. FunctionCall messages are refused whenever analysis is on.
- A re-Parse the backend rejected, or SQL `PREPARE` followed by a protocol Bind, no longer escapes bind-time analysis. Reusing a held statement name is refused (42P05).
- EXPLAIN in the analysis tools no longer runs functions, operators, views or types a client could have created, as the service account. EXPLAIN needs table-level SELECT.
- `EXPLAIN ANALYZE` is masked according to the statement it runs.
- Startup parameter names are lower-cased and de-duplicated, so a case variant of `application_name` cannot spoof the audit identity.
- Query values are stripped from the LLM's verdict when raw storage is off.
- New strict options and startup warnings for permissive defaults: `BACKEND_AUTH_STRICT`, `OIDC_REQUIRE_ALLOWLISTS` (and `*` as explicit allow-all), warnings for unverified backend/shunt TLS.
- Unauthenticated connections are limited (`MAX_PREAUTH_CONNS`, 10s to start up, optional `MAX_CONNS_PER_IP`). The JWT session cache is bounded.

### Fixed
- SCRAM logins over client TLS failed for libpq's default `channel_binding=prefer`; the channel-binding flag is rewritten only when PLUS was filtered.
- A session could hang forever at teardown on a blocked backend write.
- A refused Parse or Bind followed by Flush (no Sync) hung the client; refusals are answered at once.
- CancelRequest is forwarded in JWT and `REQUIRE_CLIENT_TLS` modes, and reaches the shunt node.
- The shunt node login supports SCRAM; a short MD5 request no longer waits for the startup deadline.
- EXPLAIN tool: no more 60s deadlock of the 2-connection metadata pool; parameterised queries get a generic plan; mixed-case table sizes no longer read as 0.
- A custom `REPORTER_TABLE_NAME` is created (or startup fails clearly).
- SQL `PREPARE` lost bind-time analysis under pg_query_go 6.2.5 (deparse needs the tree version).

### Changed
- `PORTKEY_CA_CERT_PATH` no longer defaults to `asgard.capi.pem` (which is not in the image, so analysis was silently switched off). Unset means the system CA pool; a path that is set must exist or startup fails. **Deployments that relied on `asgard.capi.pem` in the working directory must now set `PORTKEY_CA_CERT_PATH=asgard.capi.pem`**; a startup warning flags it.

### Performance and resources
- Audit and metrics writes are queued and batched off the query path; the reporter pool is capped. Full queues drop and count.
- Per-session statement records are capped by count and size, and failed Parses leave no record.
- Failed metadata loads back off (30s doubling to 10 min). Evicted metadata pools close after 2 minutes. Column stats use a per-table index.
- SIGTERM drains sessions (`SHUTDOWN_DRAIN_TIMEOUT`) and flushes queued reports.
- Each client query is parsed once and its parse tree, fingerprint and classification shared by every check: a simple Query now costs 2 libpg_query calls instead of 7 to 10, and about a quarter of the CPU. Decisions, fingerprints and approval cache keys are unchanged.

### Documentation
- Corrected about 90 statements in CLAUDE.md, README, `.env.example`, ARCHITECTURE and `docs/` that did not match the code. Among them:
  - Default max message size is 4 MiB, and the analysis timeout is 60s.
  - `ANALYSIS_ENABLED` defaults to `true`.
  - Blocked queries return SQLState `P0001`.
  - Analysis goes through the Portkey gateway; there are no `BEDROCK_*` variables. The model is `PORTKEY_MODEL_ID`, the attribution user is `PORTKEY_USER` (default `pgproxy`), and examples use `claude-sonnet-5-5`.
  - The masking YAML examples now use the keys the loader reads (`name:`, `sensitive: true`, `first_n_chars` with `params: {n: ...}`, `settings.unknown_table_behavior`) and show the real outputs (`full` is `'***'`, `email` is `j***@e***.com`, `hash` is MD5 truncated to 8 characters).
  - JWT examples include the required `TLS_ENABLED` and recommend `OIDC_ALLOWED_DATABASES`.
  - TLS docs recommend `sslmode=verify-full`, never `require`.
- Documented settings that were missing: `PORTKEY_CA_CERT_PATH`, `LOG_FORMAT`, `VALKEY_CACHE_NAME` (required with `VALKEY_IAM_AUTH`), `REPORTER_RETENTION_DAYS`, and that metrics need `REPORTER_TYPE=postgres`.
- `docs/authentication.md` rewritten to describe the implemented password and Keycloak/OIDC JWT authentication. CONTRIBUTING.md rewritten for this Go repository.
- `.env.example` sets `VALKEY_CLUSTER_MODE=false` for the standalone compose Valkey. Before, the proxy fell back to an in-memory cache.
- Removed references to files that do not exist (`CODE_REVIEW.md`, `test_queries*.sh`, `.env.test`).
- Corrections to earlier entries:
  - 1.3.0: TCP keepalives are now 10 s idle, 10 s interval, 9 probes.
  - 1.3.0: the BDD suite has no mock LLM. Scenarios not tagged `@real-bedrock` run with analysis off.
  - 1.4.0: the model ID is read from `PORTKEY_MODEL_ID`, not `BEDROCK_MODEL_ID`.

### Changed
- `VERSION` is 1.7.0 (it still said 1.5.0 after the 1.6.0 release).
- CI actions updated and still pinned by commit SHA: `actions/checkout` v7.0.1, `actions/setup-go` v7.1.0, `actions/upload-artifact` v7.0.2, `codecov/codecov-action` v7.1.1.
- The golangci-lint `.deb` download in CI is checked against a pinned SHA-256.
- docker-compose and CI service images pinned to patch versions with digests: `postgres:16.16-alpine3.25` and `valkey/valkey:8.1.13-alpine3.25`. CI used `postgres:16` and `valkey/valkey:7`.
- Go dependencies updated: pgx 5.13.0, pg_query_go 6.2.5, go-redis 9.24.1, golang-jwt 5.4.0, godog 0.16.0, migrate 4.20.1, miniredis 2.41.0, AWS SDK v2 1.49.1, x/time 0.16.0 and protobuf 1.36.12. govulncheck reports nothing.

---

## [1.6.0] - 2026-12-10

### Security
- AI analysis fails open by default (`ANALYSIS_FAILURE_MODE=open|closed`): an LLM or cache failure no longer fails a read.
- JWT mode: a token over a non-TLS client connection is refused (`ALLOW_JWT_WITHOUT_TLS` to opt out); sessions close at token expiry or `MAX_SESSION_LIFETIME`; `SET application_name`, DO blocks and (with masking) `SET search_path` are refused; `pg_stat_activity`, `pg_stat_statements` and `pg_*_backend` are blocked unless per-user roles are configured.
- Optional per-user roles in JWT mode (`OIDC_ROLE_CLAIM`, `OIDC_ROLE_MAP`, `OIDC_ALLOWED_PG_ROLES`).
- Analysis tools (catalog lookups, EXPLAIN) only see what the client's role may `SELECT` (PostgreSQL and Redshift), and a cached verdict's text is shown only to the role it was analysed for (`ANALYSIS_CLIENT_PRIVILEGES`, default `true`).
- The approval cache key separates queries that differ in select-list function arguments, and extended-protocol LIMIT/OFFSET parameters are analysed at Bind with their bound values (rounded up to a power of ten). Key version is now `v4`.
- Shunt mode: an extended-protocol batch runs on one node. A shunted prepared statement's Bind/Execute used to go to the fast node, failing, or running the fast node's previous unnamed statement and returning its rows. Statements analysed at Bind pick the node per execution.
- Valkey values are signed with `VALKEY_HMAC_KEY`; `VALKEY_HMAC_PREVIOUS_KEYS` allows key rotation. Values above `VALKEY_MAX_VALUE_BYTES` are ignored; keys carry `VALKEY_KEY_PREFIX`. A Valkey outage is reported as an error, not a cache miss.
- Literals are stripped from what the LLM sees (`LLM_SEND_RAW_QUERY` to opt out). The config generator is schema-only unless `CONFIG_GENERATOR_ALLOW_SAMPLE_DATA=true`.
- Backend: service-account password not sent in cleartext without TLS (`ALLOW_INSECURE_BACKEND_PASSWORD`); dial and startup timeouts (`BACKEND_DIAL_TIMEOUT`, `BACKEND_STARTUP_TIMEOUT`).
- Masking that cannot prove a query safe is logged as `masking_unverified` (`MASKING_UNSAFE_MODE=allow|refuse`).
- SQL `EXECUTE` is analysed as its prepared statement with the values substituted; in shunt mode SQL `PREPARE`d statements run on the node that holds them.
- Arrays bound to function arguments (`unnest($1)`) are analysed and keyed by element count, rounded up to a power of ten.
- Redshift with client privileges: `SELECT TOP` and syntax PostgreSQL cannot parse (e.g. `APPROXIMATE COUNT`) no longer deny EXPLAIN; unparsable queries are checked name by name. EXPLAIN is limited to a single statement.
- The PostgreSQL EXPLAIN tool discards its connection when its prepared statement cannot be removed.

### Added
- `PROXY_PROTOCOL_TRUSTED_CIDRS` (PROXY protocol v1/v2 behind an NLB), `METADATA_MAX_DATABASES`, `REPORTER_RETENTION_DAYS`, `PORTKEY_ALLOW_HTTP`, `PGPROXY_ENV_FILE`.

### Changed
- Settings parse strictly; startup fails on an invalid value, a missing `OIDC_AUDIENCE`, a non-https OIDC discovery URL (unless `OIDC_ALLOW_HTTP_DISCOVERY`) or JWT without TLS.
- `.env` is not loaded in production; `REDSHIFT_SSLMODE` defaults to `verify-full`.
- The approval cache starts cold once after upgrading (new key version and prefix): roll out in batches.

### Removed
- Unused `RedisRewriteCache`.

### CI
- golangci-lint 2.16.0 with the repo config (v2 format), govet `shadow` on; govulncheck v1.10.0 (v1.1.4 crashed on Go 1.27).

---

## [1.5.0] - 2026-06-10

### Security (Internal Pentest PGP-2026-06)

- **IPT-001+017** — Removed `analyze=true` from the `explain_query` agent tool. `EXPLAIN` now runs inside an aborted `BEGIN READ ONLY` transaction with a 5-second statement timeout, preventing pre-decision execution of attacker SQL via `EXPLAIN ANALYZE`.
- **IPT-002** — RDS IAM path now defaults to `sslmode=verify-full` instead of `require`. Add `PG_BACKEND_CA_PATH` to supply a custom CA bundle (e.g. AWS RDS CA).
- **IPT-003+008+011** — JWT `exp` claim is now mandatory; tokens without `exp` are rejected. Added ±60-second clock-skew leeway. Session cache lifetime capped at 5 minutes regardless of `exp` to bound IdP-side revocation latency.
- **IPT-005** — All external HTTP reads (OIDC discovery, JWKS, LLM gateway) now use `io.LimitReader` (1 MiB for OIDC/JWKS, 8 MiB for LLM) to prevent memory exhaustion via hostile upstream.
- **IPT-006** — `PG_BACKEND_URL` is now required; the `testuser:testpass` default is removed. Startup warnings emitted for each disabled security feature (OIDC, TLS, masking, insecure sslmode).
- **IPT-007** — `QueryFilter` now fails closed: any invalid regex pattern aborts startup instead of being silently skipped.
- **IPT-009** — JWT email/upn claims are sanitised (NUL and control bytes stripped, truncated to 62 bytes) before injection into `application_name` to prevent startup parameter injection.
- **IPT-010** — Startup warning emitted when `OIDC_AUTH=true` but `OIDC_ALLOWED_DATABASES` is unset.
- **IPT-012** — Per-IP token-bucket rate limiter on new connections. Default: 60/min per IP, burst 5. Configurable via `MAX_CONNS_PER_IP_PER_MIN` (0 = disabled).
- **IPT-013** — Default `maxMessageSize` lowered from 100 MiB to 4 MiB. Configurable via `MAX_MESSAGE_SIZE_MB`.
- **IPT-014** — Fixed `docker-compose.yml`: renamed `REAL_PG_URL`→`PG_BACKEND_URL` and `REPORTER_PG_URL`→`REPORTER_DB_URL`; bound all Postgres/Valkey ports to `127.0.0.1`.
- **IPT-015** — Dockerfile now uses explicit `COPY` paths (no `COPY . .`); `.dockerignore` expanded to exclude certs, keys, `.env*`, PDFs, test directories, and secrets.
- **IPT-016** — Reporter stores query fingerprint by default instead of raw SQL. Set `STORE_RAW_QUERY=true` to opt in to full query text storage.
- **IPT-018** — MD5 password authentication rejected by default; set `ALLOW_MD5_AUTH=true` to permit it.
- **IPT-019** — Masking parser failure now blocks the query (fail-closed) instead of forwarding the original unmasked query.
- **IPT-020** — `InsecureSkipVerify` comment in Valkey TLS config replaced with auditable `VALKEY_TLS_SKIP_VERIFY=true` env var (default `false`).

### Changed
- README config table updated: `PG_BACKEND_URL` marked required, `MASKING_ENABLED` default corrected to `false`, new security env vars documented.

---

## [1.4.2] - 2026-05-15

### Fixed
- **RDS IAM token expiry** — all three `*sql.DB` pools (backend, reporter, metrics) were opened with a one-shot IAM token baked into the DSN. Any new physical connection opened after the 15-minute token lifetime failed with `PAM authentication failed`. Fixed by adding `pgauth.OpenDB`, which uses `stdlib.OptionBeforeConnect` to regenerate the RDS IAM token on every new physical connection. `mustConnectDB`, `initReporter`, and `initMetricsReporter` all now use `pgauth.OpenDB`. Redshift IAM is unaffected — it uses 1-hour temporary credentials and a different auth flow.

---

## [1.4.1] - 2026-04-24

### Changed
- **Dependency updates** — bumped all direct and transitive dependencies to latest:
  - `jackc/pgx/v5` v5.5.4 → v5.9.2 (SCRAM-SHA-256-PLUS support, OAuth auth, PostgreSQL protocol 3.2, SQL injection fix GHSA-j88v-2chj-qfwx)
  - `golang.org/x/crypto` v0.45.0 → v0.50.0
  - `pganalyze/pg_query_go/v6` v6.1.0 → v6.2.2
  - `lib/pq` v1.10.9 → v1.12.3
  - `redis/go-redis/v9` v9.17.1 → v9.18.0
  - `golang-jwt/jwt/v5` v5.3.0 → v5.3.1
  - `alicebob/miniredis/v2` v2.35.0 → v2.37.0
  - AWS SDK v2 modules (`aws-sdk-go-v2`, `config`, `credentials`, `feature/rds/auth`, `service/bedrockruntime`, `service/redshift`, `service/sts`, `smithy-go`) all updated to latest patch/minor versions
- **Go toolchain** — upgraded to Go 1.26 (`go.mod`, Dockerfile, CI pipeline)

---

## [1.4.0] - 2026-04-14

### Changed
- **Portkey LLM gateway** — replaced direct AWS Bedrock calls with Portkey's HTTP gateway (`internal/agent/portkey.go`). `PortkeyClient` implements the existing `Converser` interface, so no agent logic changed.
  - `createHeaders()` sets `x-portkey-metadata: {"_user": "mcp-experiments"}` on every request alongside `x-portkey-api-key` and `x-portkey-virtual-key` (both optional).
  - Default gateway: `https://ai.portky.prd-plspla.asgard.capi/` (override with `PORTKEY_BASE_URL`).
  - Model ID continues to be read from `BEDROCK_MODEL_ID`; AWS Bedrock SDK is retained for IAM auth on RDS/Valkey.
  - New env vars: `PORTKEY_BASE_URL`, `PORTKEY_API_KEY`, `PORTKEY_VIRTUAL_KEY`.

### Fixed
- **TLS `user_canceled` no longer logged as an error** — TLS alert 90 (`user_canceled`) is the standard way clients signal an intentional TLS close. It is now treated identically to `io.EOF`: the connection close reason is logged as `"client closed connection"` (or `"server closed connection"`) rather than `"client read error: remote error: tls: user canceled"`. Applied to all four read paths across both proxy modes.

---

## [1.3.0] - 2026-04-07

### Added
- **TCP keepalives** on all client-facing and backend connections — idle time 2 min, probe interval 30 s, count 9 — prevents silent drops by NAT gateways and load balancers. Uses `net.ListenConfig` / `net.Dialer` with `net.KeepAliveConfig` (Go 1.23+). Fixes missing keepalive on SSL fallback path.
- **Metadata cache TTL refresh** — in-memory and Valkey metadata caches now self-renew: synchronous refresh when the full TTL has elapsed; background refresh when >80 % of TTL remains. Prevents the agent from querying against permanently stale schema data across long-lived proxy processes.

### Fixed
- Stale note in `CLAUDE.md` claiming `cmd/pgproxy/main.go` did not exist (it is fully implemented).

---

## [1.2.0] - 2026-03-28

### Added
- **Health check endpoints** (`/health`, `/ready`) on a configurable HTTP port (`HEALTH_CHECK_ADDR`, default `:8080`) for Kubernetes liveness and readiness probes. Readiness probe pings the backend database.
- **Structured audit logging** — all query decisions, authentication events, and masking operations emit structured `slog` fields. Reporter supports PostgreSQL (`query_issues` table), log, or disabled backends. Separate `query_metrics` table tracks per-query LLM, backend, and total latency.
- **Query performance metrics** — `LLMLatencyMs`, `BackendLatencyMs`, `TotalLatencyMs`, `QueryStatus` recorded per query via `MetricsReporter` interface.

---

## [1.1.0] - 2026-03-14

### Added
- **JWT / OIDC authentication** — validates client JWT tokens via OIDC discovery; supports Keycloak and Azure Entra ID (via `OIDC_ISSUER_OVERRIDE`). Extracts identity from `email`, `upn`, `preferred_username`, or `sub` claims. Role-based access control via `OIDC_ALLOWED_ROLES`. JWT user email injected into `application_name` for database-level audit trail.
- **RDS / Aurora IAM authentication** (`PG_IAM_AUTH=true`) — generates RDS auth tokens via AWS SDK with automatic 15-minute refresh. Supports cross-account STS role assumption.
- **ElastiCache / Valkey IAM authentication** (`VALKEY_IAM_AUTH=true`) — AWS SigV4 token generation with automatic refresh and cross-account role assumption.
- **Redshift IDP / browser-based authentication** — `AuthenticationReqIDP` (type 14) passed through unmodified via two-phase raw-byte proxying.
- **Client TLS enforcement** (`REQUIRE_CLIENT_TLS=true`) — rejects non-TLS client connections. Filters `SCRAM-SHA-256-PLUS` from advertised mechanisms when the proxy terminates TLS, and rewrites SASL channel-binding attributes accordingly.
- **Graceful shutdown** — SIGTERM / SIGINT caught; health server drained before proxy listener closes.

---

## [1.0.0] - 2026-02-20

### Added
- **Three proxy modes**: blocking (reject bad queries), non-blocking (log and pass through), shunt (route bad queries to a slow/penalty node).
- **AI query analysis** via Claude on AWS Bedrock — agentic loop with schema, index, stats, and EXPLAIN tools. 60-second timeout with fail-open design.
- **Query approval cache** (Valkey / Redis) — fingerprint-based with configurable TTL, prevents repeated LLM calls for identical query patterns.
- **AST-based data masking** — configurable rules (full, partial, email, hash) applied via `pg_query_go` rewriter. Auto-generation of masking config via AI schema analysis.
- **Multi-database metadata cache** — per-database PostgreSQL catalog cache (tables, indexes, stats, settings) stored in Valkey. Lazy-loaded on first connection, pre-warmed in background.
- **Issue reporter** — query decisions written to `query_issues` table in a dedicated PostgreSQL reporter database, or logged to stdout.
- **Query filter** — regex/prefix patterns that bypass LLM analysis entirely.
- **Connection limits and auth timeout** — max 1000 concurrent connections, 30-second auth phase timeout.
- **Redshift support** — separate agent implementation using Redshift system catalogs (`stv_*`, `svv_*`, `svl_*`).
- **Load testing tool** (`cmd/loadgen`) and Valkey IAM token utility (`cmd/valkey-token`).
- **Full BDD integration test suite** using godog / Cucumber with mock Bedrock service.
