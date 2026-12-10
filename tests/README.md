# PGProxy BDD Tests

This directory contains Behavior-Driven Development (BDD) tests using Godog (Cucumber for Go).

## Running Tests

```bash
# Run every scenario. With no GODOG_TAGS this INCLUDES @real-bedrock
# (live LLM), which needs PORTKEY_* settings and costs money
INTEGRATION_TESTS=true go test ./tests/... -v

# Run tests with specific tags
INTEGRATION_TESTS=true GODOG_TAGS="@blocking" go test ./tests/... -v
INTEGRATION_TESTS=true GODOG_TAGS="@masking" go test ./tests/... -v

# Everything except live-LLM scenarios (no credentials needed; what `make test-bdd` runs)
INTEGRATION_TESTS=true GODOG_TAGS="~@real-bedrock" go test ./tests/... -v

# Run live-LLM tests (requires PORTKEY_BASE_URL, PORTKEY_API_KEY, PORTKEY_MODEL_ID)
INTEGRATION_TESTS=true GODOG_TAGS="@real-bedrock" go test ./tests/... -v
```

## Test Infrastructure Matrix

Each test scenario requires specific infrastructure components. The test framework automatically configures the proxy based on the scenario type.

| Feature File | Tag(s) | Fast DB | Shunt DB | Reporter DB | Valkey | Live LLM |
|--------------|--------|---------|----------|-------------|--------|---------|
| `blocking.feature` | `@blocking` | Yes | No | No | No | No |
| `non_blocking.feature` | `@non-blocking` | Yes | No | No | No | No |
| `shunt.feature` | `@shunt` | Yes | Yes | No | No | No |
| `masking.feature` | `@masking` | Yes | No | No | No | No |
| `masking_llm.feature` | `@masking-llm` | Yes | No | No | No | Yes |
| `real_bedrock.feature` | `@real-bedrock` | Yes | No | Yes | No | Yes |
| `cache_hits.feature` | `@cache` | Yes | No | Yes | Yes | Yes |
| `generator.feature` | `@config-generator` | Yes | No | No | No | Yes |
| `config.feature` | `@config` | Yes | No | No | No | No |
| `security.feature` | `@security` | Yes | Yes | No | No | No |

`cache_hits.feature`, `masking_llm.feature` and `generator.feature` are also tagged
`@real-bedrock`, so `GODOG_TAGS="~@real-bedrock"` (and `make test`) skips them.

## Infrastructure Components

### Databases (Docker)

| Container | Port | Purpose |
|-----------|------|---------|
| pgproxy-fast | 5433 | Primary/fast database node |
| pgproxy-shunt | 5434 | Shunt database node (for shunt mode) |
| pgproxy-reporter | 5435 | Reporter database (stores query_issues) |
| valkey | 6379 | Redis-compatible cache (Valkey) |

### Starting Infrastructure

```bash
# Start all containers
docker compose up -d

# Verify containers are running
docker ps | grep pgproxy

# Reporter DB migrations run automatically when the proxy starts with
# REPORTER_TYPE=postgres; no manual step is needed.
```

## Test Configuration

The test framework uses feature flags to configure each proxy instance:

| Flag | Environment Variables Set |
|------|--------------------------|
| `useLiveLLM` | `ANALYSIS_ENABLED=true` (otherwise scenarios run with `ANALYSIS_ENABLED=false`) |
| `useReporter` | `REPORTER_TYPE=postgres`, `REPORTER_DB_URL=...` |
| `useCaching` | `VALKEY_URL=redis://:pgproxy-dev@localhost:6379` (or `TEST_VALKEY_URL`) |

### Proxy Mode Setup Functions

| Step Definition | Live LLM | Reporter | Caching |
|-----------------|---------|----------|---------|
| `the proxy is running in "X" mode` | No | No | No |
| `the proxy is running in "X" mode with masking enabled` | No | No | No |
| `the proxy is running in "X" mode with masking and LLM inference` | Yes | No | No |
| `the proxy is running in "X" mode with live LLM` | Yes | Yes | No |
| `the proxy is running in "X" mode with live LLM and caching` | Yes | Yes | Yes |

## Tags Reference

| Tag | Description |
|-----|-------------|
| `@real-bedrock` | Live LLM via Portkey (`PORTKEY_*` settings; name kept for history) |
| `@blocking` | Tests blocking proxy mode |
| `@non-blocking` | Tests non-blocking proxy mode |
| `@shunt` | Tests shunt proxy mode |
| `@masking` | Tests static masking configuration |
| `@masking-llm` | Tests LLM-based masking inference |
| `@cache` | Tests Valkey caching behavior |
| `@config-generator` | Tests masking config generation |
| `@security` | Security regression scenarios |
| `@approved` | Scenarios where query should be approved |
| `@rejected` | Scenarios where query should be rejected |

## Coverage Collection

To collect coverage from BDD tests:

```bash
mkdir -p coverage/bdd
GOCOVERDIR=coverage/bdd INTEGRATION_TESTS=true go test ./tests/... -v
go tool covdata textfmt -i=coverage/bdd -o=coverage/bdd.out
go tool cover -func=coverage/bdd.out
```
