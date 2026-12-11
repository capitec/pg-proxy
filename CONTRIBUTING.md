# Contributing

We value and encourage community contributions. To get started, please follow these guidelines:

1. [Code of Conduct](#1-code-of-conduct)
2. [Issues](#2-issues)
3. [Vulnerabilities](#3-vulnerabilities)
4. [Development](#4-development)
5. [Pull Requests](#5-pull-requests)

## 1. Code of Conduct

Please read and follow our [Code of Conduct](CODE_OF_CONDUCT.md).

## 2. Issues

Engagement starts with an Issue where conversations and debates can occur around [bugs](#bugs) and [feature requests](#feature-requests):

- ✅ **Do** search for a similar or existing Issue prior to submitting a new one.
- ❌ **Do not** use Issues for personal support. Use [Discussions](https://github.com/capitec/pg-proxy/discussions) or [StackOverflow](https://stackoverflow.com/) instead.
- ❌ **Do not** side-track or derail Issue threads. Stick to the topic, please.
- ❌ **Do not** post comments using just "+1", "++" or "👍". Use [Reactions](https://github.blog/2016-03-10-add-reactions-to-pull-requests-issues-and-comments/) instead.

<h3 id="bugs">👾 Bugs</h3>

A bug is an error, flaw, or fault associated with *any part* of the project:

- ✅ **Do** search for a similar or existing Issue prior to submitting a new one.
- ✅ **Do** describe the bug concisely. **Avoid** adding extraneous code, logs, or screenshots.
- ✅ **Do** attach a minimal test or example to demonstrate the bug.

<h3 id="feature-requests">💡 Feature Requests</h3>

A feature request is an improvement or new capability associated with *any part* of the project:

- ✅ **Do** search for a similar or existing Issue prior to submitting a new one.
- ✅ **Do** provide sufficient motivation and use case(s) for the feature.
- ❌ **Do not** submit multiple unrelated requests within one request.

> **TIP:** Engage as much as possible within an Issue before proceeding with contributions.

## 3. Vulnerabilities

A vulnerability is a security-related risk associated with *any part* of the project or its dependencies:

- ✅ **Do** refer to our [Security Policy](https://github.com/capitec/pg-proxy/security/policy) for more information.
- ✅ **Do** report vulnerabilities via this [link](https://github.com/capitec/pg-proxy/security/advisories/new).
- ❌ **Do not** report any Issues or mention vulnerabilities in public Discussions for discretionary purposes.

## 4. Development

<h3 id="branches">🌱 Branches</h3>

- `main` - Stable branch for releases. Pull Requests target `main`.
- Work on a topic branch (`fix/...`, `feat/...`) created from `main`.

<h3 id="dependencies">🔒 Dependencies</h3>

* Go, at the version in `go.mod` (`go 1.26.0`, toolchain `go1.27.5`; CI uses 1.27.5).
* A C compiler: `pg_query_go` uses cgo, and so does `go test -race`.
* Docker with Compose, for the PostgreSQL and Valkey containers the BDD tests use.
* [golangci-lint](https://golangci-lint.run/) 2.16.0 (the version CI pins).

<h3 id="project-setup">📦 Project Setup</h3>

1. [Fork](https://github.com/capitec/pg-proxy/fork) the repository and create a branch from `main`.
2. `cp .env.example .env` and adjust it if you want to run the proxy locally.
3. `make build` builds `pgproxy`, `loadgen` and `valkey-token`.
4. `make test` starts the test containers and runs the unit and BDD tests.

<h3 id="directory-structure">📂 Directory Structure</h3>

* `cmd/pgproxy` - The proxy binary.
* `cmd/loadgen`, `cmd/valkey-token` - Load generator and ElastiCache IAM token tool.
* `internal/proxy` - Wire protocol handling, query interception and the three modes.
* `internal/agent` - The AI analysis agent and its tools (LLM via the Portkey gateway).
* `internal/auth` - JWT/OIDC verification.
* `internal/masking` - AST-based data masking.
* `internal/cache`, `internal/metadata` - Approval and catalog caches (Valkey or in memory).
* `internal/reporter` - `query_issues` and `query_metrics` reporting.
* `internal/config` - Environment variable parsing and validation.
* `migrations` - Reporter database migrations (applied automatically).
* `tests` - godog (Cucumber) BDD tests: `features/`, `steps/`, `support/`.
* `docs` - Design and operations documents.

<h3 id="code-quality">🔍 Code Quality</h3>

- ✅ **Do** format with `gofmt`/`goimports` (enforced by golangci-lint).
- ✅ **Do** run `golangci-lint run` with the repo's `.golangci.yml`. Fix findings, or suppress one at the line with `//nolint:<linter> // reason`; do not disable linters.
- ✅ **Do** run `go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...` after changing dependencies.
- ✅ **Do** update the docs and `.env.example` when you add or change a setting, and add a line under `[Unreleased]` in `CHANGELOG.md`.

<h3 id="testing">🧪 Testing</h3>

- `make test-unit` - unit tests with `-race` (no containers needed).
- `make test-bdd` - BDD tests, excluding `@real-bedrock` (starts the containers).
- `make test` - both of the above.
- `make test-all` - also the live-LLM `@real-bedrock` scenarios (needs `PORTKEY_*` settings; costs money).
- Some agent tests also run against PostgreSQL when `PGPROXY_TEST_PG_URL` is set, e.g. `postgres://testuser:testpass@127.0.0.1:5433/testdb?sslmode=disable`.

- ✅ **Do** add a unit test, and a BDD scenario for behaviour visible on the wire.
- ✅ **Do** ensure all tests and the linter pass before submitting a Pull Request.

## 5. Pull Requests

- ✅ **Do** ensure your branch is up to date with `main` and has no conflicts.
- ✅ **Do** make sure CI passes: lint, unit tests, govulncheck, integration tests and builds.
- ✅ **Do** provide a clear description of the changes and the purpose of the Pull Request.

> **TIP:** Make sure to review the existing codebase and follow the conventions used throughout the project.

---

Thank you for contributing! We appreciate your efforts to improve the project.
