# Multi-Protocol Design: One Guardian, Two Wires (PostgreSQL + SQL Server)

Status: PROPOSAL. Written against capitec/pg-proxy @ 25b5e64.

## 1. The goal, stated precisely

Per the zero-trust framing (see the PGProxy launch post): the proxy is an
**exchange that mediates between identities and data**, and it is a control
only when it is the **only permitted route** to the operational database.
Most estates run PostgreSQL/Aurora/Redshift *and* SQL Server side by side.
Therefore the goal is:

> The same guardian binary, fronting either PostgreSQL or SQL Server,
> with identical identity, governance, masking, and audit semantics,
> selected by configuration.

The protocol is a door. The exchange behind the doors is written once.

## 2. Non-goals

- **No dialect translation.** A SQL Server client talks T-SQL to a real SQL
  Server. We never convert T-SQL to Postgres SQL (that is Babelfish's job, and
  the reason Babelfish is not our starting point: it is a server-side Postgres
  extension for *leaving* SQL Server, not a proxy for guarding it).
- No NTLM/Kerberos termination in v1 (see auth, section 6).
- No result-set rewriting. Masking remains query rewriting, on both wires.

## 3. What must change in the current code

Today `internal/proxy` owns both the Postgres wire protocol AND the decision
pipeline (fingerprint, cache lookup, analyze, mode decision, mask, forward).
`DATABASE_TYPE: postgresql | redshift` conflates two axes that must split:

- **wire**: how bytes frame messages (pgwire vs TDS)
- **dialect**: how SQL is parsed, judged, and error-formatted
  (postgres | redshift | tsql)

Aurora/Redshift proved the dialect axis works. TDS forces the wire axis.

## 4. Target architecture

```
cmd/proxy/                  one binary; config picks frontend(s)
internal/wire/
  wire.go                   the Frontend contract (below)
  postgres/                 moved from internal/proxy, behavior-identical
  tds/                      new
internal/pipeline/          extracted decision core, protocol-neutral
internal/dialect/           registry: parser, persona, tools, error mapper
internal/agent/             + tsql persona and tool set
internal/masking/           parser becomes pluggable (libpg_query | ScriptDom)
internal/{cache,reporter,config,auth,metadata}   unchanged
```

### The Frontend contract

Small on purpose. Everything above it is written once.

```go
// A Frontend owns one client connection end-to-end.
type Frontend interface {
    // Handshake runs the protocol's startup/auth phase.
    // It returns the authenticated Identity (from JWT/FedAuth/etc)
    // and a connected Backend for the session.
    Handshake(ctx context.Context) (Identity, Backend, error)

    // Next blocks until the client sends an interceptable statement.
    // Non-statement traffic is forwarded transparently inside Next.
    Next(ctx context.Context) (Statement, error)

    // Deliver applies a verdict in protocol-native form:
    // forward (possibly rewritten), or reject with reason/detail/fix.
    Deliver(ctx context.Context, s Statement, v Verdict) error
}

type Statement struct {
    SQL        string
    Kind       StatementKind // batch | prepared | exec-prepared
    Params     []Param       // TDS RPC / pgwire Bind: already separated
    Fingerprint string       // computed by pipeline, cached here
}
```

### The pipeline (extracted, unchanged in behavior)

fingerprint → skip-list → cache → (agent | fail-open) → mode decision
(block / shunt / observe) → mask rewrite → forward → report.

Invariant during extraction: **the existing BDD suite stays green with zero
scenario edits.** The Postgres frontend after refactor must be
bit-for-bit compatible on the wire.

### The dialect registry

```go
type Dialect struct {
    Name        string              // postgres | redshift | tsql
    Parser      SQLParser           // parse/deparse for masking + write detect
    Persona     AgentPersona        // system prompt
    Tools       []AgentTool         // explain/stats per engine
    ErrorMapper func(Verdict) WireError // hint placement differs per wire
}
```

## 5. TDS frontend: the actual work

TDS (MS-TDS, public spec) maps cleanly onto the existing two-phase design:

1. **Framing**: 8-byte packet headers (type, status incl. EOM bit, length,
   SPID). A token-stream parser is needed only for the message types we touch.
2. **PRELOGIN**: the one genuinely weird part. TLS is negotiated *inside*
   TDS packets: the TLS handshake records are encapsulated in PRELOGIN-phase
   packets, after which the stream switches to normal TLS framing. The proxy
   must terminate client TLS and originate backend TLS (it already rewrites
   auth, so it is a TLS MITM by design, same as the pgwire path with
   REQUIRE_BACKEND_TLS). This is the SCRAM-war-story equivalent; budget for it.
3. **LOGIN7 + auth** (section 6).
4. **Query phase**: intercept exactly three client packet types:
   - `SQLBatch` (type 0x01): ad-hoc T-SQL. The pgwire Query analog.
   - `RPC` (0x03): parameterized calls (`sp_executesql`, prepared handles
     `sp_prepare`/`sp_execute`). The Parse/Bind analog. **Parameters arrive
     separated from SQL text** — see 8a for why this is a gift.
   - `TransactionManager` (0x0E): BEGIN/COMMIT/ROLLBACK arrive as their own
     packet type — cleaner than pgwire, where we string-match. Shunt mode's
     "writes and transactions blocked" gets *more* rigorous on TDS.
   Everything else (attention, bulk load in v1) passes through or is refused
   by policy (bulk load = write; blocked in shunt, analyzable later).
5. **Server→client**: pass through unchanged except when injecting a rejection.

### Backend leg
`microsoft/go-mssqldb` provides client-side TDS. Where its abstraction is too
high for raw relay, vendor the packet layer (MIT) rather than reimplement.

## 6. Identity on TDS: better than the password hack

The pgwire door smuggles the JWT through the password field. TDS is nicer:
**FEDAUTH** (MS-TDS feature ext) carries an OAuth2/Entra access token natively
— every modern SQL Server client (`sqlcmd -G`, JDBC/ODBC `Authentication=
ActiveDirectory*`, SSMS) already knows how to send a token. So on the SQL
Server door, the zero-trust identity story is *native protocol*, not a trick:

- v1 auth modes: (a) SQL auth passthrough; (b) JWT-in-password (parity with
  pgwire, works everywhere); (c) **FEDAUTH token validation** against the same
  OIDC config (Entra) — proxy validates, then authenticates to the backend
  with the service credential, exactly the pgwire pattern.
- Attribution: pgwire injects `application_name = jwt:<email>`. TDS equivalents:
  LOGIN7 `AppName`/`HostName` rewrite (visible in `sys.dm_exec_sessions
  .program_name`) — same DBA-visible audit trail.
- NTLM/Kerberos (integrated auth) termination is explicitly out of scope for
  v1; OIDC/Entra is the strategic direction, and FEDAUTH covers it natively.

## 7. Agent dialect: tsql

- Persona: a career SQL Server engine specialist (pick the character later;
  the Tom Lane trick, applied to the SQL Server world).
- Tools (DMV-backed, read-only, same fail-open rules):
  - `get_schema`: sys.tables/columns/types
  - `get_indexes`: sys.indexes + sys.dm_db_index_usage_stats
  - `get_table_stats`: sys.dm_db_partition_stats (rowcounts, sizes)
  - `get_query_stats`: sys.dm_exec_query_stats top offenders
  - `explain_query`: `SET SHOWPLAN_XML ON` on a **dedicated session**
    (SHOWPLAN is session-sticky and must wrap the statement; keep a pooled
    analysis connection, never the client's)
- Reject criteria tuned per engine (missing join predicates, scans on large
  rowcounts, implicit conversions killing sargability, SELECT * on wide
  tables, missing TOP/WHERE on huge estimates).
- Bedrock/Converse, temperature 0, MaxTokens, caching: unchanged.

## 8. Masking on T-SQL

- **Parser**: Microsoft **ScriptDom** — their production T-SQL parser,
  open source, parse + script-generate (the libpg_query/Deparse analog).
  It is .NET: run as a **sidecar** (small HTTP/JSON service, containerized,
  stateless) behind the existing `QueryMasker` interface. Contract:
  `POST /rewrite {sql, maskingMetadata} -> {sql', maskedColumns, unknownTables}`.
  The Go proxy keeps the cache, config, and behavior policy; the sidecar only
  parses and rewrites. Fail-open on sidecar unavailability, same as LLM path.
- **Mask expressions** in T-SQL: CONCAT/LEFT/RIGHT/STUFF for partial;
  email/phone via STRING_SPLIT-free scalar expressions; hash mask via
  `CONVERT(varchar(16), HASHBYTES('SHA2_256', CONCAT(@key, col)), 2)` —
  which also delivers the blog's roadmap item (keyed HMAC-style hashing,
  retiring MD5-truncation) — implement on the Postgres side simultaneously
  (pgcrypto hmac) so both dialects land the upgrade together.
- Sensitivity lineage (CTEs, SELECT *, aggregates-not-sensitive, UNION
  any-branch) re-implemented over ScriptDom's AST; port the rule table and
  the test corpus, not the code.

### 8a. The blog's #1 roadmap item, largely free on TDS
"Normalize literals before sending query text to Bedrock." On the RPC path,
parameters are *already separated* — the SQL text contains `@p1`, values ride
in typed fields the proxy never needs to forward to the agent. For SQLBatch
(and pgwire simple queries), add a literal-stripping pass (both parsers can do
this precisely; today's regex fingerprint normalizer is the fallback) so the
agent sees shapes, not values. This lands as part of milestone 1 since it
lives in the shared pipeline and improves the Postgres product immediately.

## 9. Error delivery per wire

- pgwire: ErrorResponse, fix in **Hint** (unchanged).
- TDS: ERROR token — number (pick a stable custom number, e.g. 50999),
  severity 16, state, message = reason + newline + `Fix: <sql>`; sqlcmd,
  SSMS, and drivers all render message text. Same content, native envelope.

## 10. Configuration

```
LISTENERS: pg://:5432/postgres, tds://:1433/tsql   # protocol + port + dialect
# DATABASE_TYPE deprecated -> split:
WIRE_PROTOCOL: postgres | tds        (per listener)
SQL_DIALECT:  postgres | redshift | tsql
REAL_DB_URL / SHUNT_DB_URL           (sqlserver:// URLs for tds)
```
One process may run both listeners (dev convenience); production runs one
guardian per backend, per the only-permitted-route rule.

## 11. Testing strategy

- **Invariant**: existing Postgres BDD suite green, unmodified, at every
  milestone. This is the contract that the refactor changed nothing.
- TDS integration: SQL Server 2022 container (`mcr.microsoft.com/mssql/server`;
  on Apple Silicon runs under Rosetta emulation in Rancher — slow but fine for
  CI-of-one; azure-sql-edge is the arm64 fallback with reduced surface).
- BDD scenarios mirrored per frontend from one scenario source where possible
  (godog step defs parameterized by client: pgx vs go-mssqldb).
- Golden sets for the tsql agent (must-reject / must-accept + hint-repairs-it,
  per the eval philosophy).
- Mutation testing continues to gate the masking rule table.

## 12. Milestones (each independently shippable)

1. **Pipeline extraction + literal normalization** — pure refactor plus the
   blog's top roadmap item. Risk lives here; BDD is the net. No new features.
2. **TDS passthrough** — sqlcmd → proxy → SQL Server container, raw relay,
   TLS-in-PRELOGIN handled. (The "pgadmin working" commit of this project.)
3. **TDS interception + blocking** — SQLBatch/RPC into the shared pipeline,
   tsql persona + DMV tools, ERROR-token delivery. Shunt + observe come almost
   free (routing logic is pipeline-side; TM packets make write-blocking exact).
4. **T-SQL masking** — ScriptDom sidecar + HMAC mask type on both dialects.
5. **FEDAUTH** — native Entra token auth on the TDS door.

## 13. Risks, honestly

- **PRELOGIN TLS encapsulation** is fiddly; mitigate by writing it against
  captured packet traces from real clients (sqlcmd, JDBC, SSMS) first.
- **go-mssqldb abstraction fit** unknown until milestone 2; fallback is
  vendoring its packet layer.
- **ScriptDom sidecar** adds an operational component; contained by strict
  fail-open and statelessness.
- **SHOWPLAN needs its own session** — a pooled analysis connection is new
  machinery; without it the agent's best tool is missing.
- **Naming**: pg-proxy fronting SQL Server reads oddly. Defer; a module
  rename is cheap once the frontend proves out.
```
