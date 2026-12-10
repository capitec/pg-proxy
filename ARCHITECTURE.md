# PGProxy Architecture Documentation

## Overview

PGProxy is a PostgreSQL wire-protocol proxy with AI-powered query analysis capabilities. It implements a two-phase proxy design that intercepts PostgreSQL connections and queries, providing intelligent routing, data masking, and query optimization features.

## High-Level System Architecture

```mermaid
flowchart TB
    subgraph "Client Applications"
        App1[Application 1]
        App2[Application 2]
        App3[Application N]
    end

    subgraph "PGProxy Layer"
        Proxy[PGProxy<br/>Port 5432]

        subgraph "Authentication"
            JWT[JWT Validator]
            Keycloak[Keycloak Integration]
            AuthCache[Auth Cache]
        end

        subgraph "AI Analysis Engine"
            Claude[Claude AI<br/>via Portkey gateway]
            QueryAnalyzer[Query Analyzer]
            Cache[Redis/Valkey Cache]
        end

        subgraph "Data Processing"
            AST[AST Parser<br/>pg_query_go]
            Masking[Data Masking Engine]
            Fingerprint[Query Fingerprinting]
        end
    end

    subgraph "PostgreSQL Backends"
        FastDB[(Fast PostgreSQL<br/>Port 5433)]
        ShuntDB[(Shunt PostgreSQL<br/>Port 5434)]
        ReporterDB[(Reporter DB<br/>Port 5435)]
    end

    subgraph "Infrastructure"
        Docker[Docker Environment]
        Monitoring[Audit & Monitoring]
    end

    %% Connections
    App1 --> Proxy
    App2 --> Proxy
    App3 --> Proxy

    Proxy --> JWT
    JWT --> Keycloak
    JWT --> AuthCache

    Proxy --> QueryAnalyzer
    QueryAnalyzer --> Claude
    QueryAnalyzer --> Cache

    Proxy --> AST
    AST --> Masking
    Proxy --> Fingerprint

    Proxy --> FastDB
    Proxy --> ShuntDB
    Proxy --> ReporterDB

    Proxy --> Monitoring

    style Proxy fill:#e1f5fe
    style Claude fill:#fff3e0
    style FastDB fill:#e8f5e8
    style ShuntDB fill:#fff8e1
```

## Detailed Component Architecture

```mermaid
flowchart LR
    subgraph "PGProxy Internal Architecture"
        subgraph "Network Layer"
            Listener[TCP Listener<br/>Port 5432]
            ConnPool[Connection Limiter<br/>Max 1000 concurrent]
        end

        subgraph "Protocol Handler"
            WireProtocol[PostgreSQL Wire Protocol<br/>v3.0 Handler]
            MessageParser[Message Parser<br/>Startup/Query/Auth]
        end

        subgraph "Authentication Module"
            AuthHandler[Authentication Handler]
            JWTValidator[JWT Validator]
            StandardAuth[Standard PG Auth<br/>SCRAM/Cleartext<br/>MD5 only if ALLOW_MD5_AUTH]
        end

        subgraph "Query Processing Engine"
            QueryReceiver[Query Receiver]
            QueryRouter[Query Router]

            subgraph "Analysis Modes"
                BlockingMode[Blocking Mode<br/>Block inefficient queries]
                NonBlockingMode[Non-blocking Mode<br/>Log only]
                ShuntMode[Shunt Mode<br/>Route to different DBs]
            end

            subgraph "Data Protection"
                DataMasking[Data Masking<br/>AST-based rewriting]
                AuditLogger[Audit Logger<br/>Compliance tracking]
            end
        end

        subgraph "Backend Management"
            ConnManager[Connection Manager<br/>one backend connection per client]
            HealthChecker[Health Endpoints<br/>/health, /ready]
        end

        subgraph "External Integrations"
            AIClient[AI Client<br/>Portkey gateway/Claude]
            CacheClient[Cache Client<br/>Redis/Valkey]
            ConfigManager[Configuration Manager]
        end
    end

    %% Internal flow
    Listener --> ConnPool
    ConnPool --> WireProtocol
    WireProtocol --> MessageParser
    MessageParser --> AuthHandler
    AuthHandler --> JWTValidator
    AuthHandler --> StandardAuth

    MessageParser --> QueryReceiver
    QueryReceiver --> QueryRouter
    QueryRouter --> BlockingMode
    QueryRouter --> NonBlockingMode
    QueryRouter --> ShuntMode

    QueryRouter --> DataMasking
    QueryRouter --> AuditLogger

    QueryRouter --> ConnManager
    ConnManager --> HealthChecker

    QueryRouter --> AIClient
    QueryRouter --> CacheClient
    QueryRouter --> ConfigManager

    style WireProtocol fill:#e3f2fd
    style QueryRouter fill:#e8f5e8
    style DataMasking fill:#fff3e0
    style AIClient fill:#fce4ec
```

## Sequence Diagrams

### JWT Authentication Flow

```mermaid
sequenceDiagram
    participant Client
    participant PGProxy
    participant Keycloak
    participant PostgreSQL
    participant Cache

    Note over Client, PostgreSQL: JWT Authentication Flow

    Note over PGProxy, Keycloak: At startup, and on an unknown kid (at most once per 30s), fetch the discovery document and JWKS keys

    Client->>PGProxy: SSLRequest
    PGProxy-->>Client: S, then TLS handshake (without TLS the JWT is refused unless ALLOW_JWT_WITHOUT_TLS)
    Client->>PGProxy: StartupMessage (user, database, parameters)
    PGProxy-->>Client: AuthenticationCleartextPassword
    Client->>PGProxy: PasswordMessage (the JWT)

    PGProxy->>Cache: Check session cache (token hash)
    alt Cache Hit
        Cache-->>PGProxy: Cached claims (kept until token expiry, at most 5 minutes)
    else Cache Miss
        PGProxy->>PGProxy: Verify signature locally against cached JWKS (RS256/384/512)
        PGProxy->>PGProxy: Check iss, exp, nbf, iat, aud, typ, azp and OIDC_ALLOWED_ROLES
        PGProxy->>Cache: Store result
    end

    alt Valid JWT and database allowed by OIDC_ALLOWED_DATABASES
        PGProxy->>PostgreSQL: Startup as the PG_BACKEND_URL service account, client's database, application_name=jwt:user
        PostgreSQL-->>PGProxy: Authentication success
        opt OIDC_ROLE_CLAIM set
            PGProxy->>PostgreSQL: SET ROLE to the mapped role (must be in OIDC_ALLOWED_PG_ROLES)
        end
        PGProxy-->>Client: AuthenticationOK
        PGProxy-->>Client: ReadyForQuery
    else Invalid JWT or database not allowed
        PGProxy-->>Client: ErrorResponse (authentication failed)
        PGProxy->>PGProxy: Close connection
    end
```

With `OIDC_AUTH=true` every client must present a JWT; there is no fallback to
password authentication. With `OIDC_AUTH=false` the startup and authentication
exchange is relayed between client and backend (see the two-phase flow below).

### Shunt Mode Query Routing

```mermaid
sequenceDiagram
    participant Client
    participant PGProxy
    participant Claude_AI
    participant FastDB as Fast PostgreSQL (5433)
    participant ShuntDB as Shunt PostgreSQL (5434)
    participant Cache

    Note over Client, Cache: Shunt Mode Query Routing

    Client->>PGProxy: SQL Query
    PGProxy->>PGProxy: Parse and fingerprint query

    alt Write or transaction control (INSERT/UPDATE/DELETE, BEGIN, ...)
        PGProxy-->>Client: ErrorResponse P0001 (refused in shunt mode)
    end

    PGProxy->>Cache: Check query analysis cache
    alt Cache Hit
        Cache-->>PGProxy: Cached analysis (efficient/inefficient)
    else Cache Miss
        PGProxy->>Claude_AI: Analyze query efficiency
        Claude_AI-->>PGProxy: Analysis result + reasoning
        PGProxy->>Cache: Store analysis result
    end

    alt Query Marked as Efficient
        PGProxy->>FastDB: Execute query on fast database
        FastDB-->>PGProxy: Query results
        PGProxy-->>Client: Return results
        Note over PGProxy: Fast path - optimized performance
    else Query Marked as Inefficient
        PGProxy->>ShuntDB: Execute query on shunt database
        ShuntDB-->>PGProxy: Query results
        PGProxy-->>Client: Return results
        Note over PGProxy: Shunt path - protects fast database
    else Analysis Fails, ANALYSIS_FAILURE_MODE=open (default)
        Note over PGProxy: Fail-open - when in doubt, allow
        PGProxy->>FastDB: Execute query on fast database
        FastDB-->>PGProxy: Query results
        PGProxy-->>Client: Return results
    else Analysis Fails, ANALYSIS_FAILURE_MODE=closed
        PGProxy-->>Client: ErrorResponse (query refused)
    end

    Note over PGProxy, Cache: Audit trail logged for all decisions
```

### Data Masking Flow

```mermaid
sequenceDiagram
    participant Client
    participant PGProxy
    participant AST_Parser as pg_query_go AST Parser
    participant PostgreSQL
    participant ConfigStore as Data Masking Config

    Note over Client, ConfigStore: Data Masking Query Flow

    Client->>PGProxy: Original SQL Query
    PGProxy->>AST_Parser: Parse SQL into AST
    AST_Parser-->>PGProxy: Abstract Syntax Tree (a parse error refuses the query)
    PGProxy->>ConfigStore: Look up masking rules for the tables the AST references
    ConfigStore-->>PGProxy: Masking configuration for tables

    alt Query Contains Masked Tables
        PGProxy->>PGProxy: Analyze AST for SELECT columns
        PGProxy->>PGProxy: Apply masking rules to AST nodes

        Note over PGProxy: Examples (internal/masking/expressions.go), each inside CASE WHEN col IS NULL THEN NULL ELSE ... END:
        Note over PGProxy: full -> '***'
        Note over PGProxy: first_n_chars -> CONCAT(LEFT(col::TEXT, 3), '***')
        Note over PGProxy: last_n_chars -> CONCAT('***', RIGHT(col::TEXT, 4))
        Note over PGProxy: hash -> LEFT(MD5(col::TEXT), 8)

        PGProxy->>AST_Parser: Generate rewritten SQL from modified AST
        AST_Parser-->>PGProxy: Rewritten SQL with masking functions

        PGProxy->>PostgreSQL: Execute rewritten query
        PostgreSQL-->>PGProxy: Masked results
        PGProxy-->>Client: Return masked data

        Note over PGProxy: Debug-level log "query masked" (no user field)
    else Query Has No Masked Tables
        PGProxy->>PostgreSQL: Execute original query (passthrough)
        PostgreSQL-->>PGProxy: Unmodified results
        PGProxy-->>Client: Return original data
    end

    Note over PGProxy, ConfigStore: A query masking cannot prove safe is forwarded and logged (MASKING_UNSAFE_MODE=allow) or refused (refuse)
```

### Two-Phase Proxy Connection Flow

```mermaid
sequenceDiagram
    participant Client
    participant PGProxy
    participant PostgreSQL
    participant AuthCache as Authentication Cache

    Note over Client, AuthCache: Two-Phase Proxy Design

    rect rgb(240, 248, 255)
        Note over Client, PostgreSQL: Phase 1: Connection Startup & Authentication

        Client->>PGProxy: TCP Connection
        PGProxy->>PGProxy: Check connection limits (max 1000)

        Client->>PGProxy: StartupMessage (protocol 3.0)
        PGProxy->>PGProxy: Parse startup parameters
        Note over PGProxy: Extract: database, user, application_name

        alt JWT Authentication
            PGProxy->>AuthCache: Validate JWT token
            AuthCache-->>PGProxy: Authentication result
        else Standard PostgreSQL Auth
            PGProxy->>PostgreSQL: Forward StartupMessage
            PostgreSQL-->>PGProxy: Authentication method required
            Note over PostgreSQL: SCRAM-SHA-256 or cleartext (MD5 only with ALLOW_MD5_AUTH=true)

            PGProxy-->>Client: Forward auth challenge
            Client->>PGProxy: Authentication response
            PGProxy->>PostgreSQL: Forward auth response
            PostgreSQL-->>PGProxy: Authentication result
        end

        alt Authentication Success
            PostgreSQL-->>PGProxy: BackendKeyData + ParameterStatus
            PGProxy->>PGProxy: Store backend process ID and secret
            PGProxy-->>Client: AuthenticationOK
            PGProxy-->>Client: Forward ParameterStatus messages
            PGProxy-->>Client: ReadyForQuery (idle)

            Note over PGProxy: Connection established - enter Phase 2
        else Authentication Failed
            PGProxy-->>Client: ErrorResponse
            PGProxy->>PGProxy: Close connection and cleanup
        end
    end

    rect rgb(248, 255, 240)
        Note over Client, PostgreSQL: Phase 2: Query Interception & Processing

        loop Query Processing Loop
            Client->>PGProxy: Query message (Simple/Extended)

            opt Data Masking Enabled
                PGProxy->>PGProxy: Rewrite the query to mask sensitive columns (AST-based)
            end
            opt Analysis Enabled (all modes)
                PGProxy->>PGProxy: Analyze query efficiency with AI (cached)
            end
            Note over PGProxy: Then by mode. Blocking refuses a rejected query, non-blocking logs it, shunt routes it to the shunt node

            PGProxy->>PostgreSQL: Execute processed query
            PostgreSQL-->>PGProxy: Query results
            PGProxy-->>Client: Forward results
            PostgreSQL-->>PGProxy: ReadyForQuery
            PGProxy-->>Client: Forward ReadyForQuery
        end
    end

    Note over PGProxy: Audit trail maintained throughout both phases
```

## Key Architecture Principles

### Fail-Open Design Philosophy
By default an analysis failure or timeout lets the query through, for business continuity. This is configurable, and does not apply to masking:
- `ANALYSIS_FAILURE_MODE=closed` refuses a query whose analysis failed.
- Masking fails closed: a query masking cannot parse is always refused. `MASKING_UNSAFE_MODE` decides whether a query masking cannot prove safe is forwarded (`allow`, default) or refused (`refuse`).

### Two-Phase Proxy Design
1. **Phase 1: Connection Startup & Authentication**
   - Handle TCP connection establishment
   - Process PostgreSQL protocol handshake
   - Manage authentication (JWT or standard PostgreSQL methods)
   - Establish backend database connections

2. **Phase 2: Query Interception & Processing**
   - Intercept and analyze SQL queries
   - Apply routing decisions (shunt mode)
   - Perform data masking when required
   - Forward processed queries to appropriate backends
   - Return results to clients with full audit trail

### Operational Modes

1. **Blocking Mode**: Analyzes queries with AI and blocks inefficient ones
2. **Non-blocking Mode**: Analyzes queries but only logs results, doesn't block
3. **Shunt Mode**: Routes queries to different databases based on efficiency analysis

### Security & Compliance Features

- **JWT/OIDC Authentication**: Keycloak/EntraID tokens verified locally against JWKS, with a short session cache
- **Data Masking**: AST-based SQL rewriting for sensitive data protection
- **Audit Trail**: `application_name=jwt:<user>` on backend sessions, and the `query_issues`/`query_metrics` reporter tables
- **Connection Limits**: DoS protection with configurable connection limits

### Performance Optimizations

- **Query Fingerprinting**: Query identification for logs and reporting
- **AI Result Caching**: Redis/Valkey caching for AI analysis results, keyed per database by `approvalCacheKey`
- **Metadata Caching**: Per-database catalog metadata cached in Valkey for the analysis tools

There is no backend connection pooling or load balancing: each client connection gets its own backend connection (and, in shunt mode, its own shunt-node connection).

## Technology Stack

- **Language**: Go 1.26+ (`go.mod`; toolchain 1.27.5)
- **SQL Parsing**: pg_query_go (libpg_query wrapper)
- **AI Integration**: Claude through the Portkey AI gateway
- **Authentication**: JWT/OIDC with Keycloak
- **Caching**: Redis/Valkey
- **Testing**: BDD integration tests with godog
- **Infrastructure**: Docker Compose for development

## Configuration

Key configuration areas:
- Database connection strings and credentials
- AI service endpoints and authentication
- Data masking rules and table configurations
- Authentication provider settings
- Operational mode selection
- Logging and audit configurations

## Development Workflow

- **Build**: `make build`
- **Testing**: `make test` (unit + BDD integration tests)
- **Infrastructure**: `make infra-up/down` (Docker services)
- **Coverage**: `make coverage` (combined test coverage)

## Critical Architecture Notes

1. **Multi-Database Setup**: The system is designed to work with multiple PostgreSQL backends for different purposes (fast queries, inefficient queries, reporting).

2. **Agentic AI System**: The AI integration includes tool-based database analysis capabilities for sophisticated query optimization.

3. **Wire Protocol Compliance**: PostgreSQL wire protocol v3.0 (simple and extended query), compatible with standard PostgreSQL clients. Not everything is passed through: `FunctionCall` messages are refused in JWT mode and whenever masking is on, and JWT sessions have further restrictions (see README "Per-User Roles").