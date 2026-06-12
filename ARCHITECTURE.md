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
            Claude[Claude AI<br/>AWS Bedrock]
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
            ConnPool[Connection Pool<br/>Max 1000 concurrent]
        end

        subgraph "Protocol Handler"
            WireProtocol[PostgreSQL Wire Protocol<br/>v3.0 Handler]
            MessageParser[Message Parser<br/>Startup/Query/Auth]
        end

        subgraph "Authentication Module"
            AuthHandler[Authentication Handler]
            JWTValidator[JWT Validator]
            StandardAuth[Standard PG Auth<br/>SCRAM/MD5/Cleartext]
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
            ConnManager[Connection Manager]
            LoadBalancer[Load Balancer]
            HealthChecker[Health Checker]
        end

        subgraph "External Integrations"
            AIClient[AI Client<br/>AWS Bedrock/Claude]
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
    ConnManager --> LoadBalancer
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

    Client->>PGProxy: Connection Request (startup message)
    PGProxy->>PGProxy: Parse startup parameters

    alt JWT Token Present
        PGProxy->>Cache: Check cached token validation
        alt Cache Hit
            Cache-->>PGProxy: Cached validation result
        else Cache Miss
            PGProxy->>Keycloak: Validate JWT token
            Keycloak-->>PGProxy: Token validation response
            PGProxy->>Cache: Store validation result
        end

        alt Valid JWT
            PGProxy->>PostgreSQL: Connect with validated credentials
            PostgreSQL-->>PGProxy: Authentication success
            PGProxy-->>Client: AuthenticationOK
            PGProxy-->>Client: ReadyForQuery
        else Invalid JWT
            PGProxy-->>Client: AuthenticationFailed
            PGProxy->>PGProxy: Close connection
        end
    else No JWT Token
        PGProxy->>PGProxy: Fall back to standard auth
        PGProxy->>PostgreSQL: Forward auth request
        PostgreSQL-->>PGProxy: Auth challenge (SCRAM/MD5)
        PGProxy-->>Client: Forward auth challenge
        Client->>PGProxy: Auth response
        PGProxy->>PostgreSQL: Forward auth response
        PostgreSQL-->>PGProxy: Auth result
        PGProxy-->>Client: Forward auth result
    end
```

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
    else Analysis Fails (Fail-Open)
        Note over PGProxy: Safety mechanism - when in doubt, allow
        PGProxy->>FastDB: Execute query on fast database
        FastDB-->>PGProxy: Query results
        PGProxy-->>Client: Return results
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
    PGProxy->>ConfigStore: Check table masking rules
    ConfigStore-->>PGProxy: Masking configuration for tables

    alt Query Contains Masked Tables
        PGProxy->>AST_Parser: Parse SQL into AST
        AST_Parser-->>PGProxy: Abstract Syntax Tree

        PGProxy->>PGProxy: Analyze AST for SELECT columns
        PGProxy->>PGProxy: Apply masking rules to AST nodes

        Note over PGProxy: Examples of masking transformations:
        Note over PGProxy: email -> CONCAT(LEFT(email, 3), '***')
        Note over PGProxy: ssn -> 'XXX-XX-' || RIGHT(ssn, 4)
        Note over PGProxy: credit_card -> REGEXP_REPLACE(card, '.(?=.{4})', '*', 'g')

        PGProxy->>AST_Parser: Generate rewritten SQL from modified AST
        AST_Parser-->>PGProxy: Rewritten SQL with masking functions

        PGProxy->>PostgreSQL: Execute rewritten query
        PostgreSQL-->>PGProxy: Masked results
        PGProxy-->>Client: Return masked data

        Note over PGProxy: Audit log: Original query + rewritten query + user
    else Query Has No Masked Tables
        PGProxy->>PostgreSQL: Execute original query (passthrough)
        PostgreSQL-->>PGProxy: Unmodified results
        PGProxy-->>Client: Return original data
    end

    Note over PGProxy, ConfigStore: All masking operations logged for compliance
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
            Note over PostgreSQL: SCRAM-SHA-256, MD5, or cleartext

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

            alt Shunt Mode Active
                PGProxy->>PGProxy: Analyze query for routing decision
                Note over PGProxy: Route to fast or shunt database
            else Data Masking Active
                PGProxy->>PGProxy: Check if query needs masking
                Note over PGProxy: AST-based query rewriting
            else Blocking Mode Active
                PGProxy->>PGProxy: Analyze query efficiency with AI
                Note over PGProxy: Block inefficient queries
            end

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
PGProxy implements a fail-open design where system failures default to allowing operations rather than blocking them. This ensures business continuity while maintaining enhanced features when available.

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

- **JWT/OIDC Authentication**: Keycloak integration with token caching
- **Data Masking**: AST-based SQL rewriting for sensitive data protection
- **Audit Trail**: Comprehensive logging for compliance requirements
- **Connection Limits**: DoS protection with configurable connection limits

### Performance Optimizations

- **Query Fingerprinting**: Efficient query identification and caching
- **AI Result Caching**: Redis/Valkey caching for AI analysis results
- **Connection Pooling**: Efficient backend connection management
- **Load Balancing**: Intelligent routing across multiple database backends

## Technology Stack

- **Language**: Go 1.21+
- **SQL Parsing**: pg_query_go (libpg_query wrapper)
- **AI Integration**: AWS Bedrock with Claude AI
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

- **Build**: `make build` (Note: requires cmd/pgproxy/main.go)
- **Testing**: `make test` (unit + BDD integration tests)
- **Infrastructure**: `make infra-up/down` (Docker services)
- **Coverage**: `make coverage` (combined test coverage)

## Critical Architecture Notes

1. **Missing Main Entry Point**: The build process references `./cmd/pgproxy/main.go` which doesn't exist in the current codebase.

2. **Multi-Database Setup**: The system is designed to work with multiple PostgreSQL backends for different purposes (fast queries, inefficient queries, reporting).

3. **Agentic AI System**: The AI integration includes tool-based database analysis capabilities for sophisticated query optimization.

4. **Wire Protocol Compliance**: Full PostgreSQL wire protocol v3.0 implementation ensuring compatibility with existing PostgreSQL clients and tools.