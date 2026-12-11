# Data Masking Design

This document describes the design of the data masking feature in pgproxy, which rewrites SELECT queries to mask sensitive data before results are returned to clients.

## Overview

The masking system uses a hybrid approach:
- **Deterministic masking** for tables defined in configuration (fast, no LLM)
- **LLM inference** for unknown tables or complex queries (slower, AI-powered)

## Configuration

Users define sensitive columns in a YAML configuration file. The key rule is:

> **If you list a table in config, you must list ALL sensitive columns. Columns not listed are assumed NOT sensitive.**

### Configuration Format

```yaml
# masking_config.yaml

tables:
  - schema: public
    name: users
    columns:
      - name: email
        sensitive: true
        mask_type: email
      - name: first_name
        sensitive: true
        mask_type: full
      - name: last_name
        sensitive: true
        mask_type: last_n_chars
        params:
          n: 3
      - name: phone
        sensitive: true
        mask_type: phone
      - name: ssn
        sensitive: true
        mask_type: last_n_chars
        params:
          n: 4
      # Non-sensitive columns can be listed explicitly (optional)
      - name: id
        sensitive: false
      - name: created_at
        sensitive: false

  - schema: public
    name: orders
    columns:
      - name: credit_card_last4
        sensitive: true
        mask_type: full
      # id, user_id, total not listed = not sensitive

# Inference patterns guide the LLM for unknown tables
inference_patterns:
  - pattern: "(?i)(email|e_mail|email_address)"
    likely_mask: email
    confidence: high
  - pattern: "(?i)(phone|mobile|cell|telephone)"
    likely_mask: phone
    confidence: high
  - pattern: "(?i)(ssn|social_security|national_id)"
    likely_mask: last_n_chars
    params:
      n: 4
    confidence: high
  - pattern: "(?i)(password|passwd|secret|token|api_key)"
    likely_mask: full
    confidence: critical

settings:
  # Behavior when query references unknown tables
  # Options: llm_inference, block, passthrough
  unknown_table_behavior: llm_inference
```

### Mask Types

| Mask Type | Description | Example |
|-----------|-------------|---------|
| `full` | Replace entire value with `***` | `John` → `***` |
| `email` | Format-preserving email mask | `john@example.com` → `j***@e***.com` |
| `phone` | Show only last N digits | `+1234567890` → `******7890` |
| `last_n_chars` | Show only last N characters | `Smith` → `***ith` |
| `first_n_chars` | Show only first N characters | `Smith` → `Smi***` |
| `hash` | Replace with truncated MD5 hash | `secret` → `5ebe2294` |

## Startup Process

At startup, the masking service:

1. **Loads user configuration** from YAML file
2. **Queries database schema** to get actual table/column information
3. **Validates configuration** against schema:
   - WARN if config references columns that don't exist in database
   - WARN if database has columns not mentioned in config (potential drift)
4. **Builds MaskingMetadata** structure combining config + schema

### Validation Warnings

```
WARN: Config references column 'users.middle_name' but it doesn't exist in database
WARN: Database column 'users.updated_at' not mentioned in masking config
```

These warnings help users keep their config in sync with schema changes.

## Query Time Flow

```
┌─────────────────┐
│  Query Arrives  │
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│  Parse Query    │
│  Extract Tables │
└────────┬────────┘
         │
         ▼
┌─────────────────────────┐
│ All tables in config?   │
└────────┬────────────────┘
         │
    ┌────┴────┐
    │         │
   YES        NO
    │         │
    ▼         ▼
┌─────────┐  ┌──────────────────┐
│ FAST    │  │ HYBRID PATH      │
│ PATH    │  │                  │
│         │  │ 1. Mask known    │
│ Apply   │  │    tables        │
│ config  │  │ 2. Send to LLM   │
│ rules   │  │    with context  │
│         │  │ 3. LLM masks     │
│ No LLM  │  │    unknown       │
└────┬────┘  └────────┬─────────┘
     │                │
     └───────┬────────┘
             │
             ▼
┌─────────────────────┐
│ Forward Rewritten   │
│ Query to Backend    │
└─────────────────────┘
```

### Fast Path (All Tables Known)

When all tables in the query are defined in config:

1. Parse query, extract columns and tables
2. For each column, look up sensitivity in config
3. Generate masking expressions for sensitive columns
4. Rewrite query with masked expressions

**SELECT * Handling:**
- Expand `SELECT *` to explicit column list using schema metadata
- Apply masking to sensitive columns
- `SELECT * FROM users` becomes `SELECT id, email_masked, first_name_masked, ...`

### Hybrid Path (Mixed Known/Unknown Tables)

When some tables are in config and some are not:

1. Parse query, identify known vs unknown tables
2. Apply deterministic masking to known tables
3. Send to LLM with context:
   - The partially-masked query
   - What was already masked and why
   - Inference patterns for guidance
4. LLM completes masking for unknown tables

**LLM Context Example:**

```
Query (partially masked):
SELECT
  CASE WHEN u.email IS NULL THEN NULL ELSE CONCAT(LEFT(...), '***@', ...) END AS email,
  '***' AS first_name,
  t.*
FROM users u
JOIN temp_analytics t ON u.id = t.user_id

Already masked (from config):
- users.email → email mask
- users.first_name → full mask

Unknown tables requiring your analysis:
- temp_analytics (columns: user_id, event_type, ip_address, user_agent, created_at)

Inference patterns:
- ip_address matches pattern for potential PII
- user_agent may contain identifying information

Please analyze the unknown table columns and provide masking for any sensitive data.
```

## Architecture

### Data Structures

```go
// TableMaskingConfig represents user-defined masking for a table
type TableMaskingConfig struct {
    Schema  string
    Name    string
    Columns map[string]*ColumnMaskingConfig
}

// ColumnMaskingConfig defines masking for a single column
type ColumnMaskingConfig struct {
    Name      string
    Sensitive bool
    MaskType  MaskType
    Params    map[string]any
}

// MaskingMetadata combines config + schema (built at startup)
type MaskingMetadata struct {
    // Tables defined in config with sensitivity info
    KnownTables map[string]*TableMaskingInfo  // key: "schema.table"

    // Inference patterns for LLM
    InferencePatterns []InferencePattern

    // Settings
    UnknownTableBehavior string
}

// TableMaskingInfo includes config + actual schema info
type TableMaskingInfo struct {
    Schema     string
    Name       string
    Columns    map[string]*ColumnMaskingInfo
    AllColumns []string  // from database schema
}

// ColumnMaskingInfo combines config + schema
type ColumnMaskingInfo struct {
    Name      string
    DataType  string    // from database
    Sensitive bool      // from config
    MaskType  MaskType  // from config
    Params    map[string]any
}
```

### Components

1. **ConfigLoader** - Parses YAML config file
2. **SchemaLoader** - Queries database for table/column metadata
3. **MetadataBuilder** - Combines config + schema, validates, logs warnings
4. **QueryParser** - Parses SQL, extracts tables and columns
5. **DeterministicRewriter** - Rewrites queries using config rules (no LLM)
6. **LLMRewriter** - Handles unknown tables with AI inference
7. **MaskingService** - Orchestrates the flow, decides fast vs hybrid path

## Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `ANALYSIS_ENABLED` | Enable AI query analysis (efficiency checks) | `true` |
| `MASKING_ENABLED` | Enable data masking for SELECT queries | `false` |
| `MASKING_CONFIG_PATH` | Path to masking YAML config | (none) |

## Operating Modes

The proxy supports four operating modes based on the combination of `ANALYSIS_ENABLED` and `MASKING_ENABLED`:

| Analysis | Masking | Mode | Use Case |
|----------|---------|------|----------|
| ✓ | ✗ | Analysis Only | Query optimization/governance without PII concerns |
| ✗ | ✓ | Masking Only | Data protection without query governance |
| ✓ | ✓ | Both | Full protection: efficient queries + masked data |
| ✗ | ✗ | Passthrough | Pure proxy, no AI processing |

### Analysis Only (Default)
```bash
ANALYSIS_ENABLED=true MASKING_ENABLED=false ./pgproxy
```
- Tom Lane (PostgreSQL) or Grant McAlister (Redshift) analyzes queries
- Inefficient queries can be blocked or logged
- No data masking applied

### Masking Only
```bash
ANALYSIS_ENABLED=false MASKING_ENABLED=true \
  MASKING_CONFIG_PATH=./masking_config.yaml ./pgproxy
```
- No query efficiency analysis
- SELECT queries rewritten to mask sensitive columns
- Fast path for known tables, LLM inference for unknown

### Both
```bash
ANALYSIS_ENABLED=true MASKING_ENABLED=true \
  MASKING_CONFIG_PATH=./masking_config.yaml ./pgproxy
```
- Query analyzed first (may be blocked if inefficient)
- If approved, then masked before forwarding
- Maximum protection

### Passthrough
```bash
ANALYSIS_ENABLED=false MASKING_ENABLED=false ./pgproxy
```
- Pure TCP proxy
- No AI processing
- Useful for testing or when AI is temporarily unavailable

## Implementation Files

The masking system is implemented in `internal/masking/`:

| File | Purpose |
|------|---------|
| `config.go` | Table-centric configuration loading and validation |
| `metadata.go` | MaskingMetadata builder that combines config + schema |
| `rewriter.go`, `rewriter_ast.go` | Deterministic query rewriter (AST-based) for known tables |
| `sensitivity.go` | Name resolution and sensitivity analysis used by the AST rewriter |
| `agent.go` | LLM agent for unknown tables (hybrid path) |
| `service.go` | Main service orchestrating fast/hybrid paths |
| `expressions.go` | PostgreSQL masking expression generators |
| `parser.go` | SQL parser using pg_query_go |
| `cache.go` | Rewrite result cache (in memory only) |
| `metadata_cache.go` | Table column metadata cache (Valkey or memory) |
| `inference_cache.go` | LLM inference result cache (Valkey or memory) |
| `generator.go`, `generator_writer.go` | Config generator mode |

## Quick Start

1. Create a masking config file (see `examples/masking_config.yaml`)

2. Enable masking in your environment:
   ```bash
   export MASKING_ENABLED=true
   export MASKING_CONFIG_PATH=/path/to/masking_config.yaml
   ```

3. Start the proxy:
   ```bash
   ./pgproxy
   ```

4. Queries will now be rewritten to mask sensitive data:
   ```sql
   -- Client sends:
   SELECT email, first_name FROM users WHERE id = 1

   -- Proxy forwards:
   SELECT
     CASE WHEN email IS NULL THEN NULL ... END AS email,
     '***' AS first_name
   FROM users WHERE id = 1
   ```

## Examples

### Simple Query (Fast Path)

```sql
-- Original
SELECT email, first_name, created_at FROM users WHERE id = 1

-- Rewritten
SELECT
  CASE WHEN email IS NULL THEN NULL
       WHEN POSITION('@' IN email::TEXT) = 0 THEN '***'
       ELSE CONCAT(LEFT(SPLIT_PART(email::TEXT, '@', 1), 1), '***@',
                   LEFT(SPLIT_PART(email::TEXT, '@', 2), 1), '***.',
                   REVERSE(SPLIT_PART(REVERSE(SPLIT_PART(email::TEXT, '@', 2)), '.', 1)))
  END AS email,
  '***' AS first_name,
  created_at
FROM users WHERE id = 1
```

### SELECT * (Fast Path)

```sql
-- Original
SELECT * FROM users WHERE id = 1

-- Rewritten (columns expanded from schema)
SELECT
  id,
  CASE WHEN email IS NULL THEN NULL ELSE ... END AS email,
  '***' AS first_name,
  CASE WHEN last_name IS NULL THEN NULL ELSE CONCAT('***', RIGHT(last_name::TEXT, 3)) END AS last_name,
  CASE WHEN phone IS NULL THEN NULL ELSE ... END AS phone,
  CASE WHEN ssn IS NULL THEN NULL ELSE CONCAT('***', RIGHT(ssn::TEXT, 4)) END AS ssn,
  created_at
FROM users WHERE id = 1
```

### JOIN with Unknown Table (Hybrid Path)

```sql
-- Original
SELECT u.email, u.first_name, a.ip_address, a.event_type
FROM users u
JOIN audit_log a ON u.id = a.user_id

-- After deterministic masking (users is known)
SELECT
  CASE WHEN u.email IS NULL THEN NULL ELSE ... END AS email,
  '***' AS first_name,
  a.ip_address,  -- unknown, sent to LLM
  a.event_type   -- unknown, sent to LLM
FROM users u
JOIN audit_log a ON u.id = a.user_id

-- After LLM analysis (ip_address identified as sensitive)
SELECT
  CASE WHEN u.email IS NULL THEN NULL ELSE ... END AS email,
  '***' AS first_name,
  '***' AS ip_address,  -- LLM masked this
  a.event_type          -- LLM determined not sensitive
FROM users u
JOIN audit_log a ON u.id = a.user_id
```

## Future Enhancements

### Cache Invalidation on DDL
When schema changes (ALTER TABLE, etc.), the masking metadata cache needs to be invalidated and rebuilt. This could be done via:
- Listening for PostgreSQL notifications
- Periodic schema refresh
- Manual cache clear endpoint

### Admin Bypass
Some users (DBAs, admins) may need access to unmasked data. This could be implemented via:
- Connection parameter or role-based detection
- Separate proxy port for admin access
- Query hint to disable masking (with audit logging)
