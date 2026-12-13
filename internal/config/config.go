package config

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// validIdentifierRe matches valid PostgreSQL identifiers (unquoted)
// Must start with letter or underscore, followed by letters, digits, or underscores
var validIdentifierRe = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)

// arnRoleRe matches valid AWS IAM role ARNs
// Format: arn:aws:iam::{account-id}:role/{role-name}
var arnRoleRe = regexp.MustCompile(`^arn:aws:iam::\d{12}:role/.+$`)

// ProxyMode determines how the proxy handles rejected queries
type ProxyMode string

const (
	// ModeBlocking blocks rejected queries and returns an error to the client
	ModeBlocking ProxyMode = "blocking"

	// ModeNonBlocking allows all queries through but logs issues
	ModeNonBlocking ProxyMode = "non-blocking"

	// ModeShunt routes rejected queries to a separate "shunt" node instead of blocking
	// Approved queries go to the fast (primary) node, rejected queries go to the shunt node
	// Write queries and transactions are blocked in this mode
	ModeShunt ProxyMode = "shunt"
)

const (
	// DefaultMetadataCacheTTL is the default TTL for metadata caches
	DefaultMetadataCacheTTL = 1 * time.Hour
)

// Config holds the proxy configuration
type Config struct {
	// ListenAddr is the address to listen on (default: ":5432")
	ListenAddr string

	// HealthCheckAddr is the HTTP address for health check endpoint (default: ":8080")
	// Used by load balancers (e.g., AWS NLB) to verify service health
	HealthCheckAddr string

	// BackendURL is the PostgreSQL connection string for the backend
	BackendURL string

	// PostgreSQLIAMAuth enables IAM authentication for the backend PostgreSQL connection (RDS/Aurora)
	// When true, uses AWS credentials to generate auth tokens instead of password-based auth
	PostgreSQLIAMAuth bool

	// PostgreSQLIAMUsername is the database username for IAM authentication (required when PostgreSQLIAMAuth is true)
	// For RDS/Aurora, this is typically the IAM database user created with rds_iam role
	PostgreSQLIAMUsername string

	// PostgreSQLAWSRegion is the AWS region for RDS/Aurora (required when PostgreSQLIAMAuth is true)
	// This must match the region where your RDS/Aurora instance is deployed
	PostgreSQLAWSRegion string

	// PostgreSQLAssumeRoleARN is the ARN of the IAM role to assume for PostgreSQL access (optional)
	// Use this when the RDS/Aurora instance is in a different AWS account
	// Format: arn:aws:iam::{account-id}:role/{role-name}
	PostgreSQLAssumeRoleARN string

	// PostgreSQLAssumeRoleExternalID is the external ID for PostgreSQL role assumption (optional)
	// Prevents the "confused deputy" problem in cross-account access
	PostgreSQLAssumeRoleExternalID string

	// PostgreSQLAssumeRoleSessionName is the session name for assumed role (default: pgproxy-pg-{hostname}-{pid})
	PostgreSQLAssumeRoleSessionName string

	// PostgreSQLAssumeRoleDuration is the session duration in seconds (default: 3600, range: 900-43200)
	PostgreSQLAssumeRoleDuration int

	// RedshiftIAMAuth enables IAM authentication for the Redshift backend connection.
	// When true, uses redshift:GetClusterCredentials to obtain temporary DB credentials
	// instead of static username/password. Requires TLS.
	RedshiftIAMAuth bool

	// RedshiftIAMUsername is the Redshift database user to obtain credentials for.
	// The returned temporary username will be prefixed "IAM:<RedshiftIAMUsername>".
	// Required when RedshiftIAMAuth is true.
	RedshiftIAMUsername string

	// RedshiftAWSRegion is the AWS region where the Redshift cluster is deployed.
	// Required when RedshiftIAMAuth is true.
	RedshiftAWSRegion string

	// RedshiftClusterID is the Redshift cluster identifier (not the endpoint hostname).
	// Example: "my-redshift-cluster". Required when RedshiftIAMAuth is true.
	RedshiftClusterID string

	// RedshiftDBName is the database name passed to GetClusterCredentials (optional).
	// When set the IAM policy can use the redshift:DbName condition key to restrict
	// which databases the service account may access. If empty, no DbName is sent.
	RedshiftDBName string

	// RedshiftCredentialsDuration is the lifetime of temporary credentials in seconds.
	// Valid range: 900–3600 (AWS enforced). Default: 900.
	RedshiftCredentialsDuration int

	// RedshiftAssumeRoleARN is the ARN of the IAM role to assume for Redshift access (optional).
	// Use this when the cluster is in a different AWS account.
	// Format: arn:aws:iam::{account-id}:role/{role-name}
	RedshiftAssumeRoleARN string

	// RedshiftAssumeRoleExternalID is the external ID for Redshift role assumption (optional).
	RedshiftAssumeRoleExternalID string

	// RedshiftAssumeRoleSessionName is the STS session name for assumed role (default: pgproxy-redshift-{hostname}-{pid}).
	RedshiftAssumeRoleSessionName string

	// RedshiftAssumeRoleDuration is the STS session duration in seconds (default: 3600, range: 900-43200).
	// Must be >= RedshiftCredentialsDuration.
	RedshiftAssumeRoleDuration int

	// Mode determines blocking vs non-blocking behavior
	Mode ProxyMode

	// DatabaseType is "postgresql" or "redshift"
	DatabaseType string

	// ValkeyURL is the connection string for Valkey/Redis cache
	// For cluster mode, this can be a comma-separated list of endpoints
	ValkeyURL string

	// ValkeyKeyPrefix starts every key pgproxy reads or writes in Valkey.
	// Configured via VALKEY_KEY_PREFIX; the default is derived from the
	// backend host and port (see DefaultValkeyKeyPrefix), so two
	// environments sharing a cluster never share entries. Changing it
	// starts from an empty cache once.
	ValkeyKeyPrefix string

	// ValkeyHMACKey, when set, signs every value written to Valkey and
	// verifies every value read; a value with a missing or wrong tag is a
	// cache miss. At least MinValkeyHMACKeyBytes bytes. Configured via
	// VALKEY_HMAC_KEY or VALKEY_HMAC_KEY_FILE. Never logged.
	ValkeyHMACKey []byte

	// ValkeyHMACPreviousKeys are keys from before an HMAC key rotation.
	// Values signed with any of them still verify on read; nothing is
	// signed with them. Each is at least MinValkeyHMACKeyBytes bytes, at
	// most MaxValkeyHMACPreviousKeys are accepted, and they require
	// ValkeyHMACKey. Configured via VALKEY_HMAC_PREVIOUS_KEYS or
	// VALKEY_HMAC_PREVIOUS_KEYS_FILE. Never logged.
	ValkeyHMACPreviousKeys [][]byte

	// ValkeyMaxValueBytes caps the size of a value read from Valkey; a
	// larger value is a cache miss. Configured via VALKEY_MAX_VALUE_BYTES.
	ValkeyMaxValueBytes int64

	// ValkeyClusterMode enables Redis Cluster mode with automatic MOVED redirect handling
	// When true, the proxy follows Redis MOVED responses to reach the correct shard
	ValkeyClusterMode bool

	// ValkeyIAMAuth enables IAM authentication for Valkey/ElastiCache
	// When true, uses AWS credentials to generate auth tokens instead of password-based auth
	ValkeyIAMAuth bool

	// ValkeyIAMUsername is the IAM username for Valkey authentication (required when ValkeyIAMAuth is true)
	// For ElastiCache, this is typically the IAM user or role name
	ValkeyIAMUsername string

	// ValkeyAWSRegion is the AWS region for Valkey/ElastiCache (required when ValkeyIAMAuth is true)
	// This must match the region where your ElastiCache cluster is deployed
	ValkeyAWSRegion string

	// ValkeyCacheName is the ElastiCache cluster name used for IAM token generation (required when ValkeyIAMAuth is true)
	// This is the cluster identifier that appears in the IAM authentication signature
	// Example: "afs1-122610477409-pgproxy-npr"
	ValkeyCacheName string

	// ValkeyAssumeRoleARN is the ARN of the IAM role to assume for Valkey access (optional)
	// Use this when the Valkey cache is in a different AWS account
	// Format: arn:aws:iam::{account-id}:role/{role-name}
	ValkeyAssumeRoleARN string

	// ValkeyAssumeRoleExternalID is the external ID for Valkey role assumption (optional)
	// Prevents the "confused deputy" problem in cross-account access
	ValkeyAssumeRoleExternalID string

	// ValkeyAssumeRoleSessionName is the session name for assumed role (default: pgproxy-valkey-{hostname}-{pid})
	ValkeyAssumeRoleSessionName string

	// ValkeyAssumeRoleDuration is the session duration in seconds (default: 3600, range: 900-43200)
	ValkeyAssumeRoleDuration int

	// ReporterType is "postgres", "log", or "none"
	ReporterType string

	// ReporterDBURL is the PostgreSQL connection string for the reporter
	// If empty, uses BackendURL
	ReporterDBURL string

	// ReporterTableName is the table name for PostgreSQL reporter
	ReporterTableName string

	// LogLevel is the logging level: "debug", "info", "warn", "error"
	LogLevel string

	// LogFormat is the logging format: "text", "json"
	LogFormat string

	// AnalysisEnabled enables AI query analysis (efficiency checks, blocking)
	AnalysisEnabled bool

	// MaskingEnabled enables data masking for SELECT queries
	MaskingEnabled bool

	// MaskingConfigPath is the path to masking rules YAML file (empty = use defaults)
	MaskingConfigPath string

	// MaskingUnsafeMode decides what happens to a query masking cannot prove
	// safe (MASKING_UNSAFE_MODE): "allow" (default) logs masking_unverified
	// and forwards it, "refuse" rejects it.
	MaskingUnsafeMode string

	// AnalysisFailureMode decides what happens when the LLM analysis call
	// fails or times out (ANALYSIS_FAILURE_MODE): "open" (default) allows
	// the query and logs, "closed" refuses it.
	AnalysisFailureMode string

	// MetadataCacheTTL is the TTL for cached table metadata (column names/types)
	// Default: 1h. Set to 0 to disable caching. Format: "1h", "30m", "24h"
	MetadataCacheTTL time.Duration

	// MetadataMaxDatabases bounds how many databases' metadata (each with its
	// own small connection pool) the proxy keeps; the least recently used is
	// evicted beyond it. Configured via METADATA_MAX_DATABASES (default: 1000).
	MetadataMaxDatabases int

	// ConfigGeneratorMode enables config generation mode (scans DB and generates masking config)
	ConfigGeneratorMode bool

	// ConfigGeneratorSchemas specifies which schemas to scan (comma-separated, empty = all)
	ConfigGeneratorSchemas []string

	// ConfigGeneratorAllowSampleData lets the config generator read one row
	// from every scanned table and send its values to the LLM. Off by
	// default: the LLM then sees only the schema (names, types, nullability,
	// key constraints). Configured via CONFIG_GENERATOR_ALLOW_SAMPLE_DATA=true.
	ConfigGeneratorAllowSampleData bool

	// ShuntNodeURL is the PostgreSQL connection string for the shunt node (slow/bad query destination)
	// Only used when Mode is "shunt". Uses same credentials as BackendURL.
	ShuntNodeURL string

	// OIDC Authentication settings
	// AuthEnabled enables OIDC/Keycloak authentication for client connections
	AuthEnabled bool

	// OIDCDiscoveryURL is the OIDC discovery endpoint URL
	// (e.g., https://idp-non-prod.int.capinet/auth/realms/UI-DEV/.well-known/openid-configuration)
	OIDCDiscoveryURL string

	// OIDCIssuerOverride overrides the expected issuer claim in tokens (optional)
	// Required for providers like EntraID where the discovery URL differs from the token issuer
	// Example: discovery uses login.microsoftonline.com but tokens have sts.windows.net
	OIDCIssuerOverride string

	// OIDCAudiences is a list of allowed audience values in the JWT
	OIDCAudiences []string

	// OIDCAllowedRoles is a list of roles required to authenticate (empty = no role check)
	OIDCAllowedRoles []string

	// OIDCRequireAllowlists (OIDC_REQUIRE_ALLOWLISTS) refuses to start with
	// OIDC_AUTH=true unless OIDC_ALLOWED_ROLES and OIDC_ALLOWED_DATABASES are
	// both set; "*" in either explicitly allows everything. On by default
	// since 1.8.0; false lets an empty list allow everything, with a startup
	// warning.
	OIDCRequireAllowlists bool

	// OIDCAllowedDatabases is a list of databases JWT users can access (empty = allow all)
	OIDCAllowedDatabases []string

	// OIDCCertPath is the path to a custom CA certificate for TLS verification
	OIDCCertPath string

	// OIDCClientID is this proxy's OIDC client ID (OIDC_CLIENT_ID). Client
	// roles are read from resource_access[OIDCClientID].roles and the token's
	// azp claim, when present, must equal it. When empty, client roles are
	// read under the first audience and azp is not checked.
	OIDCClientID string

	// OIDCAllowHTTPDiscovery permits a plain-http OIDC_DISCOVERY_URL
	// (OIDC_ALLOW_HTTP_DISCOVERY). Development only.
	OIDCAllowHTTPDiscovery bool

	// AllowJWTWithoutTLS lets clients send a JWT over a connection that is
	// not TLS (ALLOW_JWT_WITHOUT_TLS). Off by default: the token is a bearer
	// credential and is sent in cleartext.
	AllowJWTWithoutTLS bool

	// OIDCRoleClaim names the token claim that selects a per-user Postgres
	// role (OIDC_ROLE_CLAIM). Empty disables per-user roles: every JWT user
	// shares the backend service role.
	OIDCRoleClaim string

	// OIDCRoleMap maps claim values to Postgres roles (OIDC_ROLE_MAP,
	// "claimvalue=pgrole,..."). A claim value with no entry is used as the
	// role name itself.
	OIDCRoleMap map[string]string

	// OIDCAllowedPGRoles lists the Postgres roles the proxy may SET ROLE to
	// (OIDC_ALLOWED_PG_ROLES). Required when OIDCRoleClaim is set.
	OIDCAllowedPGRoles []string

	// MaxSessionLifetime caps how long a JWT session may stay open
	// (MAX_SESSION_LIFETIME). 0 means until the token's exp.
	MaxSessionLifetime time.Duration

	// TLS settings for client connections
	// TLSEnabled enables TLS for client connections to the proxy
	TLSEnabled bool

	// TLSCertPath is the path to the server certificate (PEM format)
	TLSCertPath string

	// TLSKeyPath is the path to the server private key (PEM format)
	TLSKeyPath string

	// RequireClientTLS forces all client connections to use TLS
	// When true, clients must initiate an SSL request or the connection will be rejected
	// Requires TLSEnabled to be true
	RequireClientTLS bool

	// RequireBackendTLS (REQUIRE_BACKEND_TLS) refuses to start unless the
	// backend, shunt node and reporter URLs use sslmode=verify-full or
	// sslmode=verify-ca. On by default since 1.8.0; set false for local
	// development against databases without TLS.
	RequireBackendTLS bool

	// BackendCAPath is the path to a PEM CA bundle used to verify the backend TLS certificate.
	// Required when sslmode=verify-full or sslmode=verify-ca. For RDS, use the AWS RDS CA bundle.
	// Configured via PG_BACKEND_CA_PATH.
	BackendCAPath string

	// MaxConnsPerIPPerMin limits new connections from a single source IP per minute.
	// 0 disables the limit. Configured via MAX_CONNS_PER_IP_PER_MIN (default: 60).
	MaxConnsPerIPPerMin int

	// MaxPreAuthConns (MAX_PREAUTH_CONNS) caps connections that have not
	// finished authenticating (0: half of the 1000-connection limit).
	MaxPreAuthConns int
	// MaxConnsPerIP (MAX_CONNS_PER_IP) caps open connections from one client
	// address, an IPv6 /64 counting as one (0: no limit, the default).
	MaxConnsPerIP int

	// BackendDialTimeout bounds the TCP connect to the backend or shunt node.
	// Configured via BACKEND_DIAL_TIMEOUT (default: 10s).
	BackendDialTimeout time.Duration

	// BackendStartupTimeout bounds the whole backend startup: TLS handshake,
	// startup message and authentication, up to ReadyForQuery.
	// Configured via BACKEND_STARTUP_TIMEOUT (default: 30s).
	BackendStartupTimeout time.Duration

	// ProxyProtocolTrustedCIDRs lists the load balancers whose PROXY protocol
	// (v1 or v2) header gives the real client address for rate limiting and
	// audit. Connections from these peers must send the header; nobody else's
	// is read. Needed behind AWS NLB with target_type=ip, which otherwise
	// shows every client as the NLB. Empty (the default) disables it.
	// Configured via PROXY_PROTOCOL_TRUSTED_CIDRS (comma-separated CIDRs or IPs).
	ProxyProtocolTrustedCIDRs []netip.Prefix

	// MaxMessageSizeMB is the maximum PostgreSQL protocol message size in MiB.
	// Configured via MAX_MESSAGE_SIZE_MB (default: 4).
	MaxMessageSizeMB int

	// StoreRawQuery enables storing raw SQL text in the reporter and audit trail.
	// Default false — only the query fingerprint is stored to avoid persisting
	// sensitive literals. Configured via STORE_RAW_QUERY=true.
	StoreRawQuery bool

	// AllowMD5Auth permits MD5 password authentication from clients.
	// MD5 is deprecated since PostgreSQL 10. Default false.
	// Configured via ALLOW_MD5_AUTH=true.
	AllowMD5Auth bool

	// AllowInsecureBackendPassword permits sending the backend or shunt
	// service-account password in cleartext over a connection without TLS.
	// Off by default: the password is only sent in cleartext over TLS.
	AllowInsecureBackendPassword bool
	// ShuntAsServiceAccount (SHUNT_RUN_AS_SERVICE_ACCOUNT) keeps shunted
	// queries running as the shunt account in password mode. By default the
	// shunt session runs SET ROLE to the client's own user.
	ShuntAsServiceAccount bool
	// BackendAuthStrict (BACKEND_AUTH_STRICT) makes the proxy's own backend
	// and shunt logins (JWT mode, shunt node) send a cleartext or MD5
	// password only over TLS whose certificate is verified, and MD5 only with
	// ALLOW_MD5_AUTH. On by default since 1.8.0; false allows those cases
	// with a warning.
	BackendAuthStrict bool

	// ShutdownDrainTimeout (SHUTDOWN_DRAIN_TIMEOUT) is how long SIGTERM waits
	// for open sessions to end, after the listener is closed.
	ShutdownDrainTimeout time.Duration

	// ValkeyTLSSkipVerify disables TLS certificate verification for Valkey.
	// Only for development. Configured via VALKEY_TLS_SKIP_VERIFY=true.
	ValkeyTLSSkipVerify bool

	// RedshiftSSLMode is the sslmode used for connections that carry
	// Redshift IAM credentials. Empty means verify-full unless the URL
	// already asks for verify-ca or verify-full. Configured via
	// REDSHIFT_SSLMODE (require, verify-ca or verify-full).
	RedshiftSSLMode string

	// QueryFilterPatterns contains regex patterns for queries that should skip analysis
	// Queries matching any pattern will be allowed through without LLM analysis
	QueryFilterPatterns []string

	// Portkey Configuration
	// PortkeyBaseURL is the Portkey gateway base URL (e.g., https://ai.portky.prd-plspla.asgard.capi/)
	// Required when ANALYSIS_ENABLED=true.
	PortkeyBaseURL string

	// PortkeyAPIKey is the Portkey API key (x-portkey-api-key header).
	// May be omitted for internal gateways that use network-level auth.
	PortkeyAPIKey string

	// PortkeyVirtualKey is the Portkey virtual key for LLM provider routing (x-portkey-virtual-key header).
	// Optional — only needed when the gateway requires explicit provider routing.
	PortkeyVirtualKey string

	// PortkeyUser is the value sent in the _user field of x-portkey-metadata.
	// Used for Portkey cost/usage attribution. Defaults to "pgproxy".
	PortkeyUser string

	// PortkeyModelID is the model identifier sent to the Portkey gateway.
	// Use the Portkey virtual model alias format: "@<config-slug>/<model>"
	// (e.g. "@plsear-prd/eu.anthropic.claude-sonnet-5-5")
	PortkeyModelID string

	// PortkeyCACertPath is the path to a custom CA certificate (PEM) used to verify
	// TLS connections to the Portkey gateway. Leave empty to use the system CA pool.
	PortkeyCACertPath string

	// PortkeyAllowHTTP permits a plain-http PORTKEY_BASE_URL. Off by default:
	// the API key and every prompt cross that connection. For local
	// development only. Configured via PORTKEY_ALLOW_HTTP=true.
	PortkeyAllowHTTP bool

	// LLMSendRawQuery sends query text to the LLM verbatim. Off by default:
	// the LLM receives the query normalized by pg_query (literals replaced
	// by $n placeholders) and EXPLAIN output and catalog details with
	// literals redacted. Configured via LLM_SEND_RAW_QUERY=true.
	LLMSendRawQuery bool

	// AnalysisClientPrivileges limits the analysis tools (catalog lookups and
	// EXPLAIN, which run as the service account) to the relations and columns
	// the client's own database role may SELECT, so the LLM and the verdict
	// text never describe objects the client cannot read. Applies when the
	// client connects as its own role (password mode) or JWT mode maps users
	// to roles. On by default. Configured via ANALYSIS_CLIENT_PRIVILEGES.
	AnalysisClientPrivileges bool

	// ReporterRetentionDays deletes reporter rows (query_issues and
	// query_metrics) older than this many days, checked periodically.
	// 0 (default) keeps everything. Configured via REPORTER_RETENTION_DAYS.
	ReporterRetentionDays int

	// ReporterDBURLSet records whether REPORTER_DB_URL was set; when it was
	// not, ReporterDBURL holds the backend URL.
	ReporterDBURLSet bool
}

// LoadFromEnv loads configuration from environment variables
func LoadFromEnv() (*Config, error) {
	// Load raw URLs and fix password encoding.
	// PG_BACKEND_URL is required — no default to prevent accidental dev-credential usage.
	rawBackendURL := os.Getenv("PG_BACKEND_URL")
	if rawBackendURL == "" {
		return nil, fmt.Errorf("PG_BACKEND_URL is required but not set")
	}
	backendURL, err := fixPasswordEncoding(rawBackendURL)
	if err != nil {
		return nil, fmt.Errorf("invalid PG_BACKEND_URL: %w", err)
	}

	shuntNodeURL := os.Getenv("SHUNT_NODE_URL")
	if shuntNodeURL != "" {
		shuntNodeURL, err = fixPasswordEncoding(shuntNodeURL)
		if err != nil {
			return nil, fmt.Errorf("invalid SHUNT_NODE_URL: %w", err)
		}
	}

	reporterDBURL := os.Getenv("REPORTER_DB_URL")
	if reporterDBURL != "" {
		reporterDBURL, err = fixPasswordEncoding(reporterDBURL)
		if err != nil {
			return nil, fmt.Errorf("invalid REPORTER_DB_URL: %w", err)
		}
	}

	// Booleans, integers and durations are parsed strictly: an unparseable
	// value is a startup error naming the variable, never a silent default.
	env := &envParser{}

	cfg := &Config{
		ListenAddr:                      getEnvOrDefault("LISTEN_ADDR", ":5432"),
		HealthCheckAddr:                 getEnvOrDefault("HEALTH_CHECK_ADDR", ":8080"),
		BackendURL:                      backendURL,
		PostgreSQLIAMAuth:               env.boolean("PG_IAM_AUTH", false),
		PostgreSQLIAMUsername:           os.Getenv("PG_IAM_USERNAME"),
		PostgreSQLAWSRegion:             os.Getenv("PG_AWS_REGION"),
		PostgreSQLAssumeRoleARN:         os.Getenv("PG_ASSUME_ROLE_ARN"),
		PostgreSQLAssumeRoleExternalID:  os.Getenv("PG_ASSUME_ROLE_EXTERNAL_ID"),
		PostgreSQLAssumeRoleSessionName: os.Getenv("PG_ASSUME_ROLE_SESSION_NAME"),
		PostgreSQLAssumeRoleDuration:    env.integer("PG_ASSUME_ROLE_DURATION", 3600),
		RedshiftIAMAuth:                 env.boolean("REDSHIFT_IAM_AUTH", false),
		RedshiftIAMUsername:             os.Getenv("REDSHIFT_IAM_USERNAME"),
		RedshiftAWSRegion:               os.Getenv("REDSHIFT_AWS_REGION"),
		RedshiftClusterID:               os.Getenv("REDSHIFT_CLUSTER_ID"),
		RedshiftDBName:                  os.Getenv("REDSHIFT_DB_NAME"),
		RedshiftCredentialsDuration:     env.integer("REDSHIFT_CREDENTIALS_DURATION", 900),
		RedshiftAssumeRoleARN:           os.Getenv("REDSHIFT_ASSUME_ROLE_ARN"),
		RedshiftAssumeRoleExternalID:    os.Getenv("REDSHIFT_ASSUME_ROLE_EXTERNAL_ID"),
		RedshiftAssumeRoleSessionName:   os.Getenv("REDSHIFT_ASSUME_ROLE_SESSION_NAME"),
		RedshiftAssumeRoleDuration:      env.integer("REDSHIFT_ASSUME_ROLE_DURATION", 3600),
		Mode:                            ProxyMode(getEnvOrDefault("PROXY_MODE", "blocking")),
		DatabaseType:                    getEnvOrDefault("DATABASE_TYPE", "postgresql"),
		ValkeyURL:                       os.Getenv("VALKEY_URL"),
		ValkeyKeyPrefix:                 os.Getenv("VALKEY_KEY_PREFIX"),
		ValkeyMaxValueBytes:             int64(env.integer("VALKEY_MAX_VALUE_BYTES", DefaultValkeyMaxValueBytes)),
		ValkeyClusterMode:               env.boolean("VALKEY_CLUSTER_MODE", true),
		ValkeyIAMAuth:                   env.boolean("VALKEY_IAM_AUTH", false),
		ValkeyIAMUsername:               os.Getenv("VALKEY_IAM_USERNAME"),
		ValkeyAWSRegion:                 os.Getenv("VALKEY_AWS_REGION"),
		ValkeyCacheName:                 os.Getenv("VALKEY_CACHE_NAME"),
		ValkeyAssumeRoleARN:             os.Getenv("VALKEY_ASSUME_ROLE_ARN"),
		ValkeyAssumeRoleExternalID:      os.Getenv("VALKEY_ASSUME_ROLE_EXTERNAL_ID"),
		ValkeyAssumeRoleSessionName:     os.Getenv("VALKEY_ASSUME_ROLE_SESSION_NAME"),
		ValkeyAssumeRoleDuration:        env.integer("VALKEY_ASSUME_ROLE_DURATION", 3600),
		ReporterType:                    getEnvOrDefault("REPORTER_TYPE", "log"),
		ReporterDBURL:                   reporterDBURL,
		ReporterTableName:               getEnvOrDefault("REPORTER_TABLE_NAME", "query_issues"),
		LogLevel:                        getEnvOrDefault("LOG_LEVEL", "info"),
		LogFormat:                       getEnvOrDefault("LOG_FORMAT", "text"),
		AnalysisEnabled:                 env.boolean("ANALYSIS_ENABLED", true),
		MaskingEnabled:                  env.boolean("MASKING_ENABLED", false),
		MaskingConfigPath:               os.Getenv("MASKING_CONFIG_PATH"),
		MaskingUnsafeMode:               strings.ToLower(strings.TrimSpace(getEnvOrDefault("MASKING_UNSAFE_MODE", MaskingUnsafeAllow))),
		AnalysisFailureMode:             strings.ToLower(strings.TrimSpace(getEnvOrDefault("ANALYSIS_FAILURE_MODE", AnalysisFailOpen))),
		MetadataCacheTTL:                env.duration("METADATA_CACHE_TTL", 1*time.Hour),
		ConfigGeneratorMode:             env.boolean("CONFIG_GENERATOR_MODE", false),
		ConfigGeneratorSchemas:          parseSchemaList(os.Getenv("CONFIG_GENERATOR_SCHEMAS")),
		ConfigGeneratorAllowSampleData:  env.boolean("CONFIG_GENERATOR_ALLOW_SAMPLE_DATA", false),
		ShuntNodeURL:                    shuntNodeURL,
		// OIDC Authentication
		AuthEnabled:            env.boolean("OIDC_AUTH", false),
		OIDCDiscoveryURL:       os.Getenv("OIDC_DISCOVERY_URL"),
		OIDCIssuerOverride:     os.Getenv("OIDC_ISSUER_OVERRIDE"),
		OIDCAudiences:          splitAndTrim(os.Getenv("OIDC_AUDIENCE")),
		OIDCAllowedRoles:       splitAndTrim(os.Getenv("OIDC_ALLOWED_ROLES")),
		OIDCRequireAllowlists:  env.boolean("OIDC_REQUIRE_ALLOWLISTS", true),
		OIDCAllowedDatabases:   splitAndTrim(os.Getenv("OIDC_ALLOWED_DATABASES")),
		OIDCCertPath:           os.Getenv("OIDC_CERT_PATH"),
		OIDCClientID:           strings.TrimSpace(os.Getenv("OIDC_CLIENT_ID")),
		OIDCAllowHTTPDiscovery: env.boolean("OIDC_ALLOW_HTTP_DISCOVERY", false),
		AllowJWTWithoutTLS:     env.boolean("ALLOW_JWT_WITHOUT_TLS", false),
		OIDCRoleClaim:          strings.TrimSpace(os.Getenv("OIDC_ROLE_CLAIM")),
		OIDCAllowedPGRoles:     splitAndTrim(os.Getenv("OIDC_ALLOWED_PG_ROLES")),
		MaxSessionLifetime:     env.duration("MAX_SESSION_LIFETIME", 0),
		// TLS
		TLSEnabled:                   env.boolean("TLS_ENABLED", false),
		TLSCertPath:                  os.Getenv("TLS_CERT_PATH"),
		TLSKeyPath:                   os.Getenv("TLS_KEY_PATH"),
		RequireClientTLS:             env.boolean("REQUIRE_CLIENT_TLS", false),
		RequireBackendTLS:            env.boolean("REQUIRE_BACKEND_TLS", true),
		BackendCAPath:                os.Getenv("PG_BACKEND_CA_PATH"),
		MaxConnsPerIPPerMin:          env.integer("MAX_CONNS_PER_IP_PER_MIN", 60),
		MaxPreAuthConns:              env.integer("MAX_PREAUTH_CONNS", 0),
		MaxConnsPerIP:                env.integer("MAX_CONNS_PER_IP", 0),
		BackendDialTimeout:           env.duration("BACKEND_DIAL_TIMEOUT", 10*time.Second),
		MetadataMaxDatabases:         env.integer("METADATA_MAX_DATABASES", 1000),
		BackendStartupTimeout:        env.duration("BACKEND_STARTUP_TIMEOUT", 30*time.Second),
		MaxMessageSizeMB:             env.integer("MAX_MESSAGE_SIZE_MB", 4),
		StoreRawQuery:                env.boolean("STORE_RAW_QUERY", false),
		AllowMD5Auth:                 env.boolean("ALLOW_MD5_AUTH", false),
		AllowInsecureBackendPassword: env.boolean("ALLOW_INSECURE_BACKEND_PASSWORD", false),
		ShuntAsServiceAccount:        env.boolean("SHUNT_RUN_AS_SERVICE_ACCOUNT", false),
		BackendAuthStrict:            env.boolean("BACKEND_AUTH_STRICT", true),
		ShutdownDrainTimeout:         env.duration("SHUTDOWN_DRAIN_TIMEOUT", 25*time.Second),
		ValkeyTLSSkipVerify:          env.boolean("VALKEY_TLS_SKIP_VERIFY", false),
		RedshiftSSLMode:              strings.TrimSpace(os.Getenv("REDSHIFT_SSLMODE")),
		// Query Filter
		QueryFilterPatterns: splitAndTrim(os.Getenv("QUERY_FILTER_PATTERNS")),
		// Portkey
		PortkeyBaseURL:           getEnvOrDefault("PORTKEY_BASE_URL", "https://ai.portky.prd-plspla.asgard.capi/"),
		PortkeyAPIKey:            os.Getenv("PORTKEY_API_KEY"),
		PortkeyVirtualKey:        os.Getenv("PORTKEY_VIRTUAL_KEY"),
		PortkeyUser:              getEnvOrDefault("PORTKEY_USER", "pgproxy"),
		PortkeyModelID:           getEnvOrDefault("PORTKEY_MODEL_ID", ""),
		PortkeyCACertPath:        strings.TrimSpace(os.Getenv("PORTKEY_CA_CERT_PATH")),
		PortkeyAllowHTTP:         env.boolean("PORTKEY_ALLOW_HTTP", false),
		LLMSendRawQuery:          env.boolean("LLM_SEND_RAW_QUERY", false),
		AnalysisClientPrivileges: env.boolean("ANALYSIS_CLIENT_PRIVILEGES", true),
		// Reporter retention
		ReporterRetentionDays: env.integer("REPORTER_RETENTION_DAYS", 0),
	}

	if err = env.err(); err != nil {
		return nil, err
	}

	if err = loadValkeyCacheSettings(cfg); err != nil {
		return nil, err
	}

	// Set defaults for ValkeyAWSRegion if not specified
	if cfg.ValkeyAWSRegion == "" && cfg.ValkeyIAMAuth {
		cfg.ValkeyAWSRegion = getEnvOrDefault("AWS_REGION", "eu-west-1")
	}

	// Validate mode
	if cfg.Mode != ModeBlocking && cfg.Mode != ModeNonBlocking && cfg.Mode != ModeShunt {
		return nil, fmt.Errorf("invalid PROXY_MODE: %s (must be 'blocking', 'non-blocking', or 'shunt')", cfg.Mode)
	}

	// Validate shunt mode requirements
	if cfg.Mode == ModeShunt && cfg.ShuntNodeURL == "" {
		return nil, fmt.Errorf("SHUNT_NODE_URL is required when PROXY_MODE is 'shunt'")
	}

	// Validate database type
	if cfg.DatabaseType != "postgresql" && cfg.DatabaseType != "redshift" {
		return nil, fmt.Errorf("invalid DATABASE_TYPE: %s (must be 'postgresql' or 'redshift')", cfg.DatabaseType)
	}

	// Validate reporter type
	cfg.ReporterType = strings.ToLower(cfg.ReporterType)
	if cfg.ReporterType != "postgres" && cfg.ReporterType != "log" && cfg.ReporterType != "none" {
		return nil, fmt.Errorf("invalid REPORTER_TYPE: %s (must be 'postgres', 'log', or 'none')", cfg.ReporterType)
	}

	// Validate reporter table name to prevent SQL injection
	if !IsValidIdentifier(cfg.ReporterTableName) {
		return nil, fmt.Errorf("invalid REPORTER_TABLE_NAME: %q (must be a valid SQL identifier: start with letter/underscore, contain only letters, digits, underscores)", cfg.ReporterTableName)
	}

	// Validate message size: it is converted to uint32 bytes, so negative or
	// very large values wrapped around (-1 became ~4 GiB, 4096 became 0).
	if cfg.MaxMessageSizeMB < 1 || cfg.MaxMessageSizeMB > 1024 {
		return nil, fmt.Errorf("invalid MAX_MESSAGE_SIZE_MB: %d (must be between 1 and 1024)", cfg.MaxMessageSizeMB)
	}

	cfg.ProxyProtocolTrustedCIDRs, err = parseCIDRList(os.Getenv("PROXY_PROTOCOL_TRUSTED_CIDRS"))
	if err != nil {
		return nil, fmt.Errorf("invalid PROXY_PROTOCOL_TRUSTED_CIDRS: %w", err)
	}

	if cfg.MetadataMaxDatabases < 1 {
		return nil, fmt.Errorf("invalid METADATA_MAX_DATABASES: %d (must be at least 1)", cfg.MetadataMaxDatabases)
	}
	if cfg.BackendDialTimeout <= 0 {
		return nil, fmt.Errorf("invalid BACKEND_DIAL_TIMEOUT: %s (must be positive)", cfg.BackendDialTimeout)
	}
	if cfg.BackendStartupTimeout <= 0 {
		return nil, fmt.Errorf("invalid BACKEND_STARTUP_TIMEOUT: %s (must be positive)", cfg.BackendStartupTimeout)
	}
	if cfg.ReporterRetentionDays < 0 {
		return nil, fmt.Errorf("invalid REPORTER_RETENTION_DAYS: %d (must be 0 to keep everything, or a positive number of days)", cfg.ReporterRetentionDays)
	}

	// If reporter DB URL not set, use backend URL
	cfg.ReporterDBURLSet = cfg.ReporterDBURL != ""
	if cfg.ReporterDBURL == "" {
		cfg.ReporterDBURL = cfg.BackendURL
	}

	// Validate auth settings
	if cfg.AuthEnabled && cfg.OIDCDiscoveryURL == "" {
		return nil, fmt.Errorf("OIDC_DISCOVERY_URL is required when OIDC_AUTH is true")
	}
	// Without an audience, any token minted by the same issuer for any other
	// client application would be accepted here.
	if cfg.AuthEnabled && len(cfg.OIDCAudiences) == 0 {
		return nil, fmt.Errorf("OIDC_AUDIENCE is required when OIDC_AUTH is true")
	}
	// A JWT is a bearer credential; without client TLS every login would be
	// refused, so say so at startup instead.
	if cfg.AuthEnabled && !cfg.TLSEnabled && !cfg.AllowJWTWithoutTLS {
		return nil, fmt.Errorf("OIDC_AUTH=true requires TLS_ENABLED=true (or ALLOW_JWT_WITHOUT_TLS=true when TLS is terminated in front of the proxy)")
	}
	if err := validateRoleSettings(cfg); err != nil {
		return nil, err
	}
	if cfg.MaxSessionLifetime < 0 {
		return nil, fmt.Errorf("invalid MAX_SESSION_LIFETIME: %s (must not be negative)", cfg.MaxSessionLifetime)
	}
	switch cfg.MaskingUnsafeMode {
	case MaskingUnsafeAllow, MaskingUnsafeRefuse:
	default:
		return nil, fmt.Errorf("invalid MASKING_UNSAFE_MODE: %q (must be 'allow' or 'refuse')", cfg.MaskingUnsafeMode)
	}
	switch cfg.AnalysisFailureMode {
	case AnalysisFailOpen, AnalysisFailClosed:
	default:
		return nil, fmt.Errorf("invalid ANALYSIS_FAILURE_MODE: %q (must be 'open' or 'closed')", cfg.AnalysisFailureMode)
	}

	// Validate TLS settings
	if cfg.TLSEnabled {
		if cfg.TLSCertPath == "" {
			return nil, fmt.Errorf("TLS_CERT_PATH is required when TLS_ENABLED is true")
		}
		if cfg.TLSKeyPath == "" {
			return nil, fmt.Errorf("TLS_KEY_PATH is required when TLS_ENABLED is true")
		}
	}

	if cfg.PortkeyCACertPath != "" {
		if _, err := os.Stat(cfg.PortkeyCACertPath); err != nil { //nolint:gosec // G703: the operator's own configured path, only checked for existence
			return nil, fmt.Errorf("PORTKEY_CA_CERT_PATH: %w", err)
		}
	}

	if cfg.AuthEnabled && cfg.OIDCRequireAllowlists {
		if len(cfg.OIDCAllowedRoles) == 0 {
			return nil, fmt.Errorf("OIDC_REQUIRE_ALLOWLISTS=true needs OIDC_ALLOWED_ROLES (use \"*\" to allow any role, or set OIDC_REQUIRE_ALLOWLISTS=false)")
		}
		if len(cfg.OIDCAllowedDatabases) == 0 {
			return nil, fmt.Errorf("OIDC_REQUIRE_ALLOWLISTS=true needs OIDC_ALLOWED_DATABASES (use \"*\" to allow any database, or set OIDC_REQUIRE_ALLOWLISTS=false)")
		}
	}
	// "*" is the explicit form of the empty list: allow everything.
	if slices.Contains(cfg.OIDCAllowedRoles, "*") {
		cfg.OIDCAllowedRoles = nil
	}
	if slices.Contains(cfg.OIDCAllowedDatabases, "*") {
		cfg.OIDCAllowedDatabases = nil
	}

	// Validate RequireClientTLS requires TLSEnabled
	if cfg.RequireClientTLS && !cfg.TLSEnabled {
		return nil, fmt.Errorf("REQUIRE_CLIENT_TLS requires TLS_ENABLED to be true")
	}

	// Validate backend TLS when required (production security)
	if cfg.RequireBackendTLS {
		if err := validateBackendTLS(cfg.BackendURL, "PG_BACKEND_URL"); err != nil {
			return nil, err
		}
		if cfg.ShuntNodeURL != "" {
			if err := validateBackendTLS(cfg.ShuntNodeURL, "SHUNT_NODE_URL"); err != nil {
				return nil, err
			}
		}
		if cfg.ReporterDBURL != "" && cfg.ReporterDBURL != cfg.BackendURL {
			if err := validateBackendTLS(cfg.ReporterDBURL, "REPORTER_DB_URL"); err != nil {
				return nil, err
			}
		}
	}

	// Validate Valkey IAM authentication settings
	if cfg.ValkeyIAMAuth {
		if cfg.ValkeyURL == "" {
			return nil, fmt.Errorf("VALKEY_URL is required when VALKEY_IAM_AUTH is true")
		}
		if cfg.ValkeyIAMUsername == "" {
			return nil, fmt.Errorf("VALKEY_IAM_USERNAME is required when VALKEY_IAM_AUTH is true")
		}
		if cfg.ValkeyAWSRegion == "" {
			return nil, fmt.Errorf("VALKEY_AWS_REGION is required when VALKEY_IAM_AUTH is true")
		}
		if cfg.ValkeyCacheName == "" {
			return nil, fmt.Errorf("VALKEY_CACHE_NAME is required when VALKEY_IAM_AUTH is true")
		}

		// Validate Valkey role assumption settings
		if cfg.ValkeyAssumeRoleARN != "" {
			// Validate ARN format
			if !arnRoleRe.MatchString(cfg.ValkeyAssumeRoleARN) {
				return nil, fmt.Errorf("invalid VALKEY_ASSUME_ROLE_ARN: %q (must be in format: arn:aws:iam::{account-id}:role/{role-name})", cfg.ValkeyAssumeRoleARN)
			}

			// Validate duration range (AWS allows 900-43200 seconds)
			if cfg.ValkeyAssumeRoleDuration < 900 || cfg.ValkeyAssumeRoleDuration > 43200 {
				return nil, fmt.Errorf("invalid VALKEY_ASSUME_ROLE_DURATION: %d (must be between 900 and 43200 seconds)", cfg.ValkeyAssumeRoleDuration)
			}

			// Generate default session name if not provided
			if cfg.ValkeyAssumeRoleSessionName == "" {
				hostname, err := os.Hostname()
				if err != nil || hostname == "" {
					hostname = "unknown"
				}
				cfg.ValkeyAssumeRoleSessionName = fmt.Sprintf("pgproxy-valkey-%s-%d", hostname, os.Getpid())
			}
		}

		// Validate that external ID is only used with role ARN
		if cfg.ValkeyAssumeRoleExternalID != "" && cfg.ValkeyAssumeRoleARN == "" {
			return nil, fmt.Errorf("VALKEY_ASSUME_ROLE_EXTERNAL_ID requires VALKEY_ASSUME_ROLE_ARN to be set")
		}
	}

	// Validate Redshift IAM authentication settings
	if cfg.RedshiftIAMAuth {
		if cfg.RedshiftIAMUsername == "" {
			return nil, fmt.Errorf("REDSHIFT_IAM_USERNAME is required when REDSHIFT_IAM_AUTH is true")
		}
		if cfg.RedshiftAWSRegion == "" {
			return nil, fmt.Errorf("REDSHIFT_AWS_REGION is required when REDSHIFT_IAM_AUTH is true")
		}
		if cfg.RedshiftClusterID == "" {
			return nil, fmt.Errorf("REDSHIFT_CLUSTER_ID is required when REDSHIFT_IAM_AUTH is true")
		}
		if cfg.RedshiftCredentialsDuration < 900 || cfg.RedshiftCredentialsDuration > 3600 {
			return nil, fmt.Errorf("invalid REDSHIFT_CREDENTIALS_DURATION: %d (must be between 900 and 3600 seconds)", cfg.RedshiftCredentialsDuration)
		}

		if cfg.RedshiftAssumeRoleARN != "" {
			if !arnRoleRe.MatchString(cfg.RedshiftAssumeRoleARN) {
				return nil, fmt.Errorf("invalid REDSHIFT_ASSUME_ROLE_ARN: %q (must be in format: arn:aws:iam::{account-id}:role/{role-name})", cfg.RedshiftAssumeRoleARN)
			}
			if cfg.RedshiftAssumeRoleDuration < 900 || cfg.RedshiftAssumeRoleDuration > 43200 {
				return nil, fmt.Errorf("invalid REDSHIFT_ASSUME_ROLE_DURATION: %d (must be between 900 and 43200 seconds)", cfg.RedshiftAssumeRoleDuration)
			}
			if cfg.RedshiftAssumeRoleDuration < cfg.RedshiftCredentialsDuration {
				return nil, fmt.Errorf("REDSHIFT_ASSUME_ROLE_DURATION (%d) must be >= REDSHIFT_CREDENTIALS_DURATION (%d)", cfg.RedshiftAssumeRoleDuration, cfg.RedshiftCredentialsDuration)
			}
			if cfg.RedshiftAssumeRoleSessionName == "" {
				hostname, err := os.Hostname()
				if err != nil || hostname == "" {
					hostname = "unknown"
				}
				cfg.RedshiftAssumeRoleSessionName = fmt.Sprintf("pgproxy-redshift-%s-%d", hostname, os.Getpid())
			}
		}

		if cfg.RedshiftAssumeRoleExternalID != "" && cfg.RedshiftAssumeRoleARN == "" {
			return nil, fmt.Errorf("REDSHIFT_ASSUME_ROLE_EXTERNAL_ID requires REDSHIFT_ASSUME_ROLE_ARN to be set")
		}
	}

	switch cfg.RedshiftSSLMode {
	case "", "require", "verify-ca", "verify-full":
	default:
		return nil, fmt.Errorf("invalid REDSHIFT_SSLMODE: %q (must be require, verify-ca or verify-full; Redshift IAM credentials are never sent without TLS)", cfg.RedshiftSSLMode)
	}

	return cfg, nil
}

// Values of MASKING_UNSAFE_MODE and ANALYSIS_FAILURE_MODE.
const (
	MaskingUnsafeAllow  = "allow"
	MaskingUnsafeRefuse = "refuse"
	AnalysisFailOpen    = "open"
	AnalysisFailClosed  = "closed"
)

// validateRoleSettings parses OIDC_ROLE_MAP and checks the per-user role
// settings belong together.
func validateRoleSettings(cfg *Config) error {
	rawMap := strings.TrimSpace(os.Getenv("OIDC_ROLE_MAP"))
	if rawMap != "" {
		cfg.OIDCRoleMap = make(map[string]string)
		for _, pair := range splitAndTrim(rawMap) {
			k, v, ok := strings.Cut(pair, "=")
			k, v = strings.TrimSpace(k), strings.TrimSpace(v)
			if !ok || k == "" || v == "" {
				return fmt.Errorf("invalid OIDC_ROLE_MAP entry %q (must be claimvalue=pgrole)", pair)
			}
			cfg.OIDCRoleMap[k] = v
		}
	}
	for _, r := range cfg.OIDCAllowedPGRoles {
		if strings.ContainsRune(r, 0) || len(r) > 63 {
			return fmt.Errorf("invalid role %q in OIDC_ALLOWED_PG_ROLES", r)
		}
	}
	if cfg.OIDCRoleClaim == "" {
		if len(cfg.OIDCRoleMap) > 0 || len(cfg.OIDCAllowedPGRoles) > 0 {
			return fmt.Errorf("OIDC_ROLE_MAP and OIDC_ALLOWED_PG_ROLES require OIDC_ROLE_CLAIM")
		}
		return nil
	}
	if !cfg.AuthEnabled {
		return fmt.Errorf("OIDC_ROLE_CLAIM requires OIDC_AUTH=true")
	}
	if len(cfg.OIDCAllowedPGRoles) == 0 {
		return fmt.Errorf("OIDC_ALLOWED_PG_ROLES is required when OIDC_ROLE_CLAIM is set")
	}
	return nil
}

const (
	// DefaultValkeyMaxValueBytes is the default VALKEY_MAX_VALUE_BYTES.
	DefaultValkeyMaxValueBytes = 64 << 20

	// MinValkeyHMACKeyBytes is the shortest VALKEY_HMAC_KEY accepted.
	MinValkeyHMACKeyBytes = 32

	// MaxValkeyHMACPreviousKeys is the most previous HMAC keys accepted.
	// Matches vstore.MaxPreviousHMACKeys.
	MaxValkeyHMACPreviousKeys = 8
)

// loadValkeyCacheSettings fills in and validates VALKEY_KEY_PREFIX,
// VALKEY_HMAC_KEY / VALKEY_HMAC_KEY_FILE, VALKEY_HMAC_PREVIOUS_KEYS /
// VALKEY_HMAC_PREVIOUS_KEYS_FILE and VALKEY_MAX_VALUE_BYTES.
func loadValkeyCacheSettings(cfg *Config) error {
	if cfg.ValkeyKeyPrefix == "" {
		cfg.ValkeyKeyPrefix = DefaultValkeyKeyPrefix(cfg.BackendURL)
	} else if strings.ContainsAny(cfg.ValkeyKeyPrefix, "*?[]\\ \t\r\n") {
		// The prefix is used as a SCAN MATCH pattern when flushing, where
		// these characters are wildcards or escapes.
		return fmt.Errorf("invalid VALKEY_KEY_PREFIX: %q (must not contain *, ?, [, ], \\ or whitespace)", cfg.ValkeyKeyPrefix)
	}

	if cfg.ValkeyMaxValueBytes < 1024 {
		return fmt.Errorf("invalid VALKEY_MAX_VALUE_BYTES: %d (must be at least 1024)", cfg.ValkeyMaxValueBytes)
	}

	key := os.Getenv("VALKEY_HMAC_KEY")
	keyFile := strings.TrimSpace(os.Getenv("VALKEY_HMAC_KEY_FILE"))
	switch {
	case key != "" && keyFile != "":
		return fmt.Errorf("set only one of VALKEY_HMAC_KEY and VALKEY_HMAC_KEY_FILE")
	case keyFile != "":
		data, err := os.ReadFile(keyFile) //nolint:gosec // path comes from operator configuration
		if err != nil {
			return fmt.Errorf("cannot read VALKEY_HMAC_KEY_FILE: %w", err)
		}
		// A trailing newline from an editor or `echo` is not part of the key.
		key = strings.TrimRight(string(data), "\r\n")
		if key == "" {
			return fmt.Errorf("VALKEY_HMAC_KEY_FILE is empty")
		}
	}
	if key != "" {
		if len(key) < MinValkeyHMACKeyBytes {
			return fmt.Errorf("VALKEY_HMAC_KEY must be at least %d bytes, got %d", MinValkeyHMACKeyBytes, len(key))
		}
		cfg.ValkeyHMACKey = []byte(key)
	}

	prev, err := loadValkeyHMACPreviousKeys()
	if err != nil {
		return err
	}
	if len(prev) > 0 && cfg.ValkeyHMACKey == nil {
		return fmt.Errorf("VALKEY_HMAC_PREVIOUS_KEYS requires VALKEY_HMAC_KEY or VALKEY_HMAC_KEY_FILE")
	}
	for i, p := range prev {
		if string(p) == key {
			return fmt.Errorf("VALKEY_HMAC_PREVIOUS_KEYS entry %d is the current VALKEY_HMAC_KEY", i+1)
		}
	}
	cfg.ValkeyHMACPreviousKeys = prev
	return nil
}

// loadValkeyHMACPreviousKeys reads VALKEY_HMAC_PREVIOUS_KEYS (comma
// separated) or VALKEY_HMAC_PREVIOUS_KEYS_FILE (one key per line). Spaces
// around a key and blank lines in the file are ignored. Error messages name
// entries by position, never by value.
func loadValkeyHMACPreviousKeys() ([][]byte, error) {
	raw := os.Getenv("VALKEY_HMAC_PREVIOUS_KEYS")
	file := strings.TrimSpace(os.Getenv("VALKEY_HMAC_PREVIOUS_KEYS_FILE"))
	var entries []string
	switch {
	case raw != "" && file != "":
		return nil, fmt.Errorf("set only one of VALKEY_HMAC_PREVIOUS_KEYS and VALKEY_HMAC_PREVIOUS_KEYS_FILE")
	case file != "":
		data, err := os.ReadFile(file) //nolint:gosec // path comes from operator configuration
		if err != nil {
			return nil, fmt.Errorf("cannot read VALKEY_HMAC_PREVIOUS_KEYS_FILE: %w", err)
		}
		for _, line := range strings.Split(string(data), "\n") {
			if line = strings.TrimSpace(line); line != "" {
				entries = append(entries, line)
			}
		}
		if len(entries) == 0 {
			return nil, fmt.Errorf("VALKEY_HMAC_PREVIOUS_KEYS_FILE is empty")
		}
	case strings.TrimSpace(raw) != "":
		for i, e := range strings.Split(raw, ",") {
			e = strings.TrimSpace(e)
			if e == "" {
				return nil, fmt.Errorf("VALKEY_HMAC_PREVIOUS_KEYS entry %d is empty", i+1)
			}
			entries = append(entries, e)
		}
	}
	if len(entries) > MaxValkeyHMACPreviousKeys {
		return nil, fmt.Errorf("VALKEY_HMAC_PREVIOUS_KEYS has %d keys, at most %d are allowed", len(entries), MaxValkeyHMACPreviousKeys)
	}
	var keys [][]byte
	seen := make(map[string]bool, len(entries))
	for i, e := range entries {
		if len(e) < MinValkeyHMACKeyBytes {
			return nil, fmt.Errorf("VALKEY_HMAC_PREVIOUS_KEYS entry %d must be at least %d bytes, got %d", i+1, MinValkeyHMACKeyBytes, len(e))
		}
		if seen[e] {
			return nil, fmt.Errorf("VALKEY_HMAC_PREVIOUS_KEYS entry %d is a duplicate", i+1)
		}
		seen[e] = true
		keys = append(keys, []byte(e))
	}
	return keys, nil
}

// DefaultValkeyKeyPrefix returns the Valkey key prefix used when
// VALKEY_KEY_PREFIX is not set: "pgproxy:" followed by the backend's host and
// port, for example "pgproxy:db.prod.internal:5432:". Database names repeat
// across environments, the backend address does not, so a dev and a prod
// proxy sharing one Valkey cluster keep separate entries. When the backend
// URL has no parsable host, a hash of it is used instead.
func DefaultValkeyKeyPrefix(backendURL string) string {
	identity := backendURL
	if u, err := url.Parse(backendURL); err == nil {
		if u.Hostname() != "" {
			port := u.Port()
			if port == "" {
				port = "5432"
			}
			return "pgproxy:" + net.JoinHostPort(strings.ToLower(u.Hostname()), port) + ":"
		}
		// No host (a Unix socket, say): hash the URL without its
		// credentials, so a password rotation does not change the prefix.
		u.User = nil
		identity = u.String()
	}
	sum := sha256.Sum256([]byte(identity))
	return "pgproxy:" + hex.EncodeToString(sum[:8]) + ":"
}

// validateBackendTLS checks if a database URL has proper TLS verification enabled.
// It requires sslmode=verify-full or sslmode=verify-ca to prevent man-in-the-middle attacks.
// The sslmode query parameter is parsed properly (see SSLModeFromURL): a
// substring such as "application_name=sslmode=verify-full" does not count.
func validateBackendTLS(rawURL, envVar string) error {
	mode, err := SSLModeFromURL(rawURL)
	if err != nil {
		return fmt.Errorf("invalid %s: %w", envVar, err)
	}
	switch mode {
	case "verify-full", "verify-ca":
		return nil
	case "":
		// No sslmode specified - likely using library default which may be insecure
		return fmt.Errorf("%s missing sslmode parameter (add sslmode=verify-full or sslmode=verify-ca, or set REQUIRE_BACKEND_TLS=false to allow it)", envVar)
	default:
		return fmt.Errorf("%s has insecure TLS setting: sslmode=%s (use sslmode=verify-full or sslmode=verify-ca, or set REQUIRE_BACKEND_TLS=false to allow it)", envVar, mode)
	}
}

// SSLModeFromURL returns the sslmode query parameter of a postgres:// URL, or
// "" when it is absent. The value is returned as written (pgx and the proxy
// both match it case-sensitively). A URL that repeats sslmode with different
// values is an error: pgx uses the first occurrence and other parsers the
// last, so the setting would be ambiguous.
//
// Errors never include the URL, which may contain a password.
func SSLModeFromURL(rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", fmt.Errorf("cannot parse connection URL")
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return "", fmt.Errorf("cannot parse connection URL query")
	}
	modes := q["sslmode"]
	if len(modes) == 0 {
		return "", nil
	}
	for _, m := range modes[1:] {
		if m != modes[0] {
			return "", fmt.Errorf("sslmode is specified more than once with different values")
		}
	}
	return modes[0], nil
}

func getEnvOrDefault(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

// envParser reads typed environment variables strictly. Unset or empty
// variables yield the default; anything that does not parse is recorded as an
// error naming the variable, so a typo such as REQUIRE_BACKEND_TLS=yes fails
// startup instead of silently meaning false.
type envParser struct {
	errs []error
}

// boolean parses key with strconv.ParseBool (1, t, T, TRUE, true, True,
// 0, f, F, FALSE, false, False). Surrounding whitespace is ignored.
func (p *envParser) boolean(key string, defaultValue bool) bool {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return defaultValue
	}
	v, err := strconv.ParseBool(raw)
	if err != nil {
		p.errs = append(p.errs, fmt.Errorf("invalid %s: %q (must be a boolean such as true/false or 1/0)", key, raw))
		return defaultValue
	}
	return v
}

// integer parses key as a base-10 integer.
func (p *envParser) integer(key string, defaultValue int) int {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return defaultValue
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		p.errs = append(p.errs, fmt.Errorf("invalid %s: %q (must be an integer)", key, raw))
		return defaultValue
	}
	return v
}

// duration parses key with time.ParseDuration (e.g. "30m", "1h30m").
func (p *envParser) duration(key string, defaultValue time.Duration) time.Duration {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return defaultValue
	}
	v, err := time.ParseDuration(raw)
	if err != nil {
		p.errs = append(p.errs, fmt.Errorf("invalid %s: %q (must be a duration such as 30m or 1h)", key, raw))
		return defaultValue
	}
	return v
}

// err returns all parse errors joined, or nil.
func (p *envParser) err() error {
	return errors.Join(p.errs...)
}

// parseCIDRList parses a comma-separated list of CIDRs; a bare IP means that
// single address.
func parseCIDRList(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, item := range splitAndTrim(s) {
		if !strings.Contains(item, "/") {
			addr, err := netip.ParseAddr(item)
			if err != nil {
				return nil, fmt.Errorf("%q is not an IP or CIDR", item)
			}
			addr = addr.Unmap()
			out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
			continue
		}
		pfx, err := netip.ParsePrefix(item)
		if err != nil {
			return nil, fmt.Errorf("%q is not an IP or CIDR", item)
		}
		out = append(out, pfx.Masked())
	}
	return out, nil
}

// parseSchemaList parses a comma-separated list of schemas
// "all" or empty string means all user schemas
func parseSchemaList(s string) []string {
	if s == "" || strings.ToLower(strings.TrimSpace(s)) == "all" {
		return nil // nil means all schemas
	}
	parts := strings.Split(s, ",")
	schemas := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			schemas = append(schemas, p)
		}
	}
	return schemas
}

// String returns a string representation of the config
func (c *Config) String() string {
	return fmt.Sprintf(
		"Config{ListenAddr: %s, Mode: %s, DatabaseType: %s, ReporterType: %s, ValkeyURL: %s, LogLevel: %s, LogFormat: %s}",
		c.ListenAddr, c.Mode, c.DatabaseType, c.ReporterType, maskURL(c.ValkeyURL), c.LogLevel, c.LogFormat,
	)
}

func maskURL(url string) string {
	if url == "" {
		return "(not set)"
	}
	return "(set)"
}

// RedactURL returns rawURL with any password replaced by "xxxxx", keeping the
// scheme, user, host, path and query so the value is still useful in logs.
// A comma-separated list (Valkey cluster endpoints) is redacted element by
// element. If any element cannot be parsed the whole value is replaced by the
// same "(set)"/"(not set)" marker as String(), so a secret is never logged
// verbatim.
func RedactURL(rawURL string) string {
	if strings.TrimSpace(rawURL) == "" {
		return maskURL("")
	}
	parts := strings.Split(rawURL, ",")
	for i, part := range parts {
		u, err := url.Parse(strings.TrimSpace(part))
		if err != nil || u.Host == "" {
			return maskURL(rawURL)
		}
		parts[i] = u.Redacted()
	}
	return strings.Join(parts, ",")
}

// IsValidIdentifier checks if a string is a valid SQL identifier.
// Valid identifiers start with a letter or underscore, followed by
// letters, digits, or underscores. This prevents SQL injection when
// identifiers must be interpolated into queries.
func IsValidIdentifier(s string) bool {
	if s == "" {
		return false
	}
	// PostgreSQL identifiers have a max length of 63 bytes
	if len(s) > 63 {
		return false
	}
	return validIdentifierRe.MatchString(s)
}

// splitAndTrim splits a string by comma and trims whitespace from each part.
func splitAndTrim(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	result := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			result = append(result, trimmed)
		}
	}
	return result
}

// fixPasswordEncoding ensures that usernames and passwords in PostgreSQL connection URLs are properly URL-encoded.
// Both usernames and passwords may contain special characters that must be percent-encoded.
// This code does not handle colons (:) or at symbols (@) in usernames even though they are legal.
// This function parses the URL, validates and encodes both components, and reconstructs the URL.
//
// URL format: postgres://user:password@host:port/database?params
//
// PostgreSQL username constraints:
// - Must start with a letter [a-z, A-Z] or underscore
// - Special characters (including spaces) must be URL-encoded
//
// PostgreSQL password constraints:
// - CANNOT contain '@', '"', or '/' characters (these will be rejected)
// - Other special characters must be URL-encoded
func fixPasswordEncoding(pgURL string) (string, error) {
	if pgURL == "" {
		return "", nil
	}

	// Find the scheme
	schemeEnd := strings.Index(pgURL, "://")
	if schemeEnd == -1 {
		return "", fmt.Errorf("invalid PostgreSQL URL: missing scheme")
	}
	scheme := pgURL[:schemeEnd+3] // Include "://"
	rest := pgURL[schemeEnd+3:]

	// Find the @ symbol that separates credentials from host
	// Note: PostgreSQL passwords cannot contain '@', so there should be at most one @ in the URL
	atIndex := strings.Index(rest, "@")
	if atIndex == -1 {
		// No credentials, return as-is
		return pgURL, nil
	}

	// Check for multiple @ symbols (indicates @ in password, which is forbidden)
	if strings.Contains(rest[atIndex+1:], "@") {
		return "", fmt.Errorf("invalid password: PostgreSQL passwords cannot contain '@' character")
	}

	credentials := rest[:atIndex]
	hostAndRest := rest[atIndex+1:]

	// Split credentials into user:password
	colonIndex := strings.Index(credentials, ":")
	if colonIndex == -1 {
		// No password, only username - validate and encode username
		user := credentials
		if err := validateUsername(user); err != nil {
			return "", err
		}
		encodedUser := url.QueryEscape(user)
		return scheme + encodedUser + "@" + hostAndRest, nil
	}

	user := credentials[:colonIndex]
	password := credentials[colonIndex+1:]

	// Validate username: must start with letter or underscore
	if err := validateUsername(user); err != nil {
		return "", err
	}

	// Validate password: PostgreSQL passwords cannot contain '@', '"', or '/'
	if strings.ContainsAny(password, `@"/`) {
		return "", fmt.Errorf("invalid password: PostgreSQL passwords cannot contain '@', '\"', or '/' characters")
	}

	// URL-encode both username and password
	// We need to encode special URL characters: '?', '&', '#', '=', '%', spaces, etc.
	encodedUser := url.QueryEscape(user)
	encodedPassword := url.QueryEscape(password)

	// Reconstruct the URL
	return scheme + encodedUser + ":" + encodedPassword + "@" + hostAndRest, nil
}

// validateUsername checks if a PostgreSQL username is valid.
// Usernames must start with a letter [a-z, A-Z] or underscore.
func validateUsername(username string) error {
	if username == "" {
		return fmt.Errorf("invalid username: username cannot be empty")
	}

	// Check first character: must be letter or underscore
	firstChar := username[0]
	if (firstChar < 'a' || firstChar > 'z') &&
		(firstChar < 'A' || firstChar > 'Z') &&
		firstChar != '_' {
		return fmt.Errorf("invalid username: username must start with a letter [a-z, A-Z] or underscore, got '%c'", firstChar)
	}

	return nil
}
