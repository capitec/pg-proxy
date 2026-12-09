package pgauth

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"net/url"
	"sync"
	"time"

	"pgproxy/internal/config"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/feature/rds/auth"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// rdsAWSConfigKey identifies the AWS settings an aws.Config was loaded for.
type rdsAWSConfigKey struct {
	region, roleARN, externalID, sessionName string
	duration                                 int
}

var (
	rdsAWSConfigMu    sync.Mutex
	rdsAWSConfigCache = map[rdsAWSConfigKey]aws.Config{}

	// loadRDSAWSConfig loads the AWS config for key. A variable so tests can
	// count loads without real AWS credentials.
	loadRDSAWSConfig = loadRDSAWSConfigFromEnv
)

// rdsAWSConfig returns the AWS config (and so the credentials provider) for
// cfg's PostgreSQL IAM settings, loading it once and reusing it. Its
// Credentials is an aws.CredentialsCache, so credentials and assumed-role
// sessions are refreshed only when they near expiry rather than on every
// new physical connection. Load failures are not cached.
func rdsAWSConfig(ctx context.Context, cfg *config.Config) (aws.Config, error) {
	key := rdsAWSConfigKey{
		region:      cfg.PostgreSQLAWSRegion,
		roleARN:     cfg.PostgreSQLAssumeRoleARN,
		externalID:  cfg.PostgreSQLAssumeRoleExternalID,
		sessionName: cfg.PostgreSQLAssumeRoleSessionName,
		duration:    cfg.PostgreSQLAssumeRoleDuration,
	}

	rdsAWSConfigMu.Lock()
	defer rdsAWSConfigMu.Unlock()
	if awsCfg, ok := rdsAWSConfigCache[key]; ok {
		return awsCfg, nil
	}
	awsCfg, err := loadRDSAWSConfig(ctx, key)
	if err != nil {
		return aws.Config{}, err
	}
	rdsAWSConfigCache[key] = awsCfg
	return awsCfg, nil
}

func loadRDSAWSConfigFromEnv(ctx context.Context, key rdsAWSConfigKey) (aws.Config, error) {
	// Load AWS configuration with PostgreSQL region
	awsCfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(key.region))
	if err != nil {
		return aws.Config{}, fmt.Errorf("failed to load AWS config: %w", err)
	}
	if key.roleARN == "" {
		return awsCfg, nil
	}

	slog.Info("configuring AWS role assumption for PostgreSQL",
		"role_arn", key.roleARN,
		"region", key.region,
		"session_name", key.sessionName,
		"duration_seconds", key.duration,
		"has_external_id", key.externalID != "",
	)

	// Assume-role provider with automatic refresh, built from base credentials.
	stsClient := sts.NewFromConfig(awsCfg)
	provider := stscreds.NewAssumeRoleProvider(stsClient, key.roleARN,
		func(o *stscreds.AssumeRoleOptions) {
			o.RoleSessionName = key.sessionName
			o.Duration = time.Duration(key.duration) * time.Second
			if key.externalID != "" {
				o.ExternalID = aws.String(key.externalID)
			}
		})

	// Reload config with assumed role credentials (keep PostgreSQL region)
	awsCfg, err = awsconfig.LoadDefaultConfig(ctx,
		awsconfig.WithRegion(key.region),
		awsconfig.WithCredentialsProvider(provider),
	)
	if err != nil {
		return aws.Config{}, fmt.Errorf("failed to assume role %s: %w", key.roleARN, err)
	}
	return awsCfg, nil
}

// enforceIAMSSLMode upgrades the sslmode of a connection URL carrying an IAM
// token. The token is a bearer credential, so it must never travel without
// TLS or over TLS whose certificate is not verified: disable, allow, prefer,
// require and an unset sslmode all become verify-full. verify-ca and
// verify-full are kept.
func enforceIAMSSLMode(u *url.URL) {
	query := u.Query()
	switch query.Get("sslmode") {
	case "verify-full", "verify-ca":
		// already verified
	default:
		query.Set("sslmode", "verify-full")
	}
	u.RawQuery = query.Encode()
}

// GenerateRDSIAMToken generates an IAM authentication token for RDS/Aurora PostgreSQL.
// The token is valid for 15 minutes and should be used as the password in the connection string.
// Requires TLS connection to the database.
func GenerateRDSIAMToken(ctx context.Context, cfg *config.Config, endpoint string) (string, error) {
	if cfg.PostgreSQLIAMUsername == "" {
		return "", fmt.Errorf("PG_IAM_USERNAME is required for IAM authentication")
	}
	if cfg.PostgreSQLAWSRegion == "" {
		return "", fmt.Errorf("PG_AWS_REGION is required for IAM authentication")
	}

	awsCfg, err := rdsAWSConfig(ctx, cfg)
	if err != nil {
		return "", err
	}

	// Generate RDS IAM auth token
	// The endpoint should be in the format: hostname:port
	token, err := auth.BuildAuthToken(ctx, endpoint, cfg.PostgreSQLAWSRegion, cfg.PostgreSQLIAMUsername, awsCfg.Credentials)
	if err != nil {
		return "", fmt.Errorf("failed to generate RDS IAM auth token: %w", err)
	}

	slog.Debug("generated RDS IAM auth token",
		"endpoint", endpoint,
		"username", cfg.PostgreSQLIAMUsername,
		"region", cfg.PostgreSQLAWSRegion,
		"assumed_role", cfg.PostgreSQLAssumeRoleARN != "",
	)

	return token, nil
}

// ApplyIAMAuthToConnectionString applies IAM authentication to a PostgreSQL connection string.
// It generates an IAM token and modifies the connection string to use it.
// Returns the modified connection string or an error.
func ApplyIAMAuthToConnectionString(ctx context.Context, cfg *config.Config, connStr string) (string, error) {
	if !cfg.PostgreSQLIAMAuth {
		return connStr, nil
	}

	slog.Debug("applying IAM authentication to connection string",
		"username", cfg.PostgreSQLIAMUsername,
		"region", cfg.PostgreSQLAWSRegion,
	)

	// Parse the connection URL to extract host:port
	u, err := url.Parse(connStr)
	if err != nil {
		return "", fmt.Errorf("failed to parse connection URL for IAM auth: %w", err)
	}

	endpoint := u.Host // host:port format
	if endpoint == "" {
		return "", fmt.Errorf("invalid connection URL: missing host")
	}

	// Generate IAM auth token
	token, err := GenerateRDSIAMToken(ctx, cfg, endpoint)
	if err != nil {
		return "", fmt.Errorf("failed to generate RDS IAM auth token: %w", err)
	}

	// Reconstruct the connection URL with IAM token as password and ensure SSL
	u.User = url.UserPassword(cfg.PostgreSQLIAMUsername, token)

	// IAM tokens are bearer credentials — require certificate verification
	// so an on-path attacker cannot intercept the token.
	enforceIAMSSLMode(u)

	slog.Debug("IAM authentication applied to connection string",
		"endpoint", endpoint,
		"username", cfg.PostgreSQLIAMUsername,
		"sslmode", u.Query().Get("sslmode"),
	)

	return u.String(), nil
}

// iamConnConfig parses connStr for use with an IAM token: sslmode is
// upgraded as in ApplyIAMAuthToConnectionString, because the token is sent
// as the password on every new connection. Returns the config and the
// host:port endpoint the token is signed for.
func iamConnConfig(connStr string) (*pgx.ConnConfig, string, error) {
	u, err := url.Parse(connStr)
	if err != nil || u.Host == "" || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		return nil, "", fmt.Errorf("IAM authentication requires a postgres:// connection URL")
	}
	enforceIAMSSLMode(u)

	// Parse once to validate and get the base config (no token yet).
	connConfig, err := pgx.ParseConfig(u.String())
	if err != nil {
		return nil, "", fmt.Errorf("failed to parse connection string: %w", err)
	}

	endpoint := connConfig.Host
	if connConfig.Port != 0 {
		endpoint = fmt.Sprintf("%s:%d", connConfig.Host, connConfig.Port)
	}
	return connConfig, endpoint, nil
}

// OpenDB opens a *sql.DB that refreshes the RDS IAM token on every new physical
// connection. When IAM auth is disabled it behaves identically to sql.Open("pgx", connStr).
// Use this instead of sql.Open for any long-lived pool that connects to RDS.
func OpenDB(ctx context.Context, cfg *config.Config, connStr string) (*sql.DB, error) {
	if !cfg.PostgreSQLIAMAuth {
		db, err := sql.Open("pgx", connStr)
		if err != nil {
			return nil, err
		}
		return db, nil
	}

	connConfig, endpoint, err := iamConnConfig(connStr)
	if err != nil {
		return nil, err
	}

	db := stdlib.OpenDB(*connConfig, stdlib.OptionBeforeConnect(func(ctx context.Context, cc *pgx.ConnConfig) error {
		token, err := GenerateRDSIAMToken(ctx, cfg, endpoint)
		if err != nil {
			return fmt.Errorf("failed to refresh RDS IAM token: %w", err)
		}
		cc.Password = token
		slog.Debug("refreshed RDS IAM token for new connection", "endpoint", endpoint, "username", cfg.PostgreSQLIAMUsername)
		return nil
	}))

	return db, nil
}
