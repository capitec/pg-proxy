package pgauth

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"net/url"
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

	// Load AWS configuration with PostgreSQL region
	awsCfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(cfg.PostgreSQLAWSRegion))
	if err != nil {
		return "", fmt.Errorf("failed to load AWS config: %w", err)
	}

	// If role assumption is configured for PostgreSQL, set up credentials provider
	if cfg.PostgreSQLAssumeRoleARN != "" {
		slog.Info("configuring AWS role assumption for PostgreSQL",
			"role_arn", cfg.PostgreSQLAssumeRoleARN,
			"region", cfg.PostgreSQLAWSRegion,
			"session_name", cfg.PostgreSQLAssumeRoleSessionName,
			"duration_seconds", cfg.PostgreSQLAssumeRoleDuration,
			"has_external_id", cfg.PostgreSQLAssumeRoleExternalID != "",
		)

		// Create STS client with base credentials
		stsClient := sts.NewFromConfig(awsCfg)

		// Create assume role provider with automatic refresh
		provider := stscreds.NewAssumeRoleProvider(stsClient, cfg.PostgreSQLAssumeRoleARN,
			func(o *stscreds.AssumeRoleOptions) {
				o.RoleSessionName = cfg.PostgreSQLAssumeRoleSessionName
				o.Duration = time.Duration(cfg.PostgreSQLAssumeRoleDuration) * time.Second
				if cfg.PostgreSQLAssumeRoleExternalID != "" {
					o.ExternalID = aws.String(cfg.PostgreSQLAssumeRoleExternalID)
				}
			})

		// Reload config with assumed role credentials (keep PostgreSQL region)
		awsCfg, err = awsconfig.LoadDefaultConfig(ctx,
			awsconfig.WithRegion(cfg.PostgreSQLAWSRegion),
			awsconfig.WithCredentialsProvider(provider),
		)
		if err != nil {
			return "", fmt.Errorf("failed to assume role %s: %w", cfg.PostgreSQLAssumeRoleARN, err)
		}

		slog.Info("successfully assumed AWS role for PostgreSQL",
			"role_arn", cfg.PostgreSQLAssumeRoleARN,
			"region", cfg.PostgreSQLAWSRegion,
			"session_name", cfg.PostgreSQLAssumeRoleSessionName,
		)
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

	// IAM tokens are bearer credentials — require full certificate verification
	// so an on-path attacker cannot intercept the token (IPT-002).
	query := u.Query()
	existing := query.Get("sslmode")
	if existing == "" || existing == "disable" || existing == "require" {
		query.Set("sslmode", "verify-full")
	}
	u.RawQuery = query.Encode()

	slog.Debug("IAM authentication applied to connection string",
		"endpoint", endpoint,
		"username", cfg.PostgreSQLIAMUsername,
		"sslmode", query.Get("sslmode"),
	)

	return u.String(), nil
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

	// Parse once to validate and get the base config (no token yet).
	connConfig, err := pgx.ParseConfig(connStr)
	if err != nil {
		return nil, fmt.Errorf("failed to parse connection string: %w", err)
	}

	endpoint := connConfig.Host
	if connConfig.Port != 0 {
		endpoint = fmt.Sprintf("%s:%d", connConfig.Host, connConfig.Port)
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
