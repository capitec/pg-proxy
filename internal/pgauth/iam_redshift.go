package pgauth

import (
	"context"
	"fmt"
	"log/slog"
	"net/url"
	"sync"
	"time"

	"pgproxy/internal/config"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/redshift"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// RedshiftCredentials holds temporary Redshift credentials returned by GetClusterCredentials.
// The Username will be prefixed with "IAM:" (e.g. "IAM:dbuser") and the Password is
// a short-lived token valid for RedshiftCredentialsDuration seconds.
type RedshiftCredentials struct {
	Username string
	Password string
	Expiry   time.Time
}

var (
	redshiftAWSConfigMu    sync.Mutex
	redshiftAWSConfigCache = map[rdsAWSConfigKey]aws.Config{}

	// loadRedshiftAWSConfig loads the AWS config for key. A variable so
	// tests can count loads without real AWS credentials.
	loadRedshiftAWSConfig = loadRedshiftAWSConfigFromEnv
)

// redshiftAWSConfig returns the AWS config (and so the credentials provider)
// for cfg's Redshift IAM settings, loading it once and reusing it, as
// rdsAWSConfig does for PostgreSQL. Its Credentials is an
// aws.CredentialsCache, so base credentials and assumed-role sessions are
// refreshed only when they near expiry instead of on every new connection.
// Load failures are not cached.
func redshiftAWSConfig(ctx context.Context, cfg *config.Config) (aws.Config, error) {
	key := rdsAWSConfigKey{
		region:      cfg.RedshiftAWSRegion,
		roleARN:     cfg.RedshiftAssumeRoleARN,
		externalID:  cfg.RedshiftAssumeRoleExternalID,
		sessionName: cfg.RedshiftAssumeRoleSessionName,
		duration:    cfg.RedshiftAssumeRoleDuration,
	}

	redshiftAWSConfigMu.Lock()
	defer redshiftAWSConfigMu.Unlock()
	if awsCfg, ok := redshiftAWSConfigCache[key]; ok {
		return awsCfg, nil
	}
	awsCfg, err := loadRedshiftAWSConfig(ctx, key)
	if err != nil {
		return aws.Config{}, err
	}
	redshiftAWSConfigCache[key] = awsCfg
	return awsCfg, nil
}

func loadRedshiftAWSConfigFromEnv(ctx context.Context, key rdsAWSConfigKey) (aws.Config, error) {
	awsCfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(key.region))
	if err != nil {
		return aws.Config{}, fmt.Errorf("failed to load AWS config: %w", err)
	}
	if key.roleARN == "" {
		return awsCfg, nil
	}

	// Optional cross-account role assumption
	slog.Info("configuring AWS role assumption for Redshift",
		"role_arn", key.roleARN,
		"region", key.region,
		"session_name", key.sessionName,
		"duration_seconds", key.duration,
		"has_external_id", key.externalID != "",
	)

	stsClient := sts.NewFromConfig(awsCfg)
	provider := stscreds.NewAssumeRoleProvider(stsClient, key.roleARN,
		func(o *stscreds.AssumeRoleOptions) {
			o.RoleSessionName = key.sessionName
			o.Duration = time.Duration(key.duration) * time.Second
			if key.externalID != "" {
				o.ExternalID = aws.String(key.externalID)
			}
		})

	awsCfg, err = awsconfig.LoadDefaultConfig(ctx,
		awsconfig.WithRegion(key.region),
		awsconfig.WithCredentialsProvider(provider),
	)
	if err != nil {
		return aws.Config{}, fmt.Errorf("failed to assume role %s: %w", key.roleARN, err)
	}
	return awsCfg, nil
}

// GetRedshiftCredentials calls redshift:GetClusterCredentials to obtain temporary
// database credentials for the configured cluster and user.
//
// The returned username is in the form "IAM:<dbuser>" and the password is a
// one-time token. Both must be used together to authenticate the connection.
//
// Requires IAM permission: redshift:GetClusterCredentials on
//
//	arn:aws:redshift:{region}:{account}:dbuser:{cluster-id}/{db-user}
func GetRedshiftCredentials(ctx context.Context, cfg *config.Config) (*RedshiftCredentials, error) {
	if cfg.RedshiftIAMUsername == "" {
		return nil, fmt.Errorf("REDSHIFT_IAM_USERNAME is required for Redshift IAM authentication")
	}
	if cfg.RedshiftAWSRegion == "" {
		return nil, fmt.Errorf("REDSHIFT_AWS_REGION is required for Redshift IAM authentication")
	}
	if cfg.RedshiftClusterID == "" {
		return nil, fmt.Errorf("REDSHIFT_CLUSTER_ID is required for Redshift IAM authentication")
	}

	awsCfg, err := redshiftAWSConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}

	rsClient := redshift.NewFromConfig(awsCfg)

	input := &redshift.GetClusterCredentialsInput{
		ClusterIdentifier: aws.String(cfg.RedshiftClusterID),
		DbUser:            aws.String(cfg.RedshiftIAMUsername),
		DurationSeconds:   aws.Int32(int32(cfg.RedshiftCredentialsDuration)), //nolint:gosec // validated 900-3600
		// AutoCreate=false: never create users on-the-fly; the db user must be pre-provisioned
		AutoCreate: aws.Bool(false),
	}

	// Optionally scope to a specific database for IAM condition-based access control.
	// When set the IAM policy can restrict which databases this user may access via
	// the redshift:DbName condition key.
	if cfg.RedshiftDBName != "" {
		input.DbName = aws.String(cfg.RedshiftDBName)
	}

	out, err := rsClient.GetClusterCredentials(ctx, input)
	if err != nil {
		return nil, fmt.Errorf("failed to call redshift:GetClusterCredentials (cluster=%s, user=%s): %w",
			cfg.RedshiftClusterID, cfg.RedshiftIAMUsername, err)
	}

	expiry := time.Time{}
	if out.Expiration != nil {
		expiry = *out.Expiration
	}

	creds := &RedshiftCredentials{
		Username: aws.ToString(out.DbUser),
		Password: aws.ToString(out.DbPassword),
		Expiry:   expiry,
	}

	slog.Debug("obtained Redshift IAM credentials",
		"cluster", cfg.RedshiftClusterID,
		"requested_user", cfg.RedshiftIAMUsername,
		"returned_user", creds.Username,
		"region", cfg.RedshiftAWSRegion,
		"expiry", expiry,
		"assumed_role", cfg.RedshiftAssumeRoleARN != "",
	)

	return creds, nil
}

// ApplyRedshiftIAMAuthToConnectionString replaces the credentials in connStr with
// temporary IAM credentials obtained from redshift:GetClusterCredentials.
//
// When RedshiftIAMAuth is false the string is returned unchanged (no-op).
// TLS with certificate verification is enforced (see enforceRedshiftSSLMode),
// because the temporary password is a bearer credential.
func ApplyRedshiftIAMAuthToConnectionString(ctx context.Context, cfg *config.Config, connStr string) (string, error) {
	if !cfg.RedshiftIAMAuth {
		return connStr, nil
	}

	slog.Debug("applying Redshift IAM authentication to connection string",
		"cluster", cfg.RedshiftClusterID,
		"username", cfg.RedshiftIAMUsername,
		"region", cfg.RedshiftAWSRegion,
	)

	creds, err := GetRedshiftCredentials(ctx, cfg)
	if err != nil {
		return "", fmt.Errorf("failed to get Redshift IAM credentials: %w", err)
	}

	u, err := url.Parse(connStr)
	if err != nil {
		return "", fmt.Errorf("failed to parse connection URL for Redshift IAM auth: %w", err)
	}

	if u.Host == "" {
		return "", fmt.Errorf("invalid connection URL: missing host")
	}

	// Replace credentials with the temporary IAM username/password.
	// The returned username is "IAM:<dbuser>"; url.UserPassword handles the colon
	// via percent-encoding so the pgx driver receives the correct value.
	u.User = url.UserPassword(creds.Username, creds.Password)

	enforceRedshiftSSLMode(u, cfg.RedshiftSSLMode)
	query := u.Query()

	slog.Debug("Redshift IAM authentication applied to connection string",
		"cluster", cfg.RedshiftClusterID,
		"host", u.Host,
		"username", creds.Username,
		"sslmode", query.Get("sslmode"),
		"expires_at", creds.Expiry,
	)

	return u.String(), nil
}

// enforceRedshiftSSLMode sets the sslmode of a URL that carries Redshift IAM
// credentials. override (REDSHIFT_SSLMODE: require, verify-ca or
// verify-full, validated at startup) wins when set. Otherwise verify-ca and
// verify-full in the URL are kept and anything else becomes verify-full:
// with sslmode=require the server certificate is not checked, so anyone on
// the network path could present their own and collect the credentials.
// verify-full checks the certificate against the system roots, which include
// the Amazon roots Redshift certificates chain to.
func enforceRedshiftSSLMode(u *url.URL, override string) {
	query := u.Query()
	switch {
	case override != "":
		query.Set("sslmode", override)
	case query.Get("sslmode") == "verify-full", query.Get("sslmode") == "verify-ca":
		// already verified
	default:
		query.Set("sslmode", "verify-full")
	}
	u.RawQuery = query.Encode()
}
