package pgauth

import (
	"context"
	"fmt"
	"log/slog"
	"net/url"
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

	awsCfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(cfg.RedshiftAWSRegion))
	if err != nil {
		return nil, fmt.Errorf("failed to load AWS config: %w", err)
	}

	// Optional cross-account role assumption
	if cfg.RedshiftAssumeRoleARN != "" {
		slog.Info("configuring AWS role assumption for Redshift",
			"role_arn", cfg.RedshiftAssumeRoleARN,
			"region", cfg.RedshiftAWSRegion,
			"session_name", cfg.RedshiftAssumeRoleSessionName,
			"duration_seconds", cfg.RedshiftAssumeRoleDuration,
			"has_external_id", cfg.RedshiftAssumeRoleExternalID != "",
		)

		stsClient := sts.NewFromConfig(awsCfg)
		provider := stscreds.NewAssumeRoleProvider(stsClient, cfg.RedshiftAssumeRoleARN,
			func(o *stscreds.AssumeRoleOptions) {
				o.RoleSessionName = cfg.RedshiftAssumeRoleSessionName
				o.Duration = time.Duration(cfg.RedshiftAssumeRoleDuration) * time.Second
				if cfg.RedshiftAssumeRoleExternalID != "" {
					o.ExternalID = aws.String(cfg.RedshiftAssumeRoleExternalID)
				}
			})

		awsCfg, err = awsconfig.LoadDefaultConfig(ctx,
			awsconfig.WithRegion(cfg.RedshiftAWSRegion),
			awsconfig.WithCredentialsProvider(provider),
		)
		if err != nil {
			return nil, fmt.Errorf("failed to assume role %s: %w", cfg.RedshiftAssumeRoleARN, err)
		}

		slog.Info("successfully assumed AWS role for Redshift",
			"role_arn", cfg.RedshiftAssumeRoleARN,
			"region", cfg.RedshiftAWSRegion,
			"session_name", cfg.RedshiftAssumeRoleSessionName,
		)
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
// TLS is enforced because Redshift requires an encrypted connection when using
// IAM authentication.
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

	// Redshift requires TLS for IAM authentication.
	query := u.Query()
	if query.Get("sslmode") == "" || query.Get("sslmode") == "disable" {
		query.Set("sslmode", "require")
	}
	u.RawQuery = query.Encode()

	slog.Debug("Redshift IAM authentication applied to connection string",
		"cluster", cfg.RedshiftClusterID,
		"host", u.Host,
		"username", creds.Username,
		"sslmode", query.Get("sslmode"),
		"expires_at", creds.Expiry,
	)

	return u.String(), nil
}
