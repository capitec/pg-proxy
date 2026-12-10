// Package main provides a utility to generate Valkey IAM authentication tokens.
// This is useful for testing and debugging ElastiCache IAM authentication.
package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"pgproxy/internal/config"
	"pgproxy/internal/logging"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/joho/godotenv"
)

// awsConfig is a type alias for the AWS SDK config to simplify function signatures
type awsConfig = aws.Config

func main() {
	// Load .env file if it exists. A missing file is normal; any other
	// failure is reported on stderr (stdout carries only the token) and the
	// process environment is used as is.
	if err := godotenv.Load(); err != nil && !errors.Is(err, fs.ErrNotExist) {
		fmt.Fprintf(os.Stderr, "Warning: .env not loaded: %v\n", err)
	}

	// Load configuration
	cfg, err := config.LoadFromEnv()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: failed to load configuration: %v\n", err)
		os.Exit(1)
	}

	// Setup minimal logging (errors only)
	logging.Setup("error", "text")

	ctx := context.Background()

	// Validate required IAM configuration
	if cfg.ValkeyURL == "" {
		fmt.Fprintln(os.Stderr, "Error: VALKEY_URL environment variable is required")
		os.Exit(1)
	}

	if !cfg.ValkeyIAMAuth {
		fmt.Fprintln(os.Stderr, "Error: VALKEY_IAM_AUTH must be set to 'true'")
		os.Exit(1)
	}

	if cfg.ValkeyIAMUsername == "" {
		fmt.Fprintln(os.Stderr, "Error: VALKEY_IAM_USERNAME environment variable is required")
		os.Exit(1)
	}

	if cfg.ValkeyCacheName == "" {
		fmt.Fprintln(os.Stderr, "Error: VALKEY_CACHE_NAME environment variable is required")
		os.Exit(1)
	}

	if cfg.ValkeyAWSRegion == "" {
		fmt.Fprintln(os.Stderr, "Error: VALKEY_AWS_REGION environment variable is required")
		os.Exit(1)
	}

	// Parse Valkey URL to extract host and port
	parsedURL, err := parseValkeyURL(cfg.ValkeyURL)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: invalid VALKEY_URL: %v\n", err)
		os.Exit(1)
	}

	// Load AWS configuration
	awsCfg, err := loadAWSConfig(ctx, cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: failed to load AWS config: %v\n", err)
		os.Exit(1)
	}

	// Generate IAM auth token
	token, err := generateIAMToken(ctx, awsCfg, parsedURL.Host, parsedURL.Port, cfg.ValkeyIAMUsername, cfg.ValkeyCacheName)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: failed to generate IAM token: %v\n", err)
		os.Exit(1)
	}

	// Output token to stdout
	fmt.Println(token)

	// Optional: Log token details to stderr for debugging
	if os.Getenv("DEBUG") == "true" {
		fmt.Fprintf(os.Stderr, "\n=== Token Details ===\n")
		fmt.Fprintf(os.Stderr, "Host: %s\n", parsedURL.Host)
		fmt.Fprintf(os.Stderr, "Port: %s\n", parsedURL.Port)
		fmt.Fprintf(os.Stderr, "Username: %s\n", cfg.ValkeyIAMUsername)
		fmt.Fprintf(os.Stderr, "Cache Name: %s\n", cfg.ValkeyCacheName)
		fmt.Fprintf(os.Stderr, "Region: %s\n", cfg.ValkeyAWSRegion)
		if cfg.ValkeyAssumeRoleARN != "" {
			fmt.Fprintf(os.Stderr, "Assumed Role: %s\n", cfg.ValkeyAssumeRoleARN)
		}
		fmt.Fprintf(os.Stderr, "Token Length: %d bytes\n", len(token))
		fmt.Fprintf(os.Stderr, "====================\n")
	}
}

// valkeyURL holds parsed Valkey connection details
type valkeyURL struct {
	Host string
	Port string
}

// parseValkeyURL extracts host and port from a Valkey URL
func parseValkeyURL(urlStr string) (*valkeyURL, error) {
	// Validate URL starts with redis://
	if !strings.HasPrefix(urlStr, "redis://") {
		return nil, fmt.Errorf("URL must start with redis://")
	}

	// Simple parsing - extract host:port from redis://host:port
	// Skip redis:// prefix
	const prefix = "redis://"
	if len(urlStr) < len(prefix) {
		return nil, fmt.Errorf("invalid URL format")
	}

	remaining := urlStr[len(prefix):]

	// Find the @ symbol (if credentials are present)
	atIndex := -1
	for i, c := range remaining {
		if c == '@' {
			atIndex = i
			break
		}
	}

	if atIndex >= 0 {
		// Skip credentials
		remaining = remaining[atIndex+1:]
	}

	// Find the / or end of string
	slashIndex := len(remaining)
	for i, c := range remaining {
		if c == '/' || c == '?' || c == ',' {
			slashIndex = i
			break
		}
	}

	hostPort := remaining[:slashIndex]

	// Split host:port
	colonIndex := -1
	for i := len(hostPort) - 1; i >= 0; i-- {
		if hostPort[i] == ':' {
			colonIndex = i
			break
		}
	}

	var host, port string
	if colonIndex >= 0 {
		host = hostPort[:colonIndex]
		port = hostPort[colonIndex+1:]
	} else {
		host = hostPort
		port = "6379" // Default Redis port
	}

	return &valkeyURL{
		Host: host,
		Port: port,
	}, nil
}

// loadAWSConfig loads AWS configuration with optional role assumption
func loadAWSConfig(ctx context.Context, cfg *config.Config) (awsConfig, error) {
	// Load base AWS configuration with Valkey region
	awsCfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(cfg.ValkeyAWSRegion))
	if err != nil {
		return awsConfig{}, fmt.Errorf("failed to load AWS config: %w", err)
	}

	// If role assumption is configured for Valkey, set up credentials provider
	if cfg.ValkeyAssumeRoleARN != "" {
		slog.Info("assuming AWS role for Valkey",
			"role_arn", cfg.ValkeyAssumeRoleARN,
			"region", cfg.ValkeyAWSRegion,
		)

		// Create STS client with base credentials
		stsClient := sts.NewFromConfig(awsCfg)

		// Create assume role provider with automatic refresh
		provider := stscreds.NewAssumeRoleProvider(stsClient, cfg.ValkeyAssumeRoleARN,
			func(o *stscreds.AssumeRoleOptions) {
				sessionName := cfg.ValkeyAssumeRoleSessionName
				if sessionName == "" {
					sessionName = "pgproxy-valkey-token-generator"
				}
				o.RoleSessionName = sessionName
				o.Duration = time.Duration(cfg.ValkeyAssumeRoleDuration) * time.Second
				if cfg.ValkeyAssumeRoleExternalID != "" {
					o.ExternalID = &cfg.ValkeyAssumeRoleExternalID
				}
			})

		// Reload config with assumed role credentials
		awsCfg, err = awsconfig.LoadDefaultConfig(ctx,
			awsconfig.WithRegion(cfg.ValkeyAWSRegion),
			awsconfig.WithCredentialsProvider(provider),
		)
		if err != nil {
			return awsConfig{}, fmt.Errorf("failed to assume role %s: %w", cfg.ValkeyAssumeRoleARN, err)
		}

		slog.Info("successfully assumed AWS role for Valkey",
			"role_arn", cfg.ValkeyAssumeRoleARN,
		)
	}

	return awsCfg, nil
}

// generateIAMToken generates an IAM authentication token for ElastiCache/Valkey
func generateIAMToken(ctx context.Context, awsCfg awsConfig, host, port, username, cacheName string) (string, error) {
	// Get AWS credentials
	creds, err := awsCfg.Credentials.Retrieve(ctx)
	if err != nil {
		return "", fmt.Errorf("failed to retrieve AWS credentials: %w", err)
	}

	// ElastiCache IAM auth uses a presigned URL approach
	// We need to sign a request: GET /?Action=connect&User={username}
	//
	// IMPORTANT: Use the cache name (cluster identifier) as the endpoint, NOT the actual host:port.
	// This is ElastiCache's specific requirement - the IAM signature must be generated using the
	// replication group ID (cache name) as the endpoint, even though you connect to the actual
	// cluster endpoint. The signed token is then sent to the real endpoint during AUTH.
	// See: https://docs.aws.amazon.com/AmazonElastiCache/latest/red-ug/auth-iam.html
	endpoint := fmt.Sprintf("http://%s/", cacheName)

	req, err := http.NewRequestWithContext(ctx, "GET", endpoint, nil)
	if err != nil {
		return "", fmt.Errorf("failed to create request: %w", err)
	}

	// Add query parameters for ElastiCache IAM auth
	query := req.URL.Query()
	query.Set("Action", "connect")
	query.Set("User", username)
	query.Set("X-Amz-Expires", "900") // 15 minutes
	req.URL.RawQuery = query.Encode()

	// Add required host header for signing (use cache name as host)
	req.Host = cacheName
	req.Header.Set("Host", cacheName)

	// Create signer and sign the request
	signer := v4.NewSigner()

	// Sign with presigned URL
	// payloadHash is the SHA-256 of empty string for GET requests with no body
	signedURI, _, err := signer.PresignHTTP(ctx, creds, req, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "elasticache", awsCfg.Region, time.Now())
	if err != nil {
		return "", fmt.Errorf("failed to sign request: %w", err)
	}

	// Extract the query string as the token
	// The token format is: {hostname}?Action=connect&User={username}&X-Amz-Algorithm=...&X-Amz-Signature=...
	// Remove the http:// scheme and extract just the host + query string
	token := strings.TrimPrefix(signedURI, "http://")

	return token, nil
}
