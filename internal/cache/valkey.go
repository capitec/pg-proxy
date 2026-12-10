package cache

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"pgproxy/internal/cache/vstore"
	"pgproxy/internal/config"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/redis/go-redis/v9"
)

// ValkeyApprovalCache implements ApprovalCache using Valkey/Redis
type ValkeyApprovalCache struct {
	client      redis.UniversalClient // Supports both standalone and cluster modes
	store       *vstore.Store
	keyPrefix   string
	clusterMode bool
}

// ValkeyConfig holds configuration for Valkey connection
type ValkeyConfig struct {
	URL         string // redis://host:port or redis://user:pass@host:port (for cluster: comma-separated list)
	KeyPrefix   string // Prefix for all keys (default: "pgproxy:"); see VALKEY_KEY_PREFIX
	ClusterMode bool   // Enable cluster mode (handles MOVED redirects automatically)

	// IAM Authentication (for AWS ElastiCache)
	IAMAuth     bool           // Enable IAM authentication
	IAMUsername string         // IAM username for authentication
	CacheName   string         // ElastiCache cluster name for IAM token generation (e.g., "afs1-122610477409-pgproxy-npr")
	AWSConfig   *config.Config // Full config for AWS credentials and role assumption

	// TLSSkipVerify disables TLS certificate verification for the Valkey connection.
	// Only for development with self-signed certificates. Never set in production.
	// Configured via VALKEY_TLS_SKIP_VERIFY=true.
	TLSSkipVerify bool

	// HMACKey, when set, signs every value written and verifies every value
	// read; a value that fails is a cache miss. See VALKEY_HMAC_KEY.
	HMACKey []byte

	// PreviousHMACKeys verify values signed before a key rotation; they
	// never sign. See VALKEY_HMAC_PREVIOUS_KEYS.
	PreviousHMACKeys [][]byte

	// MaxValueBytes caps the size of a value read; larger values are a
	// cache miss. Zero means vstore.DefaultMaxValueBytes.
	MaxValueBytes int64
}

// NewValkeyApprovalCache creates a new Valkey-backed approval cache
func NewValkeyApprovalCache(ctx context.Context, cfg ValkeyConfig) (*ValkeyApprovalCache, error) {
	var client redis.UniversalClient
	var err error

	if cfg.IAMAuth {
		// Use IAM authentication for ElastiCache
		client, err = createIAMAuthClient(ctx, cfg)
		if err != nil {
			return nil, err
		}
	} else if cfg.ClusterMode {
		// Use cluster mode (handles MOVED redirects automatically)
		client, err = createClusterClient(cfg)
		if err != nil {
			return nil, err
		}
	} else {
		// Use standard password-based authentication (standalone mode)
		opts, err := redis.ParseURL(cfg.URL)
		if err != nil {
			return nil, fmt.Errorf("invalid valkey URL: %w", stripURL(err))
		}
		// ParseURL sets TLSConfig for rediss://; apply the TLS floor and
		// VALKEY_TLS_SKIP_VERIFY the same way as cluster and IAM modes.
		if opts.TLSConfig != nil {
			opts.TLSConfig.MinVersion = tls.VersionTLS12
			opts.TLSConfig.InsecureSkipVerify = cfg.TLSSkipVerify //nolint:gosec // auditable via VALKEY_TLS_SKIP_VERIFY config
		}
		client = redis.NewClient(opts)
	}

	// Test connection
	if err := client.Ping(ctx).Err(); err != nil {
		return nil, fmt.Errorf("failed to connect to valkey: %w", err)
	}

	store := vstore.New(client, vstore.Options{
		Prefix:           cfg.KeyPrefix,
		HMACKey:          cfg.HMACKey,
		PreviousHMACKeys: cfg.PreviousHMACKeys,
		MaxValueBytes:    cfg.MaxValueBytes,
	})

	slog.Info("valkey cache initialized",
		"iam_auth", cfg.IAMAuth,
		"cluster_mode", cfg.ClusterMode,
		"key_prefix", store.Prefix(),
		"signed_values", store.Signed(),
		"previous_hmac_keys", store.PreviousKeyCount(),
		"max_value_bytes", store.MaxValueBytes(),
	)

	return &ValkeyApprovalCache{
		client:      client,
		store:       store,
		keyPrefix:   store.Prefix(),
		clusterMode: cfg.ClusterMode,
	}, nil
}

// createClusterClient creates a Redis cluster client for handling MOVED redirects
func createClusterClient(cfg ValkeyConfig) (redis.UniversalClient, error) {
	// Parse cluster endpoints (comma-separated or single URL)
	urls := strings.Split(cfg.URL, ",")
	addrs := make([]string, 0, len(urls))

	for _, urlStr := range urls {
		parsedURL, err := url.Parse(strings.TrimSpace(urlStr))
		if err != nil {
			return nil, fmt.Errorf("invalid valkey cluster URL: %w", stripURL(err))
		}

		host := parsedURL.Hostname()
		port := parsedURL.Port()
		if port == "" {
			port = "6379"
		}
		addrs = append(addrs, host+":"+port)
	}

	// Extract credentials from first URL
	firstURL, err := url.Parse(strings.TrimSpace(urls[0]))
	if err != nil {
		return nil, fmt.Errorf("invalid valkey URL: %w", stripURL(err))
	}

	var username, password string
	if firstURL.User != nil {
		username = firstURL.User.Username()
		password, _ = firstURL.User.Password()
	}

	opts := &redis.ClusterOptions{
		Addrs:     addrs,
		Username:  username,
		Password:  password,
		TLSConfig: valkeyTLSConfig(firstURL, cfg.TLSSkipVerify),

		// Cluster-specific settings
		MaxRedirects:   8, // Maximum MOVED/ASK redirects to follow
		ReadOnly:       false,
		RouteByLatency: false,
		RouteRandomly:  false,
	}

	client := redis.NewClusterClient(opts)

	slog.Info("valkey cluster client created",
		"addrs", addrs,
		"max_redirects", opts.MaxRedirects,
		"tls", opts.TLSConfig != nil,
	)

	return client, nil
}

// stripURL removes the URL text from a url.Parse error. The URL may carry a
// password, and these errors are logged.
func stripURL(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

// valkeyTLSConfig returns the TLS configuration implied by a Valkey URL:
// nil for redis://, and for rediss:// a config verifying the server
// certificate against the URL's host (as go-redis's own ParseClusterURL
// does), unless skipVerify is set.
func valkeyTLSConfig(u *url.URL, skipVerify bool) *tls.Config {
	if !strings.EqualFold(u.Scheme, "rediss") {
		return nil
	}
	return &tls.Config{
		MinVersion:         tls.VersionTLS12,
		ServerName:         u.Hostname(),
		InsecureSkipVerify: skipVerify, //nolint:gosec // auditable via VALKEY_TLS_SKIP_VERIFY config
	}
}

// createIAMAuthClient creates a Redis client with IAM authentication for ElastiCache
func createIAMAuthClient(ctx context.Context, cfg ValkeyConfig) (redis.UniversalClient, error) {
	if cfg.AWSConfig == nil {
		return nil, fmt.Errorf("AWSConfig is required for IAM authentication")
	}
	if cfg.IAMUsername == "" {
		return nil, fmt.Errorf("IAMUsername is required for IAM authentication")
	}
	if cfg.CacheName == "" {
		return nil, fmt.Errorf("CacheName is required for IAM authentication")
	}

	// Parse the Valkey URL to extract host and port
	parsedURL, err := url.Parse(cfg.URL)
	if err != nil {
		return nil, fmt.Errorf("invalid valkey URL: %w", stripURL(err))
	}

	host := parsedURL.Hostname()
	port := parsedURL.Port()
	if port == "" {
		port = "6379"
	}

	// Use Valkey-specific AWS region for token generation
	valkeyRegion := cfg.AWSConfig.ValkeyAWSRegion

	// Load AWS configuration with Valkey region
	awsCfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(valkeyRegion))
	if err != nil {
		return nil, fmt.Errorf("failed to load AWS config: %w", err)
	}

	// If role assumption is configured for Valkey, set up credentials provider
	if cfg.AWSConfig.ValkeyAssumeRoleARN != "" {
		slog.Info("configuring AWS role assumption for Valkey",
			"role_arn", cfg.AWSConfig.ValkeyAssumeRoleARN,
			"region", valkeyRegion,
			"session_name", cfg.AWSConfig.ValkeyAssumeRoleSessionName,
			"duration_seconds", cfg.AWSConfig.ValkeyAssumeRoleDuration,
			"has_external_id", cfg.AWSConfig.ValkeyAssumeRoleExternalID != "",
		)

		// Create STS client with base credentials
		stsClient := sts.NewFromConfig(awsCfg)

		// Create assume role provider with automatic refresh
		provider := stscreds.NewAssumeRoleProvider(stsClient, cfg.AWSConfig.ValkeyAssumeRoleARN,
			func(o *stscreds.AssumeRoleOptions) {
				o.RoleSessionName = cfg.AWSConfig.ValkeyAssumeRoleSessionName
				o.Duration = time.Duration(cfg.AWSConfig.ValkeyAssumeRoleDuration) * time.Second
				if cfg.AWSConfig.ValkeyAssumeRoleExternalID != "" {
					o.ExternalID = aws.String(cfg.AWSConfig.ValkeyAssumeRoleExternalID)
				}
			})

		// Reload config with assumed role credentials (keep Valkey region)
		awsCfg, err = awsconfig.LoadDefaultConfig(ctx,
			awsconfig.WithRegion(valkeyRegion),
			awsconfig.WithCredentialsProvider(provider),
		)
		if err != nil {
			return nil, fmt.Errorf("failed to assume role %s: %w", cfg.AWSConfig.ValkeyAssumeRoleARN, err)
		}

		slog.Info("successfully assumed AWS role for Valkey",
			"role_arn", cfg.AWSConfig.ValkeyAssumeRoleARN,
			"region", valkeyRegion,
			"session_name", cfg.AWSConfig.ValkeyAssumeRoleSessionName,
		)
	}

	// Generate IAM auth token
	authToken, err := generateElastiCacheIAMToken(ctx, awsCfg, host, port, cfg.IAMUsername, cfg.CacheName)
	if err != nil {
		return nil, fmt.Errorf("failed to generate IAM auth token: %w", err)
	}

	// Create Redis client with IAM auth token as password
	// IAM auth requires TLS
	opts := &redis.Options{
		Addr:     host + ":" + port,
		Username: cfg.IAMUsername,
		Password: authToken,
		TLSConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: cfg.TLSSkipVerify, //nolint:gosec // auditable via VALKEY_TLS_SKIP_VERIFY config
		},
	}

	// Use CredentialsProvider for automatic token refresh
	opts.CredentialsProvider = func() (username string, password string) {
		// Generate a fresh token on each call
		token, err := generateElastiCacheIAMToken(context.Background(), awsCfg, host, port, cfg.IAMUsername, cfg.CacheName)
		if err != nil {
			slog.Error("failed to refresh IAM auth token", "error", err)
			return cfg.IAMUsername, authToken // Fallback to last known good token
		}
		return cfg.IAMUsername, token
	}

	var client redis.UniversalClient

	// Support both cluster and standalone modes with IAM auth
	if cfg.ClusterMode {
		// Parse cluster endpoints for IAM cluster mode
		urls := strings.Split(cfg.URL, ",")
		addrs := make([]string, 0, len(urls))

		for _, urlStr := range urls {
			parsedURL, err := url.Parse(strings.TrimSpace(urlStr))
			if err != nil {
				return nil, fmt.Errorf("invalid valkey cluster URL: %w", stripURL(err))
			}
			clusterHost := parsedURL.Hostname()
			clusterPort := parsedURL.Port()
			if clusterPort == "" {
				clusterPort = "6379"
			}
			addrs = append(addrs, clusterHost+":"+clusterPort)
		}

		clusterOpts := &redis.ClusterOptions{
			Addrs:        addrs,
			Username:     opts.Username,
			Password:     opts.Password,
			TLSConfig:    opts.TLSConfig,
			MaxRedirects: 8,
		}

		// Use cluster credentials provider
		clusterOpts.CredentialsProvider = func() (username string, password string) {
			token, err := generateElastiCacheIAMToken(context.Background(), awsCfg, host, port, cfg.IAMUsername, cfg.CacheName)
			if err != nil {
				slog.Error("failed to refresh IAM auth token for cluster", "error", err)
				return cfg.IAMUsername, opts.Password
			}
			return cfg.IAMUsername, token
		}

		client = redis.NewClusterClient(clusterOpts)

		slog.Info("valkey IAM cluster authentication configured",
			"addrs", addrs,
			"username", cfg.IAMUsername,
			"region", cfg.AWSConfig.ValkeyAWSRegion,
			"assumed_role", cfg.AWSConfig.ValkeyAssumeRoleARN != "",
		)
	} else {
		// Standalone mode
		client = redis.NewClient(opts)

		slog.Info("valkey IAM authentication configured",
			"host", host,
			"port", port,
			"username", cfg.IAMUsername,
			"region", cfg.AWSConfig.ValkeyAWSRegion,
			"assumed_role", cfg.AWSConfig.ValkeyAssumeRoleARN != "",
		)
	}

	return client, nil
}

// generateElastiCacheIAMToken generates an IAM authentication token for ElastiCache/Valkey
// The token is a signed request valid for 15 minutes using AWS Signature Version 4
func generateElastiCacheIAMToken(ctx context.Context, awsCfg aws.Config, host, port, username, cacheName string) (string, error) {
	// Get AWS credentials
	creds, err := awsCfg.Credentials.Retrieve(ctx)
	if err != nil {
		return "", fmt.Errorf("failed to retrieve AWS credentials: %w", err)
	}

	// ElastiCache IAM auth uses a presigned URL approach
	// We need to sign a request: GET /?Action=connect&User={username}
	// Use the cache name (cluster identifier) as the endpoint for IAM token generation
	endpoint := fmt.Sprintf("http://%s/", cacheName)

	req, err := http.NewRequestWithContext(ctx, "GET", endpoint, nil)
	if err != nil {
		return "", fmt.Errorf("failed to create request: %w", err)
	}

	// Add query parameters for ElastiCache IAM auth
	query := req.URL.Query()
	query.Set("Action", "connect")
	query.Set("User", username)

	// Set expiration to 15 minutes (900 seconds)
	query.Set("X-Amz-Expires", "900")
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

	slog.Debug("generateElastiCacheIAMToken",
		"host", host,
		"port", port,
		"username", username,
		"cache_name", cacheName,
		"region", awsCfg.Region,
		"has_session_token", creds.SessionToken != "",
	)

	return token, nil
}

func (vc *ValkeyApprovalCache) key(fingerprint string) string {
	return vc.keyPrefix + "approval:" + fingerprint
}

func (vc *ValkeyApprovalCache) hitsKey(fingerprint string) string {
	return vc.key(fingerprint) + ":hits"
}

func (vc *ValkeyApprovalCache) statsKey() string {
	return vc.keyPrefix + "stats"
}

// Get retrieves an approval decision by query fingerprint
func (vc *ValkeyApprovalCache) Get(ctx context.Context, fingerprint string) (*ApprovedQuery, error) {
	// Read the value and its remaining TTL in one round trip; the TTL is
	// copied onto the per-fingerprint hit counter below.
	// The read is size-bounded and, with VALKEY_HMAC_KEY, verified: an
	// over-size, unsigned or tampered value is a miss, never an error.
	key := vc.key(fingerprint)
	readPipe := vc.client.Pipeline()
	getCmd := vc.store.GetCmd(ctx, readPipe, key)
	ttlCmd := readPipe.PTTL(ctx, key)
	// When no connection can be obtained, go-redis returns the error from
	// Exec only and leaves the queued commands without one, so the empty
	// GETRANGE result would read as a miss. Errors of commands that did
	// run are checked below.
	if _, err := readPipe.Exec(ctx); err != nil && getCmd.Err() == nil && ttlCmd.Err() == nil && !errors.Is(err, redis.Nil) {
		return nil, fmt.Errorf("valkey get failed: %w", err)
	}

	data, found, err := vc.store.Result(key, getCmd)
	if err != nil {
		return nil, fmt.Errorf("valkey get failed: %w", err)
	}
	if !found {
		// Cache miss - increment miss counter
		vc.client.HIncrBy(ctx, vc.statsKey(), "misses", 1)
		return nil, nil
	}

	var approval ApprovedQuery
	if err := json.Unmarshal(data, &approval); err != nil {
		slog.Warn("cached approval is not valid JSON; treating as a cache miss", "key", key, "error", err)
		vc.client.HIncrBy(ctx, vc.statsKey(), "misses", 1)
		return nil, nil
	}

	// Increment hit counters (non-critical, log errors but don't fail)
	// The ":hits" key expires with the approval it counts, so counters for
	// fingerprints that are no longer cached do not accumulate forever.
	pipe := vc.client.Pipeline()
	pipe.HIncrBy(ctx, vc.statsKey(), "hits", 1)
	pipe.HIncrBy(ctx, vc.hitsKey(fingerprint), "count", 1)
	if ttl, err := ttlCmd.Result(); err == nil && ttl > 0 {
		pipe.PExpire(ctx, vc.hitsKey(fingerprint), ttl)
	}
	if _, err := pipe.Exec(ctx); err != nil {
		slog.Debug("failed to update cache hit stats", "error", err)
	}

	return &approval, nil
}

// Set stores an approval decision
func (vc *ValkeyApprovalCache) Set(ctx context.Context, fingerprint string, approval *ApprovedQuery, ttl time.Duration) error {
	data, err := json.Marshal(approval)
	if err != nil {
		return fmt.Errorf("failed to marshal approval: %w", err)
	}

	if err := vc.store.Set(ctx, vc.key(fingerprint), data, ttl); err != nil {
		return fmt.Errorf("valkey set failed: %w", err)
	}

	// Increment total queries and approved/rejected/shunted counters (non-critical, log errors but don't fail)
	pipe := vc.client.Pipeline()
	if ttl > 0 {
		// Keep an existing hit counter in step with the refreshed approval.
		pipe.Expire(ctx, vc.hitsKey(fingerprint), ttl)
	}
	pipe.HIncrBy(ctx, vc.statsKey(), "total", 1)
	switch approval.Status {
	case StatusApproved:
		pipe.HIncrBy(ctx, vc.statsKey(), "approved", 1)
	case StatusRejected:
		pipe.HIncrBy(ctx, vc.statsKey(), "rejected", 1)
	}
	if approval.Shunted {
		pipe.HIncrBy(ctx, vc.statsKey(), "shunted", 1)
	}
	if _, err := pipe.Exec(ctx); err != nil {
		slog.Debug("failed to update cache stats", "error", err)
	}

	return nil
}

// Exists checks if a fingerprint exists in the cache
func (vc *ValkeyApprovalCache) Exists(ctx context.Context, fingerprint string) (bool, error) {
	exists, err := vc.client.Exists(ctx, vc.key(fingerprint)).Result()
	if err != nil {
		return false, fmt.Errorf("valkey exists failed: %w", err)
	}
	return exists > 0, nil
}

// Delete removes a fingerprint from the cache
func (vc *ValkeyApprovalCache) Delete(ctx context.Context, fingerprint string) error {
	if err := vc.client.Del(ctx, vc.key(fingerprint)).Err(); err != nil {
		return fmt.Errorf("valkey del failed: %w", err)
	}
	return nil
}

// Stats returns cache statistics
func (vc *ValkeyApprovalCache) Stats(ctx context.Context) (*ApprovalCacheStats, error) {
	data, err := vc.client.HGetAll(ctx, vc.statsKey()).Result()
	if err != nil {
		return nil, fmt.Errorf("valkey hgetall failed: %w", err)
	}

	stats := &ApprovalCacheStats{}

	if v, ok := data["total"]; ok {
		scanStat(v, "total", &stats.TotalQueries)
	}
	if v, ok := data["approved"]; ok {
		scanStat(v, "approved", &stats.ApprovedQueries)
	}
	if v, ok := data["rejected"]; ok {
		scanStat(v, "rejected", &stats.RejectedQueries)
	}
	if v, ok := data["hits"]; ok {
		scanStat(v, "hits", &stats.HitCount)
	}
	if v, ok := data["misses"]; ok {
		scanStat(v, "misses", &stats.MissCount)
	}
	if v, ok := data["shunted"]; ok {
		scanStat(v, "shunted", &stats.ShuntedQueries)
	}

	return stats, nil
}

// scanStat parses the stats hash field name into dst. A malformed value
// leaves dst at zero, as before, and is logged.
func scanStat(v, name string, dst *int64) {
	if _, err := fmt.Sscanf(v, "%d", dst); err != nil {
		slog.Warn("valkey approval stats: malformed counter", "field", name, "value", v, "error", err)
	}
}

// FlushAll clears the entire cache (only pgproxy keys)
func (vc *ValkeyApprovalCache) FlushAll(ctx context.Context) error {
	// Find all keys with our prefix
	var cursor uint64
	for {
		keys, nextCursor, err := vc.client.Scan(ctx, cursor, vc.keyPrefix+"*", 100).Result()
		if err != nil {
			return fmt.Errorf("valkey scan failed: %w", err)
		}

		if len(keys) > 0 {
			if err := vc.client.Del(ctx, keys...).Err(); err != nil {
				return fmt.Errorf("valkey del failed: %w", err)
			}
		}

		cursor = nextCursor
		if cursor == 0 {
			break
		}
	}

	return nil
}

// Close closes the Valkey connection
func (vc *ValkeyApprovalCache) Close() error {
	return vc.client.Close()
}

// Client returns the underlying Redis client for reuse
// This allows other components to share the same Valkey connection
func (vc *ValkeyApprovalCache) Client() redis.UniversalClient {
	return vc.client
}

// Store returns the namespaced, size-bounded and (optionally) signed view of
// the Valkey connection. Every other component that caches in Valkey uses it,
// so they all share one prefix, key and limit.
func (vc *ValkeyApprovalCache) Store() *vstore.Store {
	return vc.store
}
