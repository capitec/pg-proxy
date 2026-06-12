package cache

import (
	"context"
	"strings"
	"testing"
	"time"

	"pgproxy/internal/config"

	"github.com/alicebob/miniredis/v2"
	"github.com/aws/aws-sdk-go-v2/aws"
)

func setupTestValkey(t *testing.T) (*ValkeyApprovalCache, *miniredis.Miniredis) {
	t.Helper()

	mr, err := miniredis.Run()
	if err != nil {
		t.Fatalf("failed to start miniredis: %v", err)
	}

	cache, err := NewValkeyApprovalCache(context.Background(), ValkeyConfig{
		URL:       "redis://" + mr.Addr(),
		KeyPrefix: "test:",
	})
	if err != nil {
		mr.Close()
		t.Fatalf("failed to create valkey cache: %v", err)
	}

	return cache, mr
}

func TestNewValkeyApprovalCache(t *testing.T) {
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatalf("failed to start miniredis: %v", err)
	}
	defer mr.Close()

	tests := []struct {
		name      string
		cfg       ValkeyConfig
		wantError bool
	}{
		{
			name: "valid connection",
			cfg: ValkeyConfig{
				URL:       "redis://" + mr.Addr(),
				KeyPrefix: "test:",
			},
			wantError: false,
		},
		{
			name: "default prefix",
			cfg: ValkeyConfig{
				URL:       "redis://" + mr.Addr(),
				KeyPrefix: "",
			},
			wantError: false,
		},
		{
			name: "invalid URL",
			cfg: ValkeyConfig{
				URL: "not-a-valid-url",
			},
			wantError: true,
		},
		{
			name: "unreachable host",
			cfg: ValkeyConfig{
				URL: "redis://localhost:59999",
			},
			wantError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cache, err := NewValkeyApprovalCache(context.Background(), tt.cfg)
			if tt.wantError {
				if err == nil {
					t.Error("expected error, got nil")
					if cache != nil {
						_ = cache.Close()
					}
				}
			} else {
				if err != nil {
					t.Errorf("unexpected error: %v", err)
				}
				if cache != nil {
					_ = cache.Close()
				}
			}
		})
	}
}

func TestValkeyApprovalCache_SetAndGet(t *testing.T) {
	cache, mr := setupTestValkey(t)
	defer mr.Close()
	defer func() { _ = cache.Close() }()

	ctx := context.Background()
	fingerprint := "abc123"
	approval := &ApprovedQuery{
		Query:       "SELECT * FROM users",
		Fingerprint: fingerprint,
		Status:      StatusApproved,
		Reason:      "Query looks fine",
		DecidedAt:   time.Now(),
	}

	// Set
	err := cache.Set(ctx, fingerprint, approval, time.Hour)
	if err != nil {
		t.Fatalf("Set() error = %v", err)
	}

	// Get
	result, err := cache.Get(ctx, fingerprint)
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if result == nil {
		t.Fatal("Get() returned nil, expected approval")
	}
	if result.Query != approval.Query {
		t.Errorf("Query = %q, want %q", result.Query, approval.Query)
	}
	if result.Status != approval.Status {
		t.Errorf("Status = %v, want %v", result.Status, approval.Status)
	}
	if result.Reason != approval.Reason {
		t.Errorf("Reason = %q, want %q", result.Reason, approval.Reason)
	}
}

func TestValkeyApprovalCache_GetMiss(t *testing.T) {
	cache, mr := setupTestValkey(t)
	defer mr.Close()
	defer func() { _ = cache.Close() }()

	ctx := context.Background()
	result, err := cache.Get(ctx, "nonexistent")
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if result != nil {
		t.Errorf("Get() = %v, want nil for cache miss", result)
	}
}

func TestValkeyApprovalCache_Exists(t *testing.T) {
	cache, mr := setupTestValkey(t)
	defer mr.Close()
	defer func() { _ = cache.Close() }()

	ctx := context.Background()
	fingerprint := "exists-test"

	// Check non-existent
	exists, err := cache.Exists(ctx, fingerprint)
	if err != nil {
		t.Fatalf("Exists() error = %v", err)
	}
	if exists {
		t.Error("Exists() = true, want false for non-existent key")
	}

	// Set and check
	err = cache.Set(ctx, fingerprint, &ApprovedQuery{Status: StatusApproved}, time.Hour)
	if err != nil {
		t.Fatalf("Set() error = %v", err)
	}

	exists, err = cache.Exists(ctx, fingerprint)
	if err != nil {
		t.Fatalf("Exists() error = %v", err)
	}
	if !exists {
		t.Error("Exists() = false, want true for existing key")
	}
}

func TestValkeyApprovalCache_Delete(t *testing.T) {
	cache, mr := setupTestValkey(t)
	defer mr.Close()
	defer func() { _ = cache.Close() }()

	ctx := context.Background()
	fingerprint := "delete-test"

	// Set
	err := cache.Set(ctx, fingerprint, &ApprovedQuery{Status: StatusApproved}, time.Hour)
	if err != nil {
		t.Fatalf("Set() error = %v", err)
	}

	// Verify exists
	exists, _ := cache.Exists(ctx, fingerprint)
	if !exists {
		t.Fatal("key should exist before delete")
	}

	// Delete
	err = cache.Delete(ctx, fingerprint)
	if err != nil {
		t.Fatalf("Delete() error = %v", err)
	}

	// Verify deleted
	exists, _ = cache.Exists(ctx, fingerprint)
	if exists {
		t.Error("key should not exist after delete")
	}
}

func TestValkeyApprovalCache_Stats(t *testing.T) {
	cache, mr := setupTestValkey(t)
	defer mr.Close()
	defer func() { _ = cache.Close() }()

	ctx := context.Background()

	// Add some entries
	_ = cache.Set(ctx, "fp1", &ApprovedQuery{Status: StatusApproved}, time.Hour)
	_ = cache.Set(ctx, "fp2", &ApprovedQuery{Status: StatusRejected}, time.Hour)
	_ = cache.Set(ctx, "fp3", &ApprovedQuery{Status: StatusApproved, Shunted: true}, time.Hour)

	// Generate some hits and misses
	_, _ = cache.Get(ctx, "fp1")         // hit
	_, _ = cache.Get(ctx, "fp1")         // hit
	_, _ = cache.Get(ctx, "nonexistent") // miss

	stats, err := cache.Stats(ctx)
	if err != nil {
		t.Fatalf("Stats() error = %v", err)
	}

	if stats.TotalQueries != 3 {
		t.Errorf("TotalQueries = %d, want 3", stats.TotalQueries)
	}
	if stats.ApprovedQueries != 2 {
		t.Errorf("ApprovedQueries = %d, want 2", stats.ApprovedQueries)
	}
	if stats.RejectedQueries != 1 {
		t.Errorf("RejectedQueries = %d, want 1", stats.RejectedQueries)
	}
	if stats.ShuntedQueries != 1 {
		t.Errorf("ShuntedQueries = %d, want 1", stats.ShuntedQueries)
	}
	if stats.HitCount != 2 {
		t.Errorf("HitCount = %d, want 2", stats.HitCount)
	}
	if stats.MissCount != 1 {
		t.Errorf("MissCount = %d, want 1", stats.MissCount)
	}
}

func TestValkeyApprovalCache_FlushAll(t *testing.T) {
	cache, mr := setupTestValkey(t)
	defer mr.Close()
	defer func() { _ = cache.Close() }()

	ctx := context.Background()

	// Add entries
	_ = cache.Set(ctx, "fp1", &ApprovedQuery{Status: StatusApproved}, time.Hour)
	_ = cache.Set(ctx, "fp2", &ApprovedQuery{Status: StatusRejected}, time.Hour)

	// Verify they exist
	exists1, _ := cache.Exists(ctx, "fp1")
	exists2, _ := cache.Exists(ctx, "fp2")
	if !exists1 || !exists2 {
		t.Fatal("entries should exist before flush")
	}

	// Flush
	err := cache.FlushAll(ctx)
	if err != nil {
		t.Fatalf("FlushAll() error = %v", err)
	}

	// Verify deleted
	exists1, _ = cache.Exists(ctx, "fp1")
	exists2, _ = cache.Exists(ctx, "fp2")
	if exists1 || exists2 {
		t.Error("entries should not exist after flush")
	}
}

func TestValkeyApprovalCache_TTLExpiry(t *testing.T) {
	cache, mr := setupTestValkey(t)
	defer mr.Close()
	defer func() { _ = cache.Close() }()

	ctx := context.Background()
	fingerprint := "ttl-test"

	// Set with very short TTL
	err := cache.Set(ctx, fingerprint, &ApprovedQuery{Status: StatusApproved}, time.Second)
	if err != nil {
		t.Fatalf("Set() error = %v", err)
	}

	// Should exist immediately
	result, err := cache.Get(ctx, fingerprint)
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if result == nil {
		t.Error("entry should exist immediately after set")
	}

	// Fast-forward time in miniredis
	mr.FastForward(2 * time.Second)

	// Should be expired
	result, err = cache.Get(ctx, fingerprint)
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if result != nil {
		t.Error("entry should be expired after TTL")
	}
}

func TestValkeyApprovalCache_KeyPrefix(t *testing.T) {
	cache, mr := setupTestValkey(t)
	defer mr.Close()
	defer func() { _ = cache.Close() }()

	ctx := context.Background()
	fingerprint := "prefix-test"

	// Set an entry
	err := cache.Set(ctx, fingerprint, &ApprovedQuery{Status: StatusApproved}, time.Hour)
	if err != nil {
		t.Fatalf("Set() error = %v", err)
	}

	// Check that the key has the correct prefix in Redis
	keys := mr.Keys()
	found := false
	for _, k := range keys {
		if k == "test:approval:"+fingerprint {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected key with prefix 'test:approval:', got keys: %v", keys)
	}
}

func TestValkeyApprovalCache_IAMAuthValidation(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name          string
		cfg           ValkeyConfig
		expectedError string
	}{
		{
			name: "IAM auth without AWSConfig",
			cfg: ValkeyConfig{
				URL:         "redis://test.cache.amazonaws.com:6379",
				IAMAuth:     true,
				IAMUsername: "test-user",
				AWSConfig:   nil,
			},
			expectedError: "AWSConfig is required for IAM authentication",
		},
		{
			name: "IAM auth without username",
			cfg: ValkeyConfig{
				URL:       "redis://test.cache.amazonaws.com:6379",
				IAMAuth:   true,
				AWSConfig: &config.Config{ValkeyAWSRegion: "us-east-1"},
			},
			expectedError: "IAMUsername is required for IAM authentication",
		},
		{
			name: "IAM auth without cache name",
			cfg: ValkeyConfig{
				URL:         "redis://test.cache.amazonaws.com:6379",
				IAMAuth:     true,
				IAMUsername: "test-user",
				AWSConfig:   &config.Config{ValkeyAWSRegion: "us-east-1"},
			},
			expectedError: "CacheName is required for IAM authentication",
		},
		{
			name: "IAM auth with malformed URL",
			cfg: ValkeyConfig{
				URL:         "://invalid",
				IAMAuth:     true,
				IAMUsername: "test-user",
				CacheName:   "test-cache",
				AWSConfig:   &config.Config{ValkeyAWSRegion: "us-east-1"},
			},
			expectedError: "invalid valkey URL",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cache, err := NewValkeyApprovalCache(ctx, tt.cfg)
			if err == nil {
				if cache != nil {
					_ = cache.Close()
				}
				t.Errorf("expected error containing %q, got nil", tt.expectedError)
				return
			}
			if !strings.Contains(err.Error(), tt.expectedError) {
				t.Errorf("expected error containing %q, got %q", tt.expectedError, err.Error())
			}
		})
	}
}

func TestGenerateElastiCacheIAMToken_Format(t *testing.T) {
	// This is a basic smoke test to verify the token format
	// We can't test with real AWS credentials, but we can verify the structure

	ctx := context.Background()

	// Mock AWS config with fake credentials
	// Note: This won't connect to real AWS, but tests the token generation logic
	awsCfg := aws.Config{
		Region: "us-east-1",
		Credentials: aws.CredentialsProviderFunc(func(ctx context.Context) (aws.Credentials, error) {
			return aws.Credentials{
				AccessKeyID:     "AKIAIOSFODNN7EXAMPLE",
				SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
				Source:          "test",
			}, nil
		}),
	}

	host := "test.cache.amazonaws.com"
	port := "6379"
	username := "test-user"
	cacheName := "test-cache-cluster"

	token, err := generateElastiCacheIAMToken(ctx, awsCfg, host, port, username, cacheName)
	if err != nil {
		t.Fatalf("generateElastiCacheIAMToken() error = %v", err)
	}

	// Verify token structure
	// Token should start with cacheName/ (the ElastiCache cluster identifier with trailing slash)
	if !strings.HasPrefix(token, cacheName+"/?") {
		t.Errorf("token should start with cache name and slash, got: %s", token[:min(50, len(token))])
	}

	// Verify required parameters are present
	requiredParams := []string{
		"Action=connect",
		"User=" + username,
		"X-Amz-Algorithm=AWS4-HMAC-SHA256",
		"X-Amz-Credential=",
		"X-Amz-Date=",
		"X-Amz-Expires=900",
		"X-Amz-SignedHeaders=host",
		"X-Amz-Signature=",
	}

	for _, param := range requiredParams {
		if !strings.Contains(token, param) {
			t.Errorf("token missing required parameter: %s", param)
		}
	}

	// Verify credential scope format: YYYYMMDD/region/elasticache/aws4_request
	// Note: slashes are URL-encoded as %2F in the query string
	if !strings.Contains(token, "%2Fus-east-1%2Felasticache%2Faws4_request") {
		t.Errorf("token missing correct credential scope with region and service")
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
