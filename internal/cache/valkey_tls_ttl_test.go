package cache

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

// Cluster mode is the default; it used to drop TLS (and so send the password
// in clear) for rediss:// URLs.
func TestCreateClusterClient_TLSFromRedissURL(t *testing.T) {
	tests := []struct {
		name       string
		url        string
		skipVerify bool
		wantTLS    bool
	}{
		{"rediss enables TLS", "rediss://user:pw@cache.example.com:6380", false, true},
		{"rediss with skip verify", "rediss://user:pw@cache.example.com:6380", true, true},
		{"redis stays plaintext", "redis://user:pw@cache.example.com:6379", false, false},
		{"first URL decides for a list", "rediss://user:pw@a.example.com:6380,rediss://b.example.com:6380", false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := createClusterClient(ValkeyConfig{URL: tt.url, ClusterMode: true, TLSSkipVerify: tt.skipVerify})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = c.Close() }()
			opts := c.(*redis.ClusterClient).Options()

			if opts.Username != "user" || opts.Password != "pw" {
				t.Errorf("credentials not carried: user=%q", opts.Username)
			}
			if (opts.TLSConfig != nil) != tt.wantTLS {
				t.Fatalf("TLSConfig set = %v, want %v", opts.TLSConfig != nil, tt.wantTLS)
			}
			if !tt.wantTLS {
				return
			}
			if opts.TLSConfig.InsecureSkipVerify != tt.skipVerify {
				t.Errorf("InsecureSkipVerify = %v, want %v", opts.TLSConfig.InsecureSkipVerify, tt.skipVerify)
			}
			if opts.TLSConfig.ServerName == "" {
				t.Error("ServerName not set")
			}
		})
	}
}

// The per-fingerprint ":hits" counter must expire with the approval key.
func TestValkeyApprovalCache_HitsKeyExpiresWithApproval(t *testing.T) {
	cache, mr := setupTestValkey(t)
	defer mr.Close()
	defer func() { _ = cache.Close() }()
	ctx := context.Background()

	if err := cache.Set(ctx, "fp", &ApprovedQuery{Status: StatusApproved}, time.Minute); err != nil {
		t.Fatal(err)
	}
	if got, err := cache.Get(ctx, "fp"); err != nil || got == nil {
		t.Fatalf("Get() = %v, %v", got, err)
	}

	hitsKey := cache.hitsKey("fp")
	if !mr.Exists(hitsKey) {
		t.Fatal("hits key not created")
	}
	ttl := mr.TTL(hitsKey)
	if ttl <= 0 || ttl > time.Minute {
		t.Fatalf("hits key TTL = %v, want (0, 1m]", ttl)
	}

	mr.FastForward(2 * time.Minute)
	if mr.Exists(hitsKey) {
		t.Fatal("hits key outlived the approval")
	}
}

// Re-setting an approval refreshes an existing hit counter's TTL.
func TestValkeyApprovalCache_SetRefreshesHitsTTL(t *testing.T) {
	cache, mr := setupTestValkey(t)
	defer mr.Close()
	defer func() { _ = cache.Close() }()
	ctx := context.Background()

	_ = cache.Set(ctx, "fp", &ApprovedQuery{Status: StatusApproved}, 10*time.Second)
	_, _ = cache.Get(ctx, "fp")
	_ = cache.Set(ctx, "fp", &ApprovedQuery{Status: StatusApproved}, time.Hour)

	if ttl := mr.TTL(cache.hitsKey("fp")); ttl <= 10*time.Second {
		t.Fatalf("hits key TTL = %v, want refreshed to ~1h", ttl)
	}
}

// URL parse errors are logged by the caller; they must not echo the password.
func TestValkeyURLErrorsDoNotLeakPassword(t *testing.T) {
	for _, cluster := range []bool{true, false} {
		_, err := NewValkeyApprovalCache(context.Background(), ValkeyConfig{
			URL:         "rediss://user:s3cret@host:notaport",
			ClusterMode: cluster,
		})
		if err == nil {
			t.Fatalf("cluster=%v: expected an error", cluster)
		}
		if strings.Contains(err.Error(), "s3cret") {
			t.Fatalf("cluster=%v: error leaks password: %v", cluster, err)
		}
	}
}
