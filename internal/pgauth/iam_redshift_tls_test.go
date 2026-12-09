package pgauth

import (
	"context"
	"errors"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"

	"pgproxy/internal/config"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
)

func TestEnforceRedshiftSSLMode(t *testing.T) {
	tests := []struct {
		name, url, override, want string
	}{
		{"unset becomes verify-full", "postgres://h:5439/dev", "", "verify-full"},
		{"require becomes verify-full", "postgres://h:5439/dev?sslmode=require", "", "verify-full"},
		{"disable becomes verify-full", "postgres://h:5439/dev?sslmode=disable", "", "verify-full"},
		{"prefer becomes verify-full", "postgres://h:5439/dev?sslmode=prefer", "", "verify-full"},
		{"verify-ca kept", "postgres://h:5439/dev?sslmode=verify-ca", "", "verify-ca"},
		{"verify-full kept", "postgres://h:5439/dev?sslmode=verify-full", "", "verify-full"},
		{"override to require", "postgres://h:5439/dev?sslmode=verify-full", "require", "require"},
		{"override to verify-ca", "postgres://h:5439/dev", "verify-ca", "verify-ca"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u, err := url.Parse(tt.url)
			if err != nil {
				t.Fatal(err)
			}
			enforceRedshiftSSLMode(u, tt.override)
			if got := u.Query().Get("sslmode"); got != tt.want {
				t.Errorf("sslmode = %q, want %q", got, tt.want)
			}
		})
	}
}

// fakeRedshiftAWSLoader replaces the Redshift AWS config loader for a test
// and counts loads.
func fakeRedshiftAWSLoader(t *testing.T, fail bool) *atomic.Int64 {
	t.Helper()
	var loads atomic.Int64
	origLoad := loadRedshiftAWSConfig
	redshiftAWSConfigMu.Lock()
	origCache := redshiftAWSConfigCache
	redshiftAWSConfigCache = map[rdsAWSConfigKey]aws.Config{}
	redshiftAWSConfigMu.Unlock()

	loadRedshiftAWSConfig = func(ctx context.Context, key rdsAWSConfigKey) (aws.Config, error) {
		loads.Add(1)
		if fail {
			return aws.Config{}, errors.New("no credentials")
		}
		return aws.Config{
			Region:      key.region,
			Credentials: aws.NewCredentialsCache(credentials.NewStaticCredentialsProvider("AKID", "SECRET", "")),
		}, nil
	}
	t.Cleanup(func() {
		loadRedshiftAWSConfig = origLoad
		redshiftAWSConfigMu.Lock()
		redshiftAWSConfigCache = origCache
		redshiftAWSConfigMu.Unlock()
	})
	return &loads
}

func redshiftTestConfig() *config.Config {
	return &config.Config{
		RedshiftIAMAuth:             true,
		RedshiftIAMUsername:         "dbuser",
		RedshiftAWSRegion:           "eu-west-1",
		RedshiftClusterID:           "my-cluster",
		RedshiftCredentialsDuration: 900,
	}
}

// The AWS config / credentials provider is loaded once and reused, not on
// every request for cluster credentials.
func TestRedshiftAWSConfig_Cached(t *testing.T) {
	loads := fakeRedshiftAWSLoader(t, false)
	cfg := redshiftTestConfig()

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := redshiftAWSConfig(context.Background(), cfg); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if n := loads.Load(); n != 1 {
		t.Fatalf("AWS config loaded %d times, want 1", n)
	}

	// Different role settings get their own entry.
	cfg2 := redshiftTestConfig()
	cfg2.RedshiftAssumeRoleARN = "arn:aws:iam::123456789012:role/other"
	if _, err := redshiftAWSConfig(context.Background(), cfg2); err != nil {
		t.Fatal(err)
	}
	if n := loads.Load(); n != 2 {
		t.Fatalf("AWS config loaded %d times, want 2", n)
	}
}

// A failed load is not cached: the next call tries again.
func TestRedshiftAWSConfig_FailureNotCached(t *testing.T) {
	loads := fakeRedshiftAWSLoader(t, true)
	cfg := redshiftTestConfig()
	for i := 0; i < 2; i++ {
		if _, err := redshiftAWSConfig(context.Background(), cfg); err == nil {
			t.Fatal("expected an error")
		}
	}
	if n := loads.Load(); n != 2 {
		t.Fatalf("loads = %d, want 2", n)
	}
	if _, err := GetRedshiftCredentials(context.Background(), cfg); err == nil {
		t.Fatal("GetRedshiftCredentials: expected the load error")
	}
}
