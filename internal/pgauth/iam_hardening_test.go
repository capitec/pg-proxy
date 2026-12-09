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

// fakeAWSLoader replaces the AWS config loader for a test and counts loads.
func fakeAWSLoader(t *testing.T, fail bool) *atomic.Int64 {
	t.Helper()
	var loads atomic.Int64
	origLoad := loadRDSAWSConfig
	rdsAWSConfigMu.Lock()
	origCache := rdsAWSConfigCache
	rdsAWSConfigCache = map[rdsAWSConfigKey]aws.Config{}
	rdsAWSConfigMu.Unlock()

	loadRDSAWSConfig = func(ctx context.Context, key rdsAWSConfigKey) (aws.Config, error) {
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
		loadRDSAWSConfig = origLoad
		rdsAWSConfigMu.Lock()
		rdsAWSConfigCache = origCache
		rdsAWSConfigMu.Unlock()
	})
	return &loads
}

func iamTestConfig() *config.Config {
	return &config.Config{
		PostgreSQLIAMAuth:     true,
		PostgreSQLIAMUsername: "iam_user",
		PostgreSQLAWSRegion:   "eu-west-1",
	}
}

// The AWS config / credentials provider is loaded once, not on every new
// physical connection.
func TestGenerateRDSIAMToken_CachesAWSConfig(t *testing.T) {
	loads := fakeAWSLoader(t, false)
	cfg := iamTestConfig()

	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tok, err := GenerateRDSIAMToken(context.Background(), cfg, "db.example:5432")
			if err != nil || tok == "" {
				t.Errorf("GenerateRDSIAMToken = %q, %v", tok, err)
			}
		}()
	}
	wg.Wait()
	if n := loads.Load(); n != 1 {
		t.Fatalf("AWS config loaded %d times, want 1", n)
	}

	// Different role settings get their own config.
	cfg2 := iamTestConfig()
	cfg2.PostgreSQLAssumeRoleARN = "arn:aws:iam::123456789012:role/other"
	if _, err := GenerateRDSIAMToken(context.Background(), cfg2, "db.example:5432"); err != nil {
		t.Fatal(err)
	}
	if n := loads.Load(); n != 2 {
		t.Fatalf("AWS config loaded %d times, want 2", n)
	}
}

func TestGenerateRDSIAMToken_DoesNotCacheFailures(t *testing.T) {
	loads := fakeAWSLoader(t, true)
	cfg := iamTestConfig()
	for i := 0; i < 2; i++ {
		if _, err := GenerateRDSIAMToken(context.Background(), cfg, "db.example:5432"); err == nil {
			t.Fatal("expected error")
		}
	}
	if n := loads.Load(); n != 2 {
		t.Fatalf("failed load was cached: %d loads, want 2", n)
	}
}

func TestEnforceIAMSSLMode(t *testing.T) {
	tests := map[string]string{
		"":            "verify-full",
		"disable":     "verify-full",
		"allow":       "verify-full",
		"prefer":      "verify-full",
		"require":     "verify-full",
		"verify-ca":   "verify-ca",
		"verify-full": "verify-full",
	}
	for in, want := range tests {
		raw := "postgres://u@db.example:5432/app"
		if in != "" {
			raw += "?sslmode=" + in
		}
		u, _ := url.Parse(raw)
		enforceIAMSSLMode(u)
		if got := u.Query().Get("sslmode"); got != want {
			t.Errorf("sslmode %q -> %q, want %q", in, got, want)
		}
	}
}

// OpenDB with IAM auth must not send the token without verified TLS.
func TestIAMConnConfig_ForcesVerifiedTLS(t *testing.T) {
	for _, mode := range []string{"", "disable", "allow", "prefer", "require"} {
		raw := "postgres://iam_user@db.example:5432/app"
		if mode != "" {
			raw += "?sslmode=" + mode
		}
		cc, endpoint, err := iamConnConfig(raw)
		if err != nil {
			t.Fatalf("sslmode=%q: %v", mode, err)
		}
		if endpoint != "db.example:5432" {
			t.Errorf("endpoint = %q", endpoint)
		}
		if cc.TLSConfig == nil || cc.TLSConfig.InsecureSkipVerify || cc.TLSConfig.ServerName != "db.example" {
			t.Errorf("sslmode=%q: TLS not verify-full: %+v", mode, cc.TLSConfig)
		}
		for _, fb := range cc.Fallbacks {
			if fb.TLSConfig == nil {
				t.Errorf("sslmode=%q: plaintext fallback present", mode)
			}
		}
	}

	if _, _, err := iamConnConfig("host=db.example user=u sslmode=disable"); err == nil {
		t.Error("keyword/value connection strings should be rejected for IAM auth")
	}
}
