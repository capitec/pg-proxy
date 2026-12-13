package config

import (
	"strings"
	"testing"
	"time"
)

const testBackendURL = "postgres://testuser:testpass@localhost:5433/testdb?sslmode=verify-full"

func TestEnvParserDuration(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		def     time.Duration
		want    time.Duration
		wantErr bool
	}{
		{"valid 30 minutes", "30m", time.Hour, 30 * time.Minute, false},
		{"valid 2h30m", "2h30m", time.Hour, 2*time.Hour + 30*time.Minute, false},
		{"empty returns default", "", 2 * time.Hour, 2 * time.Hour, false},
		{"whitespace returns default", "  ", 2 * time.Hour, 2 * time.Hour, false},
		{"invalid format is an error", "invalid", 3 * time.Hour, 3 * time.Hour, true},
		{"bare number is an error", "60", time.Hour, time.Hour, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("PGPROXY_TEST_DURATION", tt.input)
			p := &envParser{}
			got := p.duration("PGPROXY_TEST_DURATION", tt.def)
			if got != tt.want {
				t.Errorf("got %v, want %v", got, tt.want)
			}
			if (p.err() != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", p.err(), tt.wantErr)
			}
			if tt.wantErr && !strings.Contains(p.err().Error(), "PGPROXY_TEST_DURATION") {
				t.Errorf("error should name the variable: %v", p.err())
			}
		})
	}
}

func TestEnvParserBoolean(t *testing.T) {
	tests := []struct {
		input   string
		def     bool
		want    bool
		wantErr bool
	}{
		{"", false, false, false},
		{"", true, true, false},
		{"true", false, true, false},
		{"TRUE", false, true, false},
		{"True", false, true, false},
		{"1", false, true, false},
		{"t", false, true, false},
		{"false", true, false, false},
		{"FALSE", true, false, false},
		{"0", true, false, false},
		{" true ", false, true, false},
		{"yes", false, false, true},
		{"on", true, true, true},
		{"enabled", false, false, true},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			t.Setenv("PGPROXY_TEST_BOOL", tt.input)
			p := &envParser{}
			got := p.boolean("PGPROXY_TEST_BOOL", tt.def)
			if got != tt.want {
				t.Errorf("boolean(%q, %v) = %v, want %v", tt.input, tt.def, got, tt.want)
			}
			if (p.err() != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", p.err(), tt.wantErr)
			}
		})
	}
}

func TestEnvParserInteger(t *testing.T) {
	tests := []struct {
		input   string
		want    int
		wantErr bool
	}{
		{"", 60, false},
		{"120", 120, false},
		{" 7 ", 7, false},
		{"-3", -3, false},
		{"abc", 60, true},
		{"1.5", 60, true},
		{"10k", 60, true},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			t.Setenv("PGPROXY_TEST_INT", tt.input)
			p := &envParser{}
			got := p.integer("PGPROXY_TEST_INT", 60)
			if got != tt.want {
				t.Errorf("integer(%q) = %d, want %d", tt.input, got, tt.want)
			}
			if (p.err() != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", p.err(), tt.wantErr)
			}
		})
	}
}

// Previously anything other than the exact string "true" silently meant
// false, so REQUIRE_BACKEND_TLS=1 turned the check off.
func TestLoadFromEnv_BooleanAcceptsOneAndRejectsGarbage(t *testing.T) {
	t.Run("REQUIRE_BACKEND_TLS=1 enables the check", func(t *testing.T) {
		t.Setenv("PG_BACKEND_URL", "postgres://u:p@localhost:5433/db?sslmode=disable")
		t.Setenv("REQUIRE_BACKEND_TLS", "1")
		_, err := LoadFromEnv()
		if err == nil || !strings.Contains(err.Error(), "insecure TLS setting") {
			t.Fatalf("expected backend TLS validation error, got %v", err)
		}
	})
	t.Run("REQUIRE_BACKEND_TLS=yes is a startup error", func(t *testing.T) {
		t.Setenv("PG_BACKEND_URL", testBackendURL)
		t.Setenv("REQUIRE_BACKEND_TLS", "yes")
		_, err := LoadFromEnv()
		if err == nil || !strings.Contains(err.Error(), "REQUIRE_BACKEND_TLS") {
			t.Fatalf("expected error naming REQUIRE_BACKEND_TLS, got %v", err)
		}
	})
	t.Run("ANALYSIS_ENABLED=0 disables analysis", func(t *testing.T) {
		t.Setenv("PG_BACKEND_URL", testBackendURL)
		t.Setenv("ANALYSIS_ENABLED", "0")
		cfg, err := LoadFromEnv()
		if err != nil {
			t.Fatal(err)
		}
		if cfg.AnalysisEnabled {
			t.Error("ANALYSIS_ENABLED=0 should disable analysis")
		}
	})
}

func TestLoadFromEnv_InvalidNumbersAreStartupErrors(t *testing.T) {
	for _, key := range []string{
		"MAX_CONNS_PER_IP_PER_MIN",
		"MAX_MESSAGE_SIZE_MB",
		"PG_ASSUME_ROLE_DURATION",
		"METADATA_CACHE_TTL",
	} {
		t.Run(key, func(t *testing.T) {
			t.Setenv("PG_BACKEND_URL", testBackendURL)
			t.Setenv(key, "not-a-number")
			_, err := LoadFromEnv()
			if err == nil || !strings.Contains(err.Error(), key) {
				t.Fatalf("expected error naming %s, got %v", key, err)
			}
		})
	}
}

func TestLoadFromEnv_DefaultsWhenUnset(t *testing.T) {
	t.Setenv("PG_BACKEND_URL", testBackendURL)
	cfg, err := LoadFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MaxConnsPerIPPerMin != 60 || cfg.MaxMessageSizeMB != 4 || cfg.MetadataCacheTTL != time.Hour {
		t.Errorf("unexpected defaults: %+v", cfg)
	}
	if !cfg.AnalysisEnabled || !cfg.ValkeyClusterMode || !cfg.RequireBackendTLS || !cfg.BackendAuthStrict || !cfg.OIDCRequireAllowlists {
		t.Errorf("unexpected boolean defaults: analysis=%v cluster=%v requireBackendTLS=%v backendAuthStrict=%v oidcRequireAllowlists=%v",
			cfg.AnalysisEnabled, cfg.ValkeyClusterMode, cfg.RequireBackendTLS, cfg.BackendAuthStrict, cfg.OIDCRequireAllowlists)
	}
	if cfg.MaskingUnsafeMode != MaskingUnsafeAllow {
		t.Errorf("MASKING_UNSAFE_MODE default = %q, want allow (an LLM failure must not fail a read)", cfg.MaskingUnsafeMode)
	}
}

// Since 1.8.0 the strict settings are the defaults; each can still be
// turned off explicitly.
func TestLoadFromEnv_StrictDefaultsCanBeTurnedOff(t *testing.T) {
	t.Setenv("PG_BACKEND_URL", "postgres://u:p@localhost:5433/db")
	if _, err := LoadFromEnv(); err == nil || !strings.Contains(err.Error(), "REQUIRE_BACKEND_TLS=false") {
		t.Fatalf("unverified backend by default: err = %v, want a refusal naming REQUIRE_BACKEND_TLS=false", err)
	}
	t.Setenv("PG_BACKEND_URL", "postgres://u:p@localhost:5433/db?sslmode=require")
	if _, err := LoadFromEnv(); err == nil {
		t.Fatal("sslmode=require must be refused by default")
	}
	t.Setenv("REQUIRE_BACKEND_TLS", "false")
	t.Setenv("BACKEND_AUTH_STRICT", "false")
	cfg, err := LoadFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RequireBackendTLS || cfg.BackendAuthStrict {
		t.Fatalf("opt-outs not read: requireBackendTLS=%v backendAuthStrict=%v", cfg.RequireBackendTLS, cfg.BackendAuthStrict)
	}
}

func TestValidateBackendTLS(t *testing.T) {
	tests := []struct {
		name    string
		url     string
		wantErr bool
	}{
		{"verify-full", "postgres://u:p@h:5432/db?sslmode=verify-full", false},
		{"verify-ca", "postgres://u:p@h:5432/db?sslmode=verify-ca", false},
		{"upper case is not a valid sslmode", "postgres://u:p@h:5432/db?sslmode=VERIFY-FULL", true},
		{"disable", "postgres://u:p@h:5432/db?sslmode=disable", true},
		{"require", "postgres://u:p@h:5432/db?sslmode=require", true},
		{"missing", "postgres://u:p@h:5432/db", true},
		{"smuggled in another parameter", "postgres://u:p@h:5432/db?application_name=sslmode=verify-full&sslmode=disable", true},
		{"smuggled without real sslmode", "postgres://u:p@h:5432/db?application_name=sslmode=verify-full", true},
		{"smuggled in path", "postgres://u:p@h:5432/sslmode=verify-full?sslmode=require", true},
		{"repeated with conflicting values", "postgres://u:p@h:5432/db?sslmode=verify-full&sslmode=disable", true},
		{"repeated with conflicting values (reversed)", "postgres://u:p@h:5432/db?sslmode=disable&sslmode=verify-full", true},
		{"repeated with the same value", "postgres://u:p@h:5432/db?sslmode=verify-full&sslmode=verify-full", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateBackendTLS(tt.url, "PG_BACKEND_URL")
			if (err != nil) != tt.wantErr {
				t.Fatalf("validateBackendTLS(%q) err = %v, wantErr %v", tt.url, err, tt.wantErr)
			}
			if err != nil && strings.Contains(err.Error(), ":p@") {
				t.Errorf("error leaks credentials: %v", err)
			}
		})
	}
}

func TestRedactURL(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"", "(not set)"},
		{"rediss://default:s3cret@cache.example:6379/0", "rediss://default:xxxxx@cache.example:6379/0"},
		{"redis://:s3cret@localhost:6379", "redis://:xxxxx@localhost:6379"},
		{"redis://localhost:6379", "redis://localhost:6379"},
		{"not a url s3cret", "(set)"},
		{"rediss://u:s3cret@a:6380,rediss://u:s3cret@b:6380", "rediss://u:xxxxx@a:6380,rediss://u:xxxxx@b:6380"},
		{"rediss://u:s3cret@a:6380,garbage s3cret", "(set)"},
	}
	for _, tt := range tests {
		got := RedactURL(tt.in)
		if got != tt.want {
			t.Errorf("RedactURL(%q) = %q, want %q", tt.in, got, tt.want)
		}
		if strings.Contains(got, "s3cret") {
			t.Errorf("RedactURL(%q) leaked the password: %q", tt.in, got)
		}
	}
}
