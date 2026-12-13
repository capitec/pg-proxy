package config

import (
	"strings"
	"testing"
	"time"
)

func setJWTEnv(t *testing.T) {
	t.Helper()
	t.Setenv("PG_BACKEND_URL", testBackendURL)
	t.Setenv("OIDC_AUTH", "true")
	t.Setenv("OIDC_DISCOVERY_URL", "https://idp.example/.well-known/openid-configuration")
	t.Setenv("OIDC_AUDIENCE", "pgproxy")
	t.Setenv("ALLOW_JWT_WITHOUT_TLS", "true")
	t.Setenv("OIDC_ALLOWED_ROLES", "*")
	t.Setenv("OIDC_ALLOWED_DATABASES", "*")
}

func TestJWTRequiresClientTLS(t *testing.T) {
	setJWTEnv(t)
	t.Setenv("ALLOW_JWT_WITHOUT_TLS", "")
	if _, err := LoadFromEnv(); err == nil || !strings.Contains(err.Error(), "ALLOW_JWT_WITHOUT_TLS") {
		t.Fatalf("expected a TLS requirement error, got %v", err)
	}
	t.Setenv("ALLOW_JWT_WITHOUT_TLS", "true")
	cfg, err := LoadFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.AllowJWTWithoutTLS {
		t.Fatal("ALLOW_JWT_WITHOUT_TLS not read")
	}
}

func TestPerUserRoleSettings(t *testing.T) {
	t.Run("parsed", func(t *testing.T) {
		setJWTEnv(t)
		t.Setenv("OIDC_ROLE_CLAIM", "groups")
		t.Setenv("OIDC_ROLE_MAP", "analysts=pg_analyst, ops = pg_ops")
		t.Setenv("OIDC_ALLOWED_PG_ROLES", "pg_analyst,pg_ops")
		cfg, err := LoadFromEnv()
		if err != nil {
			t.Fatal(err)
		}
		if cfg.OIDCRoleClaim != "groups" || cfg.OIDCRoleMap["analysts"] != "pg_analyst" || cfg.OIDCRoleMap["ops"] != "pg_ops" || len(cfg.OIDCAllowedPGRoles) != 2 {
			t.Fatalf("unexpected: %+v %+v %+v", cfg.OIDCRoleClaim, cfg.OIDCRoleMap, cfg.OIDCAllowedPGRoles)
		}
	})
	errCases := []struct {
		name string
		env  map[string]string
		want string
	}{
		{"claim without allowlist", map[string]string{"OIDC_ROLE_CLAIM": "groups"}, "OIDC_ALLOWED_PG_ROLES is required"},
		{"allowlist without claim", map[string]string{"OIDC_ALLOWED_PG_ROLES": "r"}, "require OIDC_ROLE_CLAIM"},
		{"bad map entry", map[string]string{"OIDC_ROLE_CLAIM": "g", "OIDC_ALLOWED_PG_ROLES": "r", "OIDC_ROLE_MAP": "nope"}, "invalid OIDC_ROLE_MAP"},
		{"auth disabled", map[string]string{"OIDC_AUTH": "false", "OIDC_ROLE_CLAIM": "g", "OIDC_ALLOWED_PG_ROLES": "r"}, "requires OIDC_AUTH"},
	}
	for _, tc := range errCases {
		t.Run(tc.name, func(t *testing.T) {
			setJWTEnv(t)
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			if _, err := LoadFromEnv(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected %q, got %v", tc.want, err)
			}
		})
	}
}

func TestModeSettings(t *testing.T) {
	t.Setenv("PG_BACKEND_URL", testBackendURL)
	cfg, err := LoadFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MaskingUnsafeMode != MaskingUnsafeAllow || cfg.AnalysisFailureMode != AnalysisFailOpen || cfg.MaxSessionLifetime != 0 {
		t.Fatalf("defaults: %q %q %v", cfg.MaskingUnsafeMode, cfg.AnalysisFailureMode, cfg.MaxSessionLifetime)
	}

	t.Setenv("MASKING_UNSAFE_MODE", "Refuse")
	t.Setenv("ANALYSIS_FAILURE_MODE", "closed")
	t.Setenv("MAX_SESSION_LIFETIME", "8h")
	if cfg, err = LoadFromEnv(); err != nil {
		t.Fatal(err)
	}
	if cfg.MaskingUnsafeMode != MaskingUnsafeRefuse || cfg.AnalysisFailureMode != AnalysisFailClosed || cfg.MaxSessionLifetime != 8*time.Hour {
		t.Fatalf("parsed: %q %q %v", cfg.MaskingUnsafeMode, cfg.AnalysisFailureMode, cfg.MaxSessionLifetime)
	}

	for key, bad := range map[string]string{"MASKING_UNSAFE_MODE": "warn", "ANALYSIS_FAILURE_MODE": "fail-open", "MAX_SESSION_LIFETIME": "-1h"} {
		t.Run(key, func(t *testing.T) {
			t.Setenv(key, bad)
			if _, err := LoadFromEnv(); err == nil || !strings.Contains(err.Error(), key) {
				t.Fatalf("expected an error naming %s, got %v", key, err)
			}
		})
	}
}
