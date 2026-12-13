package config

import (
	"strings"
	"testing"
)

func TestLoadFromEnv_OIDCAudienceRequired(t *testing.T) {
	t.Run("missing audience is an error", func(t *testing.T) {
		t.Setenv("PG_BACKEND_URL", testBackendURL)
		t.Setenv("OIDC_AUTH", "true")
		t.Setenv("OIDC_DISCOVERY_URL", "https://idp.example/.well-known/openid-configuration")
		t.Setenv("OIDC_AUDIENCE", " , ")
		_, err := LoadFromEnv()
		if err == nil || !strings.Contains(err.Error(), "OIDC_AUDIENCE is required when OIDC_AUTH is true") {
			t.Fatalf("expected OIDC_AUDIENCE error, got %v", err)
		}
	})
	t.Run("audience set is accepted", func(t *testing.T) {
		t.Setenv("PG_BACKEND_URL", testBackendURL)
		t.Setenv("OIDC_AUTH", "true")
		t.Setenv("OIDC_DISCOVERY_URL", "https://idp.example/.well-known/openid-configuration")
		t.Setenv("OIDC_AUDIENCE", "pgproxy")
		t.Setenv("ALLOW_JWT_WITHOUT_TLS", "true")
		t.Setenv("OIDC_ALLOWED_ROLES", "*")
		t.Setenv("OIDC_ALLOWED_DATABASES", "*")
		if _, err := LoadFromEnv(); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("not required when auth disabled", func(t *testing.T) {
		t.Setenv("PG_BACKEND_URL", testBackendURL)
		t.Setenv("OIDC_AUTH", "false")
		if _, err := LoadFromEnv(); err != nil {
			t.Fatal(err)
		}
	})
}
