package config

import (
	"strings"
	"testing"
)

// Empty OIDC allowlists still allow everything by default (existing
// deployments keep working, with a startup warning); OIDC_REQUIRE_ALLOWLISTS
// makes both mandatory, and "*" is the explicit allow-all.
func TestOIDCRequireAllowlists(t *testing.T) {
	setJWTEnv(t)
	if _, err := LoadFromEnv(); err != nil {
		t.Fatalf("default: %v", err)
	}

	t.Setenv("OIDC_REQUIRE_ALLOWLISTS", "true")
	if _, err := LoadFromEnv(); err == nil || !strings.Contains(err.Error(), "OIDC_ALLOWED_ROLES") {
		t.Fatalf("no roles: err = %v", err)
	}
	t.Setenv("OIDC_ALLOWED_ROLES", "analyst")
	if _, err := LoadFromEnv(); err == nil || !strings.Contains(err.Error(), "OIDC_ALLOWED_DATABASES") {
		t.Fatalf("no databases: err = %v", err)
	}
	t.Setenv("OIDC_ALLOWED_DATABASES", "*")
	cfg, err := LoadFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.OIDCAllowedDatabases) != 0 || len(cfg.OIDCAllowedRoles) != 1 {
		t.Fatalf("roles %v databases %v: \"*\" must mean allow all", cfg.OIDCAllowedRoles, cfg.OIDCAllowedDatabases)
	}
}
