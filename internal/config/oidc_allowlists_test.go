package config

import (
	"strings"
	"testing"
)

// Since 1.8.0 both OIDC allowlists are mandatory by default ("*" is the
// explicit allow-all); OIDC_REQUIRE_ALLOWLISTS=false lets empty lists allow
// everything, with a startup warning.
func TestOIDCRequireAllowlists(t *testing.T) {
	setJWTEnv(t)
	t.Setenv("OIDC_ALLOWED_ROLES", "")
	t.Setenv("OIDC_ALLOWED_DATABASES", "")
	t.Setenv("OIDC_REQUIRE_ALLOWLISTS", "false")
	if _, err := LoadFromEnv(); err != nil {
		t.Fatalf("opted out: %v", err)
	}

	t.Setenv("OIDC_REQUIRE_ALLOWLISTS", "")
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
