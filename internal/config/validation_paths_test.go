package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// PostgreSQL role names are at most 63 bytes and cannot contain NUL.
func TestAllowedPGRolesRejectsUnusableNames(t *testing.T) {
	setJWTEnv(t)
	t.Setenv("OIDC_ROLE_CLAIM", "groups")
	t.Setenv("OIDC_ALLOWED_PG_ROLES", "pg_ok,"+strings.Repeat("r", 64))
	if _, err := LoadFromEnv(); err == nil || !strings.Contains(err.Error(), "invalid role") {
		t.Errorf("64-byte role: err = %v", err)
	}
	// NUL cannot come from the environment; check the validator directly.
	cfg := &Config{AuthEnabled: true, OIDCRoleClaim: "groups", OIDCAllowedPGRoles: []string{"bad\x00role"}}
	t.Setenv("OIDC_ROLE_MAP", "")
	if err := validateRoleSettings(cfg); err == nil || !strings.Contains(err.Error(), "invalid role") {
		t.Errorf("NUL in role: err = %v", err)
	}

	setJWTEnv(t)
	t.Setenv("OIDC_ROLE_CLAIM", "groups")
	t.Setenv("OIDC_ALLOWED_PG_ROLES", strings.Repeat("r", 63))
	if _, err := LoadFromEnv(); err != nil {
		t.Errorf("63-byte role refused: %v", err)
	}
}

// A key file holding only a newline is an empty key, not "no signing".
func TestValkeyHMACKeyFileOnlyNewline(t *testing.T) {
	setValkeyTestEnv(t)
	f := filepath.Join(t.TempDir(), "hmac")
	if err := os.WriteFile(f, []byte("\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VALKEY_HMAC_KEY_FILE", f)
	if _, err := LoadFromEnv(); err == nil || !strings.Contains(err.Error(), "VALKEY_HMAC_KEY_FILE is empty") {
		t.Errorf("err = %v", err)
	}
}

func TestSSLModeFromURL_UnparseableNeverEchoesURL(t *testing.T) {
	for _, raw := range []string{
		"postgres://user:s3cret@db.example:5432/app\x7f",
		"postgres://user:s3cret@db.example:5432/app?sslmode=%zz",
	} {
		_, err := SSLModeFromURL(raw)
		if err == nil {
			t.Errorf("%q accepted", raw)
			continue
		}
		if strings.Contains(err.Error(), "s3cret") {
			t.Errorf("error echoes the URL: %v", err)
		}
	}
}

func TestParseCIDRList_InvalidPrefix(t *testing.T) {
	for _, in := range []string{"10.0.0.0/33", "10.0.0.0/x"} {
		if _, err := parseCIDRList(in); err == nil || !strings.Contains(err.Error(), "is not an IP or CIDR") {
			t.Errorf("parseCIDRList(%q) err = %v", in, err)
		}
	}
	got, err := parseCIDRList("10.1.2.3/8")
	if err != nil || len(got) != 1 || got[0].String() != "10.0.0.0/8" {
		t.Errorf("prefix not masked: %v %v", got, err)
	}
}
