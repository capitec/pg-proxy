package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// An unset PORTKEY_CA_CERT_PATH means the system CA pool; a path that is set
// must exist, so a missing file fails startup instead of switching analysis off.
func TestPortkeyCACertPath(t *testing.T) {
	t.Setenv("PG_BACKEND_URL", "postgres://u:p@localhost:5432/db?sslmode=verify-full")
	cfg, err := LoadFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PortkeyCACertPath != "" {
		t.Fatalf("default = %q, want empty (system roots)", cfg.PortkeyCACertPath)
	}

	t.Setenv("PORTKEY_CA_CERT_PATH", filepath.Join(t.TempDir(), "missing.pem"))
	if _, missErr := LoadFromEnv(); missErr == nil || !strings.Contains(missErr.Error(), "PORTKEY_CA_CERT_PATH") {
		t.Fatalf("missing file: err = %v", missErr)
	}

	ca := filepath.Join(t.TempDir(), "ca.pem")
	if werr := os.WriteFile(ca, []byte("x"), 0o600); werr != nil {
		t.Fatal(werr)
	}
	t.Setenv("PORTKEY_CA_CERT_PATH", ca)
	if cfg, err = LoadFromEnv(); err != nil || cfg.PortkeyCACertPath != ca {
		t.Fatalf("existing file: path %q, err %v", cfg.PortkeyCACertPath, err)
	}
}
