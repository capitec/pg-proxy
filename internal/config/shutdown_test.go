package config

import (
	"testing"
	"time"
)

func TestLoadFromEnv_ShutdownDrainTimeout(t *testing.T) {
	t.Setenv("PG_BACKEND_URL", testBackendURL)
	cfg, err := LoadFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ShutdownDrainTimeout != 25*time.Second {
		t.Fatalf("default %s, want 25s", cfg.ShutdownDrainTimeout)
	}
	t.Setenv("SHUTDOWN_DRAIN_TIMEOUT", "2m")
	if cfg, err = LoadFromEnv(); err != nil || cfg.ShutdownDrainTimeout != 2*time.Minute {
		t.Fatalf("SHUTDOWN_DRAIN_TIMEOUT=2m: %v, %v", cfg, err)
	}
}
