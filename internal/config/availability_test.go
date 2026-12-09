package config

import (
	"strings"
	"testing"
	"time"
)

func TestLoadFromEnv_BackendTimeouts(t *testing.T) {
	t.Setenv("PG_BACKEND_URL", testBackendURL)
	cfg, err := LoadFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.BackendDialTimeout != 10*time.Second || cfg.BackendStartupTimeout != 30*time.Second {
		t.Errorf("defaults: dial=%s startup=%s", cfg.BackendDialTimeout, cfg.BackendStartupTimeout)
	}
	t.Setenv("BACKEND_DIAL_TIMEOUT", "3s")
	t.Setenv("BACKEND_STARTUP_TIMEOUT", "1m")
	cfg, err = LoadFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.BackendDialTimeout != 3*time.Second || cfg.BackendStartupTimeout != time.Minute {
		t.Errorf("parsed: dial=%s startup=%s", cfg.BackendDialTimeout, cfg.BackendStartupTimeout)
	}
	for _, key := range []string{"BACKEND_DIAL_TIMEOUT", "BACKEND_STARTUP_TIMEOUT"} {
		t.Setenv(key, "0s")
		if _, err := LoadFromEnv(); err == nil || !strings.Contains(err.Error(), key) {
			t.Errorf("%s=0s: expected error naming it, got %v", key, err)
		}
		t.Setenv(key, "5s")
	}
}
