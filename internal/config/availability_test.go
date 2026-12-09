package config

import (
	"strings"
	"testing"
	"time"
)

func TestLoadFromEnv_ProxyProtocolTrustedCIDRs(t *testing.T) {
	t.Setenv("PG_BACKEND_URL", testBackendURL)
	cfg, err := LoadFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.ProxyProtocolTrustedCIDRs) != 0 {
		t.Fatalf("PROXY protocol must be off by default, got %v", cfg.ProxyProtocolTrustedCIDRs)
	}
	t.Setenv("PROXY_PROTOCOL_TRUSTED_CIDRS", "10.0.0.0/8, 192.168.1.5 ,2001:db8::/32,10.1.2.3/16")
	cfg, err = LoadFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, p := range cfg.ProxyProtocolTrustedCIDRs {
		got = append(got, p.String())
	}
	if want := "10.0.0.0/8 192.168.1.5/32 2001:db8::/32 10.1.0.0/16"; strings.Join(got, " ") != want {
		t.Fatalf("parsed %v, want %s", got, want)
	}
	t.Setenv("PROXY_PROTOCOL_TRUSTED_CIDRS", "10.0.0.0/8,not-an-ip")
	if _, err := LoadFromEnv(); err == nil || !strings.Contains(err.Error(), "PROXY_PROTOCOL_TRUSTED_CIDRS") {
		t.Fatalf("expected an error naming PROXY_PROTOCOL_TRUSTED_CIDRS, got %v", err)
	}
}

func TestLoadFromEnv_MetadataMaxDatabases(t *testing.T) {
	t.Setenv("PG_BACKEND_URL", testBackendURL)
	cfg, err := LoadFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MetadataMaxDatabases != 1000 {
		t.Fatalf("default %d, want 1000", cfg.MetadataMaxDatabases)
	}
	t.Setenv("METADATA_MAX_DATABASES", "0")
	if _, err := LoadFromEnv(); err == nil || !strings.Contains(err.Error(), "METADATA_MAX_DATABASES") {
		t.Fatalf("expected an error naming METADATA_MAX_DATABASES, got %v", err)
	}
}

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
