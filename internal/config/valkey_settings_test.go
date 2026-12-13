package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultValkeyKeyPrefix(t *testing.T) {
	tests := []struct {
		url, want string
	}{
		{"postgres://u:p@db.prod.internal:5432/app", "pgproxy:db.prod.internal:5432:"},
		{"postgres://u:p@DB.Dev.Internal/app", "pgproxy:db.dev.internal:5432:"},
		{"postgres://u:p@[::1]:6543/app", "pgproxy:[::1]:6543:"},
	}
	for _, tt := range tests {
		if got := DefaultValkeyKeyPrefix(tt.url); got != tt.want {
			t.Errorf("DefaultValkeyKeyPrefix(%q) = %q, want %q", tt.url, got, tt.want)
		}
	}

	// Same database name, different environments: different prefixes.
	if DefaultValkeyKeyPrefix("postgres://u:p@dev:5432/app") == DefaultValkeyKeyPrefix("postgres://u:p@prod:5432/app") {
		t.Error("dev and prod share a prefix")
	}

	// No host: a hash that does not depend on the password.
	a := DefaultValkeyKeyPrefix("postgres://u:one@/app?host=/tmp")
	b := DefaultValkeyKeyPrefix("postgres://u:two@/app?host=/tmp")
	if a != b || !strings.HasPrefix(a, "pgproxy:") || strings.Contains(a, "one") {
		t.Errorf("hostless prefixes: %q, %q", a, b)
	}
}

func setValkeyTestEnv(t *testing.T) {
	t.Helper()
	t.Setenv("PG_BACKEND_URL", "postgres://u:p@db.example:5433/app?sslmode=verify-full")
	for _, k := range []string{"VALKEY_KEY_PREFIX", "VALKEY_HMAC_KEY", "VALKEY_HMAC_KEY_FILE", "VALKEY_HMAC_PREVIOUS_KEYS", "VALKEY_HMAC_PREVIOUS_KEYS_FILE", "VALKEY_MAX_VALUE_BYTES", "REDSHIFT_SSLMODE"} {
		t.Setenv(k, "")
	}
}

func TestLoadFromEnv_ValkeyDefaults(t *testing.T) {
	setValkeyTestEnv(t)
	cfg, err := LoadFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ValkeyKeyPrefix != "pgproxy:db.example:5433:" {
		t.Errorf("ValkeyKeyPrefix = %q", cfg.ValkeyKeyPrefix)
	}
	if cfg.ValkeyHMACKey != nil {
		t.Error("ValkeyHMACKey set by default")
	}
	if cfg.ValkeyHMACPreviousKeys != nil {
		t.Error("ValkeyHMACPreviousKeys set by default")
	}
	if cfg.ValkeyMaxValueBytes != 64<<20 {
		t.Errorf("ValkeyMaxValueBytes = %d", cfg.ValkeyMaxValueBytes)
	}
	if cfg.RedshiftSSLMode != "" {
		t.Errorf("RedshiftSSLMode = %q", cfg.RedshiftSSLMode)
	}
}

func TestLoadFromEnv_ValkeySettings(t *testing.T) {
	key := strings.Repeat("k", 32)
	keyFile := filepath.Join(t.TempDir(), "hmac")
	if err := os.WriteFile(keyFile, []byte(key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	shortFile := filepath.Join(t.TempDir(), "short")
	if err := os.WriteFile(shortFile, []byte("short\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name    string
		env     map[string]string
		wantErr string
		check   func(*testing.T, *Config)
	}{
		{name: "explicit prefix", env: map[string]string{"VALKEY_KEY_PREFIX": "pgproxy:prod-eu:"},
			check: func(t *testing.T, c *Config) {
				if c.ValkeyKeyPrefix != "pgproxy:prod-eu:" {
					t.Errorf("prefix = %q", c.ValkeyKeyPrefix)
				}
			}},
		{name: "glob in prefix", env: map[string]string{"VALKEY_KEY_PREFIX": "pgproxy:*"}, wantErr: "VALKEY_KEY_PREFIX"},
		{name: "hmac key from env", env: map[string]string{"VALKEY_HMAC_KEY": key},
			check: func(t *testing.T, c *Config) {
				if string(c.ValkeyHMACKey) != key {
					t.Errorf("key = %q", c.ValkeyHMACKey)
				}
			}},
		{name: "hmac key from file, newline trimmed", env: map[string]string{"VALKEY_HMAC_KEY_FILE": keyFile},
			check: func(t *testing.T, c *Config) {
				if string(c.ValkeyHMACKey) != key {
					t.Errorf("key = %q", c.ValkeyHMACKey)
				}
			}},
		{name: "short hmac key", env: map[string]string{"VALKEY_HMAC_KEY": "too-short"}, wantErr: "at least 32 bytes"},
		{name: "short hmac key file", env: map[string]string{"VALKEY_HMAC_KEY_FILE": shortFile}, wantErr: "at least 32 bytes"},
		{name: "missing hmac key file", env: map[string]string{"VALKEY_HMAC_KEY_FILE": keyFile + ".missing"}, wantErr: "VALKEY_HMAC_KEY_FILE"},
		{name: "both hmac sources", env: map[string]string{"VALKEY_HMAC_KEY": key, "VALKEY_HMAC_KEY_FILE": keyFile}, wantErr: "only one"},
		{name: "max value bytes", env: map[string]string{"VALKEY_MAX_VALUE_BYTES": "1048576"},
			check: func(t *testing.T, c *Config) {
				if c.ValkeyMaxValueBytes != 1<<20 {
					t.Errorf("max = %d", c.ValkeyMaxValueBytes)
				}
			}},
		{name: "max value bytes too small", env: map[string]string{"VALKEY_MAX_VALUE_BYTES": "10"}, wantErr: "VALKEY_MAX_VALUE_BYTES"},
		{name: "max value bytes not a number", env: map[string]string{"VALKEY_MAX_VALUE_BYTES": "64MiB"}, wantErr: "VALKEY_MAX_VALUE_BYTES"},
		{name: "redshift sslmode", env: map[string]string{"REDSHIFT_SSLMODE": "verify-ca"},
			check: func(t *testing.T, c *Config) {
				if c.RedshiftSSLMode != "verify-ca" {
					t.Errorf("sslmode = %q", c.RedshiftSSLMode)
				}
			}},
		{name: "redshift sslmode disable rejected", env: map[string]string{"REDSHIFT_SSLMODE": "disable"}, wantErr: "REDSHIFT_SSLMODE"},
		{name: "redshift sslmode prefer rejected", env: map[string]string{"REDSHIFT_SSLMODE": "prefer"}, wantErr: "REDSHIFT_SSLMODE"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setValkeyTestEnv(t)
			for k, v := range tt.env {
				t.Setenv(k, v)
			}
			cfg, err := LoadFromEnv()
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want one containing %q", err, tt.wantErr)
				}
				if strings.Contains(err.Error(), "kkkkkkkk") {
					t.Fatalf("error leaks the key: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			tt.check(t, cfg)
		})
	}
}

func TestLoadFromEnv_ValkeyHMACPreviousKeys(t *testing.T) {
	cur := strings.Repeat("k", 32)
	old1 := strings.Repeat("o", 32)
	old2 := strings.Repeat("p", 40)
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	prevFile := write("prev", old1+"\r\n\n  "+old2+"  \n")
	emptyFile := write("empty", "\n\n")
	shortFile := write("short", old1+"\nshort\n")
	many := make([]string, MaxValkeyHMACPreviousKeys+1)
	for i := range many {
		many[i] = strings.Repeat(string(rune('a'+i)), 32)
	}

	wantKeys := func(want ...string) func(*testing.T, *Config) {
		return func(t *testing.T, c *Config) {
			if len(c.ValkeyHMACPreviousKeys) != len(want) {
				t.Fatalf("got %d previous keys, want %d", len(c.ValkeyHMACPreviousKeys), len(want))
			}
			for i, w := range want {
				if string(c.ValkeyHMACPreviousKeys[i]) != w {
					t.Errorf("previous key %d wrong", i+1)
				}
			}
			if string(c.ValkeyHMACKey) != cur {
				t.Error("current key changed")
			}
		}
	}

	tests := []struct {
		name    string
		env     map[string]string
		wantErr string
		check   func(*testing.T, *Config)
	}{
		{name: "from env, comma separated", env: map[string]string{"VALKEY_HMAC_KEY": cur, "VALKEY_HMAC_PREVIOUS_KEYS": old1 + ", " + old2},
			check: wantKeys(old1, old2)},
		{name: "from file, one per line", env: map[string]string{"VALKEY_HMAC_KEY": cur, "VALKEY_HMAC_PREVIOUS_KEYS_FILE": prevFile},
			check: wantKeys(old1, old2)},
		{name: "unset is none", env: map[string]string{"VALKEY_HMAC_KEY": cur}, check: wantKeys()},
		{name: "without a current key", env: map[string]string{"VALKEY_HMAC_PREVIOUS_KEYS": old1}, wantErr: "requires VALKEY_HMAC_KEY"},
		{name: "both sources", env: map[string]string{"VALKEY_HMAC_KEY": cur, "VALKEY_HMAC_PREVIOUS_KEYS": old1, "VALKEY_HMAC_PREVIOUS_KEYS_FILE": prevFile}, wantErr: "only one"},
		{name: "missing file", env: map[string]string{"VALKEY_HMAC_KEY": cur, "VALKEY_HMAC_PREVIOUS_KEYS_FILE": prevFile + ".missing"}, wantErr: "cannot read VALKEY_HMAC_PREVIOUS_KEYS_FILE"},
		{name: "empty file", env: map[string]string{"VALKEY_HMAC_KEY": cur, "VALKEY_HMAC_PREVIOUS_KEYS_FILE": emptyFile}, wantErr: "VALKEY_HMAC_PREVIOUS_KEYS_FILE is empty"},
		{name: "short key in env", env: map[string]string{"VALKEY_HMAC_KEY": cur, "VALKEY_HMAC_PREVIOUS_KEYS": old1 + ",too-short"}, wantErr: "entry 2 must be at least 32 bytes"},
		{name: "short key in file", env: map[string]string{"VALKEY_HMAC_KEY": cur, "VALKEY_HMAC_PREVIOUS_KEYS_FILE": shortFile}, wantErr: "entry 2 must be at least 32 bytes"},
		{name: "empty entry", env: map[string]string{"VALKEY_HMAC_KEY": cur, "VALKEY_HMAC_PREVIOUS_KEYS": old1 + ","}, wantErr: "entry 2 is empty"},
		{name: "duplicate entry", env: map[string]string{"VALKEY_HMAC_KEY": cur, "VALKEY_HMAC_PREVIOUS_KEYS": old1 + "," + old1}, wantErr: "duplicate"},
		{name: "current key listed as previous", env: map[string]string{"VALKEY_HMAC_KEY": cur, "VALKEY_HMAC_PREVIOUS_KEYS": old1 + "," + cur}, wantErr: "entry 2 is the current"},
		{name: "too many", env: map[string]string{"VALKEY_HMAC_KEY": cur, "VALKEY_HMAC_PREVIOUS_KEYS": strings.Join(many, ",")}, wantErr: "at most 8"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setValkeyTestEnv(t)
			for k, v := range tt.env {
				t.Setenv(k, v)
			}
			cfg, err := LoadFromEnv()
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want one containing %q", err, tt.wantErr)
				}
				for _, secret := range []string{cur, old1, old2} {
					if strings.Contains(err.Error(), secret[:8]+secret[:8]) {
						t.Fatalf("error leaks a key: %v", err)
					}
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			tt.check(t, cfg)
		})
	}
}
