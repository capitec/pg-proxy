package config

import (
	"testing"
	"time"
)

func TestIsValidIdentifier(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  bool
	}{
		// Valid identifiers
		{name: "simple lowercase", input: "users", want: true},
		{name: "simple uppercase", input: "USERS", want: true},
		{name: "mixed case", input: "UserAccounts", want: true},
		{name: "with underscore", input: "user_accounts", want: true},
		{name: "starts with underscore", input: "_private", want: true},
		{name: "with numbers", input: "table1", want: true},
		{name: "underscore and numbers", input: "_table_123", want: true},
		{name: "single letter", input: "a", want: true},
		{name: "single underscore", input: "_", want: true},

		// Invalid identifiers
		{name: "empty string", input: "", want: false},
		{name: "starts with number", input: "1table", want: false},
		{name: "contains space", input: "user accounts", want: false},
		{name: "contains dash", input: "user-accounts", want: false},
		{name: "contains dot", input: "public.users", want: false},
		{name: "contains semicolon", input: "users;", want: false},
		{name: "sql injection attempt", input: "users; DROP TABLE users;--", want: false},
		{name: "quoted identifier", input: "\"users\"", want: false},
		{name: "special chars", input: "users$", want: false},
		{name: "unicode letter", input: "тест", want: false},

		// Edge cases for PostgreSQL 63 byte limit
		{name: "exactly 63 chars", input: "a12345678901234567890123456789012345678901234567890123456789012", want: true},
		{name: "64 chars (too long)", input: "a123456789012345678901234567890123456789012345678901234567890123", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := IsValidIdentifier(tt.input)
			if got != tt.want {
				t.Errorf("IsValidIdentifier(%q) = %v, want %v", tt.input, got, tt.want)
			}
		})
	}
}

func TestParseSchemaList(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		wantNil  bool
		wantLen  int
		wantVals []string
	}{
		{
			name:    "empty string returns nil (all schemas)",
			input:   "",
			wantNil: true,
		},
		{
			name:    "all keyword returns nil",
			input:   "all",
			wantNil: true,
		},
		{
			name:    "ALL uppercase returns nil",
			input:   "ALL",
			wantNil: true,
		},
		{
			name:    "all with whitespace returns nil",
			input:   "  all  ",
			wantNil: true,
		},
		{
			name:     "single schema",
			input:    "public",
			wantNil:  false,
			wantLen:  1,
			wantVals: []string{"public"},
		},
		{
			name:     "multiple schemas",
			input:    "public,private,staging",
			wantNil:  false,
			wantLen:  3,
			wantVals: []string{"public", "private", "staging"},
		},
		{
			name:     "schemas with whitespace",
			input:    "public , private , staging",
			wantNil:  false,
			wantLen:  3,
			wantVals: []string{"public", "private", "staging"},
		},
		{
			name:     "extra commas ignored",
			input:    "public,,private",
			wantNil:  false,
			wantLen:  2,
			wantVals: []string{"public", "private"},
		},
		{
			name:     "leading/trailing whitespace trimmed",
			input:    "  public  ,  private  ",
			wantNil:  false,
			wantLen:  2,
			wantVals: []string{"public", "private"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseSchemaList(tt.input)

			if tt.wantNil {
				if got != nil {
					t.Errorf("parseSchemaList(%q) = %v, want nil", tt.input, got)
				}
				return
			}

			if got == nil {
				t.Fatalf("parseSchemaList(%q) = nil, want non-nil", tt.input)
			}

			if len(got) != tt.wantLen {
				t.Errorf("parseSchemaList(%q) length = %d, want %d", tt.input, len(got), tt.wantLen)
			}

			for i, want := range tt.wantVals {
				if i < len(got) && got[i] != want {
					t.Errorf("parseSchemaList(%q)[%d] = %q, want %q", tt.input, i, got[i], want)
				}
			}
		})
	}
}

func TestMaskURL(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{name: "empty string", input: "", want: "(not set)"},
		{name: "non-empty string", input: "redis://localhost:6379", want: "(set)"},
		{name: "with credentials", input: "postgres://user:pass@localhost/db", want: "(set)"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := maskURL(tt.input)
			if got != tt.want {
				t.Errorf("maskURL(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestProxyMode_Constants(t *testing.T) {
	// Verify the constants exist and have expected values
	if ModeBlocking != "blocking" {
		t.Errorf("ModeBlocking = %q, want %q", ModeBlocking, "blocking")
	}
	if ModeNonBlocking != "non-blocking" {
		t.Errorf("ModeNonBlocking = %q, want %q", ModeNonBlocking, "non-blocking")
	}
	if ModeShunt != "shunt" {
		t.Errorf("ModeShunt = %q, want %q", ModeShunt, "shunt")
	}
}

func TestLoadFromEnv_ShuntMode(t *testing.T) {
	// Save and restore environment
	origMode := getEnvOrDefault("PROXY_MODE", "")
	origShuntURL := getEnvOrDefault("SHUNT_NODE_URL", "")
	defer func() {
		if origMode != "" {
			t.Setenv("PROXY_MODE", origMode)
		}
		if origShuntURL != "" {
			t.Setenv("SHUNT_NODE_URL", origShuntURL)
		}
	}()

	tests := []struct {
		name        string
		mode        string
		shuntURL    string
		wantErr     bool
		errContains string
	}{
		{
			name:     "shunt mode with valid URL",
			mode:     "shunt",
			shuntURL: "postgres://user:pass@shunt-host:5432/db",
			wantErr:  false,
		},
		{
			name:        "shunt mode without URL",
			mode:        "shunt",
			shuntURL:    "",
			wantErr:     true,
			errContains: "SHUNT_NODE_URL is required",
		},
		{
			name:     "blocking mode without shunt URL is fine",
			mode:     "blocking",
			shuntURL: "",
			wantErr:  false,
		},
		{
			name:     "non-blocking mode without shunt URL is fine",
			mode:     "non-blocking",
			shuntURL: "",
			wantErr:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("PG_BACKEND_URL", "postgres://testuser:testpass@localhost:5433/testdb?sslmode=disable")
			t.Setenv("PROXY_MODE", tt.mode)
			if tt.shuntURL != "" {
				t.Setenv("SHUNT_NODE_URL", tt.shuntURL)
			} else {
				t.Setenv("SHUNT_NODE_URL", "")
			}

			cfg, err := LoadFromEnv()

			if tt.wantErr {
				if err == nil {
					t.Errorf("LoadFromEnv() expected error containing %q, got nil", tt.errContains)
					return
				}
				if !contains(err.Error(), tt.errContains) {
					t.Errorf("LoadFromEnv() error = %q, want error containing %q", err.Error(), tt.errContains)
				}
				return
			}

			if err != nil {
				t.Errorf("LoadFromEnv() unexpected error: %v", err)
				return
			}

			if cfg.Mode != ProxyMode(tt.mode) {
				t.Errorf("cfg.Mode = %q, want %q", cfg.Mode, tt.mode)
			}

			if tt.shuntURL != "" && cfg.ShuntNodeURL != tt.shuntURL {
				t.Errorf("cfg.ShuntNodeURL = %q, want %q", cfg.ShuntNodeURL, tt.shuntURL)
			}
		})
	}
}

func TestLoadFromEnv_InvalidMode(t *testing.T) {
	t.Setenv("PG_BACKEND_URL", "postgres://testuser:testpass@localhost:5433/testdb?sslmode=disable")
	t.Setenv("PROXY_MODE", "invalid-mode")

	_, err := LoadFromEnv()
	if err == nil {
		t.Error("LoadFromEnv() expected error for invalid mode, got nil")
		return
	}

	if !contains(err.Error(), "invalid PROXY_MODE") {
		t.Errorf("LoadFromEnv() error = %q, want error containing 'invalid PROXY_MODE'", err.Error())
	}
}

func TestLoadFromEnv_RequireClientTLS(t *testing.T) {
	tests := []struct {
		name          string
		tlsEnabled    string
		requireTLS    string
		expectError   bool
		errorContains string
	}{
		{
			name:        "RequireClientTLS with TLS enabled is valid",
			tlsEnabled:  "true",
			requireTLS:  "true",
			expectError: false,
		},
		{
			name:          "RequireClientTLS without TLS enabled is invalid",
			tlsEnabled:    "false",
			requireTLS:    "true",
			expectError:   true,
			errorContains: "REQUIRE_CLIENT_TLS requires TLS_ENABLED",
		},
		{
			name:        "RequireClientTLS false is valid without TLS",
			tlsEnabled:  "false",
			requireTLS:  "false",
			expectError: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("PG_BACKEND_URL", "postgres://testuser:testpass@localhost:5433/testdb?sslmode=disable")
			t.Setenv("TLS_ENABLED", tt.tlsEnabled)
			t.Setenv("REQUIRE_CLIENT_TLS", tt.requireTLS)
			if tt.tlsEnabled == "true" {
				// TLS requires cert and key paths
				t.Setenv("TLS_CERT_PATH", "/tmp/cert.pem")
				t.Setenv("TLS_KEY_PATH", "/tmp/key.pem")
			}

			_, err := LoadFromEnv()
			if tt.expectError {
				if err == nil {
					t.Errorf("expected error, got nil")
					return
				}
				if !contains(err.Error(), tt.errorContains) {
					t.Errorf("error = %q, want error containing %q", err.Error(), tt.errorContains)
				}
			} else {
				if err != nil {
					t.Errorf("unexpected error: %v", err)
				}
			}
		})
	}
}

func TestConfig_String(t *testing.T) {
	cfg := &Config{
		ListenAddr:   ":5432",
		Mode:         ModeBlocking,
		DatabaseType: "postgresql",
		ReporterType: "log",
		ValkeyURL:    "",
		LogLevel:     "info",
		LogFormat:    "text",
	}

	str := cfg.String()

	// Should contain key fields
	if str == "" {
		t.Error("Config.String() should not be empty")
	}

	// Should mask empty ValkeyURL
	if !contains(str, "(not set)") {
		t.Error("Config.String() should show '(not set)' for empty ValkeyURL")
	}

	// Test with ValkeyURL set
	cfg.ValkeyURL = "redis://localhost:6379"
	str = cfg.String()
	if !contains(str, "(set)") {
		t.Error("Config.String() should show '(set)' for non-empty ValkeyURL")
	}

	// Should NOT expose the actual URL
	if contains(str, "redis://") {
		t.Error("Config.String() should not expose actual ValkeyURL")
	}
}

func TestGetEnvOrDefault(t *testing.T) {
	// This function depends on environment, but we can test the default case
	// by using a key that doesn't exist

	// Generate a unique key that won't exist
	uniqueKey := "PGPROXY_TEST_NONEXISTENT_KEY_12345"
	defaultVal := "my_default"

	got := getEnvOrDefault(uniqueKey, defaultVal)
	if got != defaultVal {
		t.Errorf("getEnvOrDefault(%q, %q) = %q, want %q", uniqueKey, defaultVal, got, defaultVal)
	}
}

func TestParseDurationOrDefault(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		defValue time.Duration
		want     time.Duration
	}{
		{
			name:     "valid 30 minutes",
			input:    "30m",
			defValue: time.Hour,
			want:     30 * time.Minute,
		},
		{
			name:     "valid 1 hour",
			input:    "1h",
			defValue: 30 * time.Minute,
			want:     time.Hour,
		},
		{
			name:     "valid 2h30m",
			input:    "2h30m",
			defValue: time.Hour,
			want:     2*time.Hour + 30*time.Minute,
		},
		{
			name:     "valid 24 hours",
			input:    "24h",
			defValue: time.Hour,
			want:     24 * time.Hour,
		},
		{
			name:     "empty string returns default",
			input:    "",
			defValue: 2 * time.Hour,
			want:     2 * time.Hour,
		},
		{
			name:     "invalid format returns default",
			input:    "invalid",
			defValue: 3 * time.Hour,
			want:     3 * time.Hour,
		},
		{
			name:     "invalid number returns default",
			input:    "abc123",
			defValue: time.Hour,
			want:     time.Hour,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseDurationOrDefault(tt.input, tt.defValue)
			if got != tt.want {
				t.Errorf("parseDurationOrDefault(%q, %v) = %v, want %v", tt.input, tt.defValue, got, tt.want)
			}
		})
	}
}

func TestFixPasswordEncoding(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    string
		wantErr bool
	}{
		{
			name:  "empty string",
			input: "",
			want:  "",
		},
		{
			name:  "no password",
			input: "postgres://localhost:5432/testdb",
			want:  "postgres://localhost:5432/testdb",
		},
		{
			name:  "simple password without special chars",
			input: "postgres://user:pass@localhost:5432/testdb",
			want:  "postgres://user:pass@localhost:5432/testdb",
		},
		{
			name:  "password with question mark",
			input: "postgres://user:sPc6wcPE7Qh0vB9?@localhost:5432/testdb?sslmode=disable",
			want:  "postgres://user:sPc6wcPE7Qh0vB9%3F@localhost:5432/testdb?sslmode=disable",
		},
		{
			name:  "password with ampersand",
			input: "postgres://user:pass&word@localhost:5432/testdb",
			want:  "postgres://user:pass%26word@localhost:5432/testdb",
		},
		{
			name:  "password with hash",
			input: "postgres://user:pass#123@localhost:5432/testdb",
			want:  "postgres://user:pass%23123@localhost:5432/testdb",
		},
		{
			name:  "password with equals",
			input: "postgres://user:a=b@localhost:5432/testdb",
			want:  "postgres://user:a%3Db@localhost:5432/testdb",
		},
		{
			name:  "password with percent",
			input: "postgres://user:100%@localhost:5432/testdb",
			want:  "postgres://user:100%25@localhost:5432/testdb",
		},
		{
			name:  "password with space",
			input: "postgres://user:my pass@localhost:5432/testdb",
			want:  "postgres://user:my+pass@localhost:5432/testdb",
		},
		{
			name:  "password with multiple special chars (but not forbidden ones)",
			input: "postgres://user:p!ss?&=#@localhost:5432/testdb?sslmode=disable",
			want:  "postgres://user:p%21ss%3F%26%3D%23@localhost:5432/testdb?sslmode=disable",
		},
		{
			name:  "complex real-world URL",
			input: "postgres://a6334a08:E7Qh0vB9?@common.cluster-ccbgzjf2mgbz.af-south-1.rds.amazonaws.com:5432/db1?sslmode=disable",
			want:  "postgres://a6334a08:E7Qh0vB9%3F@common.cluster-ccbgzjf2mgbz.af-south-1.rds.amazonaws.com:5432/db1?sslmode=disable",
		},
		{
			name:  "password with plus sign",
			input: "postgres://user:pass+word@localhost:5432/testdb",
			want:  "postgres://user:pass%2Bword@localhost:5432/testdb",
		},
		{
			name:  "password with colon (should be encoded)",
			input: "postgres://user:pass:word@localhost:5432/testdb",
			want:  "postgres://user:pass%3Aword@localhost:5432/testdb",
		},
		{
			name:  "user only, no password",
			input: "postgres://user@localhost:5432/testdb",
			want:  "postgres://user@localhost:5432/testdb",
		},
		{
			name:    "missing scheme",
			input:   "localhost:5432/testdb",
			wantErr: true,
		},
		{
			name:  "password with allowed chars (alphanumeric, underscore, dash)",
			input: "postgres://user:ABCabc123_-@localhost:5432/testdb",
			want:  "postgres://user:ABCabc123_-@localhost:5432/testdb",
		},
		{
			name:    "password with @ (forbidden)",
			input:   "postgres://user:pass@word@localhost:5432/testdb",
			wantErr: true,
		},
		{
			name:    "password with double quote (forbidden)",
			input:   `postgres://user:pass"word@localhost:5432/testdb`,
			wantErr: true,
		},
		{
			name:    "password with forward slash (forbidden)",
			input:   "postgres://user:pass/word@localhost:5432/testdb",
			wantErr: true,
		},
		{
			name:  "username with space (should be encoded)",
			input: "postgres://my user:pass@localhost:5432/testdb",
			want:  "postgres://my+user:pass@localhost:5432/testdb",
		},
		{
			name:    "username with @ (must be pre-encoded by user)",
			input:   "postgres://user@domain.com:pass@localhost:5432/testdb",
			wantErr: true, // Multiple @ symbols detected
		},
		{
			name:  "username with @ already encoded",
			input: "postgres://user%40domain.com:pass@localhost:5432/testdb",
			want:  "postgres://user%2540domain.com:pass@localhost:5432/testdb", // %40 gets re-encoded to %2540
		},
		{
			name:  "username starts with underscore (valid)",
			input: "postgres://_user:pass@localhost:5432/testdb",
			want:  "postgres://_user:pass@localhost:5432/testdb",
		},
		{
			name:  "username starts with uppercase letter (valid)",
			input: "postgres://User:pass@localhost:5432/testdb",
			want:  "postgres://User:pass@localhost:5432/testdb",
		},
		{
			name:    "username starts with digit (invalid)",
			input:   "postgres://9user:pass@localhost:5432/testdb",
			wantErr: true,
		},
		{
			name:    "username starts with hyphen (invalid)",
			input:   "postgres://-user:pass@localhost:5432/testdb",
			wantErr: true,
		},
		{
			name:    "empty username",
			input:   "postgres://:pass@localhost:5432/testdb",
			wantErr: true,
		},
		{
			name:  "username with special chars and password with special chars",
			input: "postgres://my user:my pass?@localhost:5432/testdb?sslmode=disable",
			want:  "postgres://my+user:my+pass%3F@localhost:5432/testdb?sslmode=disable",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := fixPasswordEncoding(tt.input)

			if tt.wantErr {
				if err == nil {
					t.Errorf("fixPasswordEncoding(%q) expected error, got nil", tt.input)
				}
				return
			}

			if err != nil {
				t.Errorf("fixPasswordEncoding(%q) unexpected error: %v", tt.input, err)
				return
			}

			if got != tt.want {
				t.Errorf("fixPasswordEncoding(%q)\ngot:  %q\nwant: %q", tt.input, got, tt.want)
			}
		})
	}
}

// helper function
func contains(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || len(s) > 0 && containsHelper(s, substr))
}

func containsHelper(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

func TestMaxMessageSizeMBRange(t *testing.T) {
	for _, tc := range []struct {
		val     string
		wantErr bool
	}{{"-1", true}, {"0", true}, {"4096", true}, {"1", false}, {"4", false}, {"1024", false}} {
		t.Run(tc.val, func(t *testing.T) {
			t.Setenv("PG_BACKEND_URL", "postgres://u:p@localhost:5432/db")
			t.Setenv("MAX_MESSAGE_SIZE_MB", tc.val)
			_, err := LoadFromEnv()
			if (err != nil) != tc.wantErr {
				t.Fatalf("MAX_MESSAGE_SIZE_MB=%s: err=%v, wantErr=%v", tc.val, err, tc.wantErr)
			}
		})
	}
}
