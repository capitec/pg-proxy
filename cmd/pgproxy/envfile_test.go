package main

import (
	"os"
	"path/filepath"
	"testing"
)

const envFileProbe = "PGPROXY_ENVFILE_TEST_VALUE"

// setupEnvFileTest runs the test in an empty directory containing a .env that
// sets the probe variable, with every selector variable cleared.
func setupEnvFileTest(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(envFileProbe+"=from-dotenv\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"PGPROXY_ENV_FILE", "TEST_MODE", "APP_ENV", "ENVIRONMENT", envFileProbe} {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}
	return dir
}

func TestLoadEnvFile_DevelopmentLoadsDotEnv(t *testing.T) {
	setupEnvFileTest(t)
	path, err := loadEnvFile()
	if err != nil || path != ".env" {
		t.Fatalf("loadEnvFile() = %q, %v", path, err)
	}
	if got := os.Getenv(envFileProbe); got != "from-dotenv" {
		t.Fatalf("probe = %q", got)
	}
}

func TestLoadEnvFile_ProductionSkipsDotEnv(t *testing.T) {
	for _, env := range []struct{ key, value string }{
		{"APP_ENV", "production"},
		{"ENVIRONMENT", "Production"},
		{"APP_ENV", "prod"},
	} {
		t.Run(env.key+"="+env.value, func(t *testing.T) {
			setupEnvFileTest(t)
			t.Setenv(env.key, env.value)
			path, err := loadEnvFile()
			if err != nil || path != "" {
				t.Fatalf("loadEnvFile() = %q, %v", path, err)
			}
			if got, ok := os.LookupEnv(envFileProbe); ok {
				t.Fatalf(".env was loaded in production: probe = %q", got)
			}
		})
	}
}

func TestLoadEnvFile_ExplicitFileAlwaysLoads(t *testing.T) {
	dir := setupEnvFileTest(t)
	explicit := filepath.Join(dir, "proxy.env")
	if err := os.WriteFile(explicit, []byte(envFileProbe+"=from-explicit\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("APP_ENV", "production")
	t.Setenv("PGPROXY_ENV_FILE", explicit)
	path, err := loadEnvFile()
	if err != nil || path != explicit {
		t.Fatalf("loadEnvFile() = %q, %v", path, err)
	}
	if got := os.Getenv(envFileProbe); got != "from-explicit" {
		t.Fatalf("probe = %q", got)
	}
}

func TestLoadEnvFile_ExplicitFileMissingIsError(t *testing.T) {
	dir := setupEnvFileTest(t)
	t.Setenv("PGPROXY_ENV_FILE", filepath.Join(dir, "missing.env"))
	if _, err := loadEnvFile(); err == nil {
		t.Fatal("expected an error for a missing PGPROXY_ENV_FILE")
	}
}

func TestLoadEnvFile_NoDotEnvIsFine(t *testing.T) {
	dir := setupEnvFileTest(t)
	if err := os.Remove(filepath.Join(dir, ".env")); err != nil {
		t.Fatal(err)
	}
	if path, err := loadEnvFile(); err != nil || path != "" {
		t.Fatalf("loadEnvFile() = %q, %v", path, err)
	}
}

func TestLoadEnvFile_ProcessEnvironmentWins(t *testing.T) {
	setupEnvFileTest(t)
	t.Setenv(envFileProbe, "from-process")
	if _, err := loadEnvFile(); err != nil {
		t.Fatal(err)
	}
	if got := os.Getenv(envFileProbe); got != "from-process" {
		t.Fatalf("probe = %q", got)
	}
}
