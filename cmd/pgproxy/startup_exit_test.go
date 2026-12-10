package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"pgproxy/internal/config"
)

// exitScenarioEnv selects the scenario TestExitScenario runs in a child
// process. Startup refuses bad settings with os.Exit, which only a child
// process can observe.
const exitScenarioEnv = "PGPROXY_TEST_EXIT_SCENARIO"

// scenarioDidNotExit is the child's exit code when the code under test
// returned instead of exiting.
const scenarioDidNotExit = 3

func TestExitScenario(t *testing.T) {
	scenario := os.Getenv(exitScenarioEnv)
	if scenario == "" {
		t.Skip("run as a child process by TestStartupExits")
	}
	arg := os.Getenv(exitScenarioEnv + "_ARG")
	switch scenario {
	case "conflicting-sslmode":
		mustParseSSLMode("postgres://u:p@db:5432/app?sslmode=verify-full&sslmode=disable", "PG_BACKEND_URL")
	case "unknown-sslmode":
		initBackendTLS(&config.Config{BackendURL: "postgres://u:p@db:5432/app?sslmode=bogus"}, "bogus", "")
	case "ca-unreadable":
		initBackendTLS(&config.Config{BackendCAPath: arg}, "verify-ca", "")
	case "ca-no-pem":
		initBackendTLS(&config.Config{BackendCAPath: arg}, "verify-ca", "")
	case "backend-verify-full-no-host":
		initBackendTLS(&config.Config{BackendURL: "postgres:///app?sslmode=verify-full"}, "verify-full", "")
	case "shunt-verify-full-no-host":
		initBackendTLS(&config.Config{
			BackendURL:   "postgres://u:p@db:5432/app",
			ShuntNodeURL: "postgres:///app?sslmode=verify-full",
		}, "disable", "verify-full")
	case "auth-http-discovery":
		initAuth(context.Background(), &config.Config{AuthEnabled: true, OIDCDiscoveryURL: "http://idp.example/.well-known/openid-configuration"})
	case "auth-idp-unreachable":
		initAuth(context.Background(), &config.Config{AuthEnabled: true, OIDCDiscoveryURL: arg, OIDCAllowHTTPDiscovery: true})
	case "main-healthcheck":
		os.Args = []string{"pgproxy", "healthcheck"}
		main()
	case "main-bad-env-file":
		os.Args = []string{"pgproxy"}
		main()
	default:
		t.Fatalf("unknown scenario %q", scenario)
	}
	os.Exit(scenarioDidNotExit)
}

func runExitScenario(t *testing.T, scenario string, env ...string) (int, string) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestExitScenario$", "-test.count=1")
	cmd.Env = append(os.Environ(), append([]string{exitScenarioEnv + "=" + scenario}, env...)...)
	out, err := cmd.CombinedOutput()
	var exitErr *exec.ExitError
	switch {
	case err == nil:
		return 0, string(out)
	case errors.As(err, &exitErr):
		return exitErr.ExitCode(), string(out)
	default:
		t.Fatalf("running scenario %s: %v", scenario, err)
		return -1, ""
	}
}

// Startup must stop, not carry on with weaker settings, when a security
// setting is invalid.
func TestStartupExits(t *testing.T) {
	dir := t.TempDir()
	noPEM := filepath.Join(dir, "not-a-bundle.pem")
	if err := os.WriteFile(noPEM, []byte("not a certificate\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadIdP := "http://" + ln.Addr().String() + "/.well-known/openid-configuration"
	_ = ln.Close()

	tests := []struct {
		scenario string
		arg      string
		wantLog  string
	}{
		{"conflicting-sslmode", "", "invalid sslmode"},
		{"unknown-sslmode", "", "invalid PG_BACKEND_URL TLS settings"},
		{"ca-unreadable", filepath.Join(dir, "missing.pem"), "failed to read PG_BACKEND_CA_PATH"},
		{"ca-no-pem", noPEM, "contains no valid PEM certificates"},
		{"backend-verify-full-no-host", "", "invalid PG_BACKEND_URL TLS settings"},
		{"shunt-verify-full-no-host", "", "invalid SHUNT_NODE_URL TLS settings"},
		{"auth-http-discovery", "", "failed to create Keycloak auth"},
		{"auth-idp-unreachable", deadIdP, "failed to initialize Keycloak auth"},
	}
	for _, tt := range tests {
		t.Run(tt.scenario, func(t *testing.T) {
			code, out := runExitScenario(t, tt.scenario, exitScenarioEnv+"_ARG="+tt.arg)
			if code != 1 {
				t.Fatalf("exit code %d, want 1; output:\n%s", code, out)
			}
			if !strings.Contains(out, tt.wantLog) {
				t.Fatalf("output lacks %q:\n%s", tt.wantLog, out)
			}
		})
	}
}

func TestMain_HealthcheckSubcommand(t *testing.T) {
	var notReady atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ready" || notReady.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")

	if code, out := runExitScenario(t, "main-healthcheck", "HEALTH_CHECK_ADDR="+addr); code != 0 {
		t.Fatalf("ready: exit code %d, want 0; output:\n%s", code, out)
	}
	notReady.Store(true)
	if code, out := runExitScenario(t, "main-healthcheck", "HEALTH_CHECK_ADDR="+addr); code != 1 {
		t.Fatalf("not ready: exit code %d, want 1; output:\n%s", code, out)
	}
}

func TestMain_BadEnvFileExits(t *testing.T) {
	code, out := runExitScenario(t, "main-bad-env-file", "PGPROXY_ENV_FILE="+filepath.Join(t.TempDir(), "missing.env"))
	if code != 1 || !strings.Contains(out, "failed to load environment file") {
		t.Fatalf("exit code %d; output:\n%s", code, out)
	}
}

func TestRunHealthcheck_InvalidAddress(t *testing.T) {
	for _, addr := range []string{
		"no-port",          // HEALTH_CHECK_ADDR without a port
		"[fe80::1%en0]:80", // a zone the URL parser refuses unescaped
	} {
		t.Setenv("HEALTH_CHECK_ADDR", addr)
		if code := runHealthcheck(); code != 1 {
			t.Errorf("HEALTH_CHECK_ADDR=%q: exit code %d, want 1", addr, code)
		}
	}
}

func TestLoadEnvFile_TestModeLoadsDotEnvTest(t *testing.T) {
	dir := setupEnvFileTest(t)
	if err := os.WriteFile(filepath.Join(dir, ".env.test"), []byte(envFileProbe+"=from-dotenv-test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEST_MODE", "true")
	path, err := loadEnvFile()
	if err != nil || path != ".env.test" {
		t.Fatalf("loadEnvFile() = %q, %v", path, err)
	}
	if got := os.Getenv(envFileProbe); got != "from-dotenv-test" {
		t.Fatalf("probe = %q, want the .env.test value", got)
	}
}

// A .env that exists but cannot be read is an error, unlike a missing one.
func TestLoadEnvFile_UnreadableDotEnvIsError(t *testing.T) {
	dir := setupEnvFileTest(t)
	if err := os.Remove(filepath.Join(dir, ".env")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, ".env"), 0o700); err != nil {
		t.Fatal(err)
	}
	if path, err := loadEnvFile(); err == nil {
		t.Fatalf("loadEnvFile() = %q, nil; want an error for an unreadable .env", path)
	}
}
