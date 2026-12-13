package support

import (
	"context"
	"database/sql"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/joho/godotenv"
	_ "github.com/lib/pq"
)

// TestContext holds all state for a test scenario
type TestContext struct {
	// Proxy process
	proxyCmd    *exec.Cmd
	proxyPort   int
	proxyEnv    map[string]string
	proxyStdout *strings.Builder
	proxyStderr *strings.Builder

	// Feature flags for test configuration
	useLiveLLM  bool // Whether to use the live LLM (Portkey) instead of mock
	useReporter bool // Whether to enable postgres reporter
	useCaching  bool // Whether to enable Valkey caching

	// Database connections
	fastDB     *sql.DB
	shuntDB    *sql.DB
	reporterDB *sql.DB
	proxyDB    *sql.DB
	valkeyConn string

	// Protocol-level session through the proxy (see rawproto.go)
	raw *rawSession

	// Pre-configured query decisions (for mock mode)
	// Maps query substring -> approval decision
	queryDecisions map[string]*QueryDecision

	// Test state
	lastError     error
	lastQueryText string
	queryResults  []map[string]interface{}

	// Mutex for concurrent access
	mu sync.Mutex
}

// QueryDecision represents what the test expects for a query
type QueryDecision struct {
	Approved bool
	Reason   string
}

// NewTestContext creates a new test context
func NewTestContext() *TestContext {
	return &TestContext{
		proxyEnv:       make(map[string]string),
		proxyStdout:    &strings.Builder{},
		proxyStderr:    &strings.Builder{},
		queryDecisions: make(map[string]*QueryDecision),
		useLiveLLM:     false,
		valkeyConn:     testValkeyURL(),
	}
}

// SetProxyMode sets the proxy mode for the test
func (tc *TestContext) SetProxyMode(mode string) {
	tc.proxyEnv["PROXY_MODE"] = mode
}

// SetMaskingEnabled enables/disables masking
func (tc *TestContext) SetMaskingEnabled(enabled bool) {
	if enabled {
		tc.proxyEnv["MASKING_ENABLED"] = "true"
		// Find project root and set config path
		wd, _ := os.Getwd()
		for !fileExists(filepath.Join(wd, "go.mod")) && wd != "/" {
			wd = filepath.Dir(wd)
		}
		tc.proxyEnv["MASKING_CONFIG_PATH"] = filepath.Join(wd, "masking_config.yaml")
	} else {
		tc.proxyEnv["MASKING_ENABLED"] = "false"
	}
}

// SetMaskingEnabledWithLLM enables masking with LLM inference for unknown tables
func (tc *TestContext) SetMaskingEnabledWithLLM(enabled bool) {
	tc.SetMaskingEnabled(enabled)
	// The default masking_config.yaml already has unknown_table_behavior: llm_inference
	// This method enables live LLM for the LLM inference
	if enabled {
		tc.useLiveLLM = true
		// LLM masking doesn't need reporter or caching for basic tests
	}
}

// EnableReporter enables postgres reporter for tests that verify reported entries
func (tc *TestContext) EnableReporter() {
	tc.useReporter = true
}

// EnableCaching enables Valkey caching for cache hit/miss tests
func (tc *TestContext) EnableCaching() {
	tc.useCaching = true
}

// SetConfigGeneratorMode enables config generator mode
func (tc *TestContext) SetConfigGeneratorMode(schemas string, outputPath string) {
	tc.proxyEnv["CONFIG_GENERATOR_MODE"] = "true"
	tc.proxyEnv["CONFIG_GENERATOR_SCHEMAS"] = schemas
	tc.proxyEnv["MASKING_CONFIG_PATH"] = outputPath
}

// UseLiveLLM configures tests to use the live LLM (no mocking).
// This also enables the reporter since live LLM tests typically verify reported results.
func (tc *TestContext) UseLiveLLM() {
	tc.useLiveLLM = true
	tc.useReporter = true
}

// UseLiveLLMWithCaching configures tests to use the live LLM with Valkey caching.
func (tc *TestContext) UseLiveLLMWithCaching() {
	tc.useLiveLLM = true
	tc.useReporter = true
	tc.useCaching = true
}

// SetQueryDecision sets what the mock should return for queries containing pattern
func (tc *TestContext) SetQueryDecision(pattern string, approved bool, reason string) {
	tc.queryDecisions[pattern] = &QueryDecision{
		Approved: approved,
		Reason:   reason,
	}
}

// SetDefaultApproval sets the default decision for unmatched queries
func (tc *TestContext) SetDefaultApproval(approved bool, reason string) {
	tc.queryDecisions["*"] = &QueryDecision{
		Approved: approved,
		Reason:   reason,
	}
}

// PrePopulateCache writes decisions to Valkey before starting the proxy
// This is how we "mock" - the proxy checks cache before calling the LLM
func (tc *TestContext) PrePopulateCache() error {
	if tc.useLiveLLM {
		return nil // Don't pre-populate when using live LLM
	}

	// We'll pre-populate the cache when queries are executed
	// by using a direct database insert into the reporter
	// The proxy will see these as "already analyzed"
	return nil
}

// StartProxy starts the pgproxy binary with configured settings
func (tc *TestContext) StartProxy() error {
	if err := tc.prepareProxyCommand(); err != nil {
		return err
	}

	if err := tc.proxyCmd.Start(); err != nil {
		return fmt.Errorf("failed to start proxy: %w", err)
	}

	// Wait for proxy to be ready
	if err := tc.waitForProxy(); err != nil {
		_ = tc.StopProxy()
		return err
	}

	return nil
}

// StartProxyExpectingFailure starts the proxy and waits up to timeout for it
// to exit. It returns nil when the process exited with a non-zero status; the
// output is then available from GetProxyOutput. It is an error for the proxy
// to exit cleanly or still be running at the timeout.
func (tc *TestContext) StartProxyExpectingFailure(timeout time.Duration) error {
	if err := tc.prepareProxyCommand(); err != nil {
		return err
	}
	if err := tc.proxyCmd.Start(); err != nil {
		return fmt.Errorf("failed to start proxy: %w", err)
	}

	exited := make(chan error, 1)
	go func() { exited <- tc.proxyCmd.Wait() }()

	select {
	case err := <-exited:
		tc.proxyCmd = nil // already reaped; StopProxy must not wait on it again
		if err == nil {
			stdout, stderr := tc.GetProxyOutput()
			return fmt.Errorf("proxy exited with status 0, expected a startup failure\nstdout: %s\nstderr: %s", stdout, stderr)
		}
		return nil
	case <-time.After(timeout):
		_ = tc.proxyCmd.Process.Kill()
		<-exited //nolint:errcheck // the exit status after Kill is expected
		tc.proxyCmd = nil
		stdout, stderr := tc.GetProxyOutput()
		return fmt.Errorf("proxy still running after %s, expected a startup failure\nstdout: %s\nstderr: %s", timeout, stdout, stderr)
	}
}

// SetProxyEnv sets one environment variable for the next proxy start.
func (tc *TestContext) SetProxyEnv(key, value string) {
	tc.proxyEnv[key] = value
}

// prepareProxyCommand builds the proxy binary and sets tc.proxyCmd with the
// scenario's environment, without starting it.
func (tc *TestContext) prepareProxyCommand() error {
	// Find the binary and project root (for .env.test)
	binaryPath, projectRoot, err := tc.findProxyBinary()
	if err != nil {
		return err
	}

	// Find available port
	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("failed to find available port: %w", err)
	}
	tc.proxyPort = listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()

	// Start with a clean environment (don't inherit shell env)
	// TEST_MODE=true tells the proxy to load .env.test which has base test config
	env := []string{"TEST_MODE=true"}

	// Pass through credentials for live LLM and AWS IAM tests
	for _, key := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_REGION", "PORTKEY_BASE_URL", "PORTKEY_API_KEY", "PORTKEY_VIRTUAL_KEY", "PORTKEY_MODEL_ID", "HOME", "PATH"} {
		if val := os.Getenv(key); val != "" {
			env = append(env, fmt.Sprintf("%s=%s", key, val))
		}
	}

	// Override listen address with dynamic port
	tc.proxyEnv["LISTEN_ADDR"] = fmt.Sprintf("127.0.0.1:%d", tc.proxyPort)

	// Override reporter config based on feature flag
	// (.env.test defaults to postgres reporter, override to log if not needed)
	if !tc.useReporter {
		tc.proxyEnv["REPORTER_TYPE"] = "log"
	}

	// Configure Valkey caching based on feature flag
	if tc.useCaching {
		tc.proxyEnv["VALKEY_URL"] = tc.valkeyConn
		// Flush cache to ensure clean state for each scenario
		_ = tc.FlushValkeyCache()
	}
	// Note: If not using caching, don't set VALKEY_URL so proxy doesn't try to connect

	// Pass through GOCOVERDIR for coverage collection
	if coverDir := os.Getenv("GOCOVERDIR"); coverDir != "" {
		tc.proxyEnv["GOCOVERDIR"] = coverDir
	}

	// Enable analysis only when using live LLM; otherwise queries pass through unanalysed
	if tc.useLiveLLM {
		tc.proxyEnv["ANALYSIS_ENABLED"] = "true"
	} else {
		tc.proxyEnv["ANALYSIS_ENABLED"] = "false"
	}

	// Add custom environment, then the base test configuration for any key
	// that neither the scenario nor .env.test sets.
	for k, v := range tc.proxyEnv {
		env = append(env, fmt.Sprintf("%s=%s", k, v))
	}
	env = appendBaseTestConfig(env, tc.proxyEnv, projectRoot)

	tc.proxyCmd = exec.CommandContext(context.Background(), binaryPath)
	tc.proxyCmd.Dir = projectRoot // Run from project root so .env.test can be found
	tc.proxyCmd.Env = env
	tc.proxyCmd.Stdout = tc.proxyStdout
	tc.proxyCmd.Stderr = tc.proxyStderr
	return nil
}

func (tc *TestContext) findProxyBinary() (binaryPath string, projectRoot string, err error) {
	// Find project root
	wd, _ := os.Getwd()
	for !fileExists(filepath.Join(wd, "go.mod")) && wd != "/" {
		wd = filepath.Dir(wd)
	}
	projectRoot = wd

	// Check if coverage mode is enabled
	coverDir := os.Getenv("GOCOVERDIR")
	if coverDir != "" {
		// Build instrumented binary for coverage
		buildPath := filepath.Join(os.TempDir(), "pgproxy-test-cover")
		buildCmd := exec.CommandContext(context.Background(), "go", "build", "-cover", "-o", buildPath, "./cmd/pgproxy")
		buildCmd.Dir = wd

		if output, err := buildCmd.CombinedOutput(); err != nil {
			return "", "", fmt.Errorf("failed to build instrumented proxy: %w\n%s", err, output)
		}

		return buildPath, projectRoot, nil
	}

	// Build the binary (non-instrumented)
	buildPath := filepath.Join(os.TempDir(), "pgproxy-test")
	buildCmd := exec.CommandContext(context.Background(), "go", "build", "-o", buildPath, "./cmd/pgproxy")
	buildCmd.Dir = wd

	if output, err := buildCmd.CombinedOutput(); err != nil {
		return "", "", fmt.Errorf("failed to build proxy: %w\n%s", err, output)
	}

	return buildPath, projectRoot, nil
}

// baseTestConfig is the configuration every proxy started by the harness
// needs, matching docker-compose.yml. It used to live only in .env.test,
// which is not committed (a global gitignore excludes .env.*), so CI had no
// base configuration at all.
var baseTestConfig = []struct{ key, value string }{
	{"PG_BACKEND_URL", "postgres://testuser:testpass@localhost:5433/testdb?sslmode=disable"},
	{"SHUNT_NODE_URL", "postgres://testuser:testpass@localhost:5434/testdb?sslmode=disable"},
	{"REPORTER_TYPE", "postgres"},
	{"REPORTER_DB_URL", "postgres://testuser:testpass@localhost:5435/testdb?sslmode=disable"},
	{"VALKEY_CLUSTER_MODE", "false"},
	// The local databases have no TLS; REQUIRE_BACKEND_TLS is on by default.
	{"REQUIRE_BACKEND_TLS", "false"},
}

// appendBaseTestConfig adds baseTestConfig entries to env for keys the
// scenario (overrides) does not set. A key set in <projectRoot>/.env.test is
// left to that file: the process environment wins over the file, so a default
// added here would silently replace a local .env.test value.
func appendBaseTestConfig(env []string, overrides map[string]string, projectRoot string) []string {
	fromFile := map[string]string{}
	if f, err := godotenv.Read(filepath.Join(projectRoot, ".env.test")); err == nil {
		fromFile = f
	}
	for _, d := range baseTestConfig {
		if _, ok := overrides[d.key]; ok {
			continue
		}
		if _, ok := fromFile[d.key]; ok {
			continue
		}
		env = append(env, d.key+"="+d.value)
	}
	return env
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func (tc *TestContext) waitForProxy() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	for {
		select {
		case <-ctx.Done():
			stdout, stderr := tc.GetProxyOutput()
			return fmt.Errorf("timeout waiting for proxy to start\nstdout: %s\nstderr: %s", stdout, stderr)
		default:
			conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", tc.proxyPort))
			if err == nil {
				_ = conn.Close()
				// Give it a moment to fully initialize
				time.Sleep(200 * time.Millisecond)
				return nil
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
}

// StopProxy stops the proxy process
func (tc *TestContext) StopProxy() error {
	if tc.proxyCmd != nil && tc.proxyCmd.Process != nil {
		// Send SIGTERM for graceful shutdown (allows coverage data to be written)
		_ = tc.proxyCmd.Process.Signal(os.Interrupt)

		// Wait briefly for graceful shutdown
		done := make(chan error, 1)
		go func() {
			done <- tc.proxyCmd.Wait()
		}()

		select {
		case err := <-done:
			_ = err // an exit status after Terminate is not a failure
		case <-time.After(3 * time.Second):
			// Force kill if graceful shutdown takes too long
			_ = tc.proxyCmd.Process.Kill()
			<-done //nolint:errcheck // the exit status after Kill is expected
		}
	}
	return nil
}

// ConnectDatabases establishes connections to all databases
func (tc *TestContext) ConnectDatabases() error {
	var err error

	// Connect to fast node
	tc.fastDB, err = sql.Open("postgres", "postgres://testuser:testpass@localhost:5433/testdb?sslmode=disable")
	if err != nil {
		return fmt.Errorf("failed to connect to fast DB: %w", err)
	}
	if err = tc.fastDB.PingContext(context.Background()); err != nil {
		return fmt.Errorf("failed to ping fast DB: %w", err)
	}

	// Connect to shunt node (optional - only needed for shunt mode verification)
	tc.shuntDB, err = sql.Open("postgres", "postgres://testuser:testpass@localhost:5434/testdb?sslmode=disable")
	if err != nil {
		// Not fatal - shunt DB is optional for non-shunt tests
		tc.shuntDB = nil
	} else if err = tc.shuntDB.PingContext(context.Background()); err != nil {
		// Not fatal - shunt DB is optional for non-shunt tests
		tc.shuntDB = nil
	}

	// Connect to reporter DB (optional - only needed for reporter verification)
	// Uses same credentials as other DBs for simplicity
	tc.reporterDB, err = sql.Open("postgres", "postgres://testuser:testpass@localhost:5435/testdb?sslmode=disable")
	if err != nil {
		// Not fatal - reporter DB is optional
		tc.reporterDB = nil
	} else if err = tc.reporterDB.PingContext(context.Background()); err != nil {
		// Not fatal - reporter DB is optional
		tc.reporterDB = nil
	}

	// Connect through proxy
	tc.proxyDB, err = sql.Open("postgres", fmt.Sprintf("postgres://testuser:testpass@localhost:%d/testdb?sslmode=disable", tc.proxyPort))
	if err != nil {
		return fmt.Errorf("failed to connect through proxy: %w", err)
	}

	return nil
}

// DisconnectDatabases closes all database connections
func (tc *TestContext) DisconnectDatabases() error {
	tc.CloseRawSession()
	if tc.fastDB != nil {
		_ = tc.fastDB.Close()
	}
	if tc.shuntDB != nil {
		_ = tc.shuntDB.Close()
	}
	if tc.reporterDB != nil {
		_ = tc.reporterDB.Close()
	}
	if tc.proxyDB != nil {
		_ = tc.proxyDB.Close()
	}
	return nil
}

// ExecuteQueryThroughProxy runs a query through the proxy
func (tc *TestContext) ExecuteQueryThroughProxy(query string) error {
	tc.mu.Lock()
	defer tc.mu.Unlock()

	tc.lastQueryText = query
	tc.queryResults = nil
	tc.lastError = nil

	rows, err := tc.proxyDB.QueryContext(context.Background(), query)
	if err != nil {
		tc.lastError = err
		return nil // Don't return error - let step definitions check it
	}
	defer func() { _ = rows.Close() }()

	// Collect results
	columns, _ := rows.Columns()
	for rows.Next() {
		values := make([]interface{}, len(columns))
		valuePtrs := make([]interface{}, len(columns))
		for i := range values {
			valuePtrs[i] = &values[i]
		}
		_ = rows.Scan(valuePtrs...)

		row := make(map[string]interface{})
		for i, col := range columns {
			row[col] = values[i]
		}
		tc.queryResults = append(tc.queryResults, row)
	}

	return nil
}

// GetLastError returns the last error from a query
func (tc *TestContext) GetLastError() error {
	tc.mu.Lock()
	defer tc.mu.Unlock()
	return tc.lastError
}

// GetQueryResults returns the results from the last query
func (tc *TestContext) GetQueryResults() []map[string]interface{} {
	tc.mu.Lock()
	defer tc.mu.Unlock()
	return tc.queryResults
}

// QueryReporterDB queries the reporter database for verification
func (tc *TestContext) QueryReporterDB(query string, args ...interface{}) ([]map[string]interface{}, error) {
	if tc.reporterDB == nil {
		return nil, fmt.Errorf("reporter database not available")
	}
	rows, err := tc.reporterDB.QueryContext(context.Background(), query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var results []map[string]interface{}
	columns, _ := rows.Columns()
	for rows.Next() {
		values := make([]interface{}, len(columns))
		valuePtrs := make([]interface{}, len(columns))
		for i := range values {
			valuePtrs[i] = &values[i]
		}
		_ = rows.Scan(valuePtrs...)

		row := make(map[string]interface{})
		for i, col := range columns {
			row[col] = values[i]
		}
		results = append(results, row)
	}

	return results, nil
}

// GetProxyPort returns the port the proxy is listening on
func (tc *TestContext) GetProxyPort() int {
	return tc.proxyPort
}

// GetProxyOutput returns stdout/stderr from the proxy
func (tc *TestContext) GetProxyOutput() (string, string) {
	return tc.proxyStdout.String(), tc.proxyStderr.String()
}

// CleanupReporterDB clears the query_issues table
func (tc *TestContext) CleanupReporterDB() error {
	if tc.reporterDB == nil {
		return nil
	}
	_, err := tc.reporterDB.ExecContext(context.Background(), "DELETE FROM query_issues")
	return err
}

// FlushValkeyCache clears the Valkey cache
func (tc *TestContext) FlushValkeyCache() error {
	// Use redis-cli to flush the cache via docker exec. The password goes in
	// REDISCLI_AUTH rather than -a, which would put it in the process list.
	args := []string{"exec"}
	if u, err := url.Parse(tc.valkeyConn); err == nil && u.User != nil {
		if pw, ok := u.User.Password(); ok {
			args = append(args, "-e", "REDISCLI_AUTH="+pw)
		}
	}
	args = append(args, "valkey", "redis-cli", "FLUSHALL")
	cmd := exec.CommandContext(context.Background(), "docker", args...)
	cmd.Stdout = nil
	cmd.Stderr = nil
	return cmd.Run()
}

// CleanupSharedState cleans up shared resources between scenarios to prevent test contamination
// This includes: reporter database, Valkey cache, and temp config files
func (tc *TestContext) CleanupSharedState() {
	// Clean up reporter database
	reporterDB, err := sql.Open("postgres", "postgres://testuser:testpass@localhost:5435/testdb?sslmode=disable")
	if err == nil {
		defer func() { _ = reporterDB.Close() }()
		if reporterDB.PingContext(context.Background()) == nil {
			_, _ = reporterDB.ExecContext(context.Background(), "DELETE FROM query_issues")
		}
	}

	// Flush Valkey cache
	_ = tc.FlushValkeyCache()

	// Remove temp config files from config-generator tests
	_ = os.Remove("/tmp/pgproxy_test_config.yaml")
}

// RunConfigGenerator runs the proxy in config generator mode and waits for completion
func (tc *TestContext) RunConfigGenerator() error {
	binaryPath, projectRoot, err := tc.findProxyBinary()
	if err != nil {
		return err
	}

	// Set up environment with TEST_MODE
	env := []string{"TEST_MODE=true"}

	// Pass through AWS credentials for IAM auth
	for _, key := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_REGION", "HOME", "PATH"} {
		if val := os.Getenv(key); val != "" {
			env = append(env, fmt.Sprintf("%s=%s", key, val))
		}
	}

	// Add proxy env overrides
	for k, v := range tc.proxyEnv {
		env = append(env, fmt.Sprintf("%s=%s", k, v))
	}
	env = appendBaseTestConfig(env, tc.proxyEnv, projectRoot)

	// Run the generator (it exits after generating)
	cmd := exec.CommandContext(context.Background(), binaryPath)
	cmd.Dir = projectRoot
	cmd.Env = env

	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("config generator failed: %w\nOutput: %s", err, output)
	}

	return nil
}

// VerifyFileExists checks if a file exists at the given path
func (tc *TestContext) VerifyFileExists(path string) error {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return fmt.Errorf("file does not exist: %s", path)
	}
	return nil
}

// VerifyConfigContainsTable checks if a masking config file contains a specific table
func (tc *TestContext) VerifyConfigContainsTable(configPath, tableName string) error {
	data, err := os.ReadFile(configPath)
	if err != nil {
		return fmt.Errorf("failed to read config file: %w", err)
	}

	content := string(data)
	// Simple check - look for the table name in the config
	searchPattern := fmt.Sprintf("name: %s", tableName)
	if !strings.Contains(content, searchPattern) {
		return fmt.Errorf("config file does not contain table %q", tableName)
	}

	return nil
}

// VerifyConfigMarksAsView checks if a table/view is marked with is_view flag
func (tc *TestContext) VerifyConfigMarksAsView(configPath, name string, expectView bool) error {
	data, err := os.ReadFile(configPath)
	if err != nil {
		return fmt.Errorf("failed to read config file: %w", err)
	}

	content := string(data)
	lines := strings.Split(content, "\n")

	// Find the entry for this name and check if is_view: true follows
	for i, line := range lines {
		if strings.Contains(line, fmt.Sprintf("name: %s", name)) {
			// Look at surrounding lines for is_view
			start := i - 2
			if start < 0 {
				start = 0
			}
			end := i + 3
			if end > len(lines) {
				end = len(lines)
			}

			context := strings.Join(lines[start:end], "\n")
			hasIsView := strings.Contains(context, "is_view: true")

			if expectView && !hasIsView {
				return fmt.Errorf("expected %q to be marked as a view (is_view: true) but it wasn't", name)
			}
			if !expectView && hasIsView {
				return fmt.Errorf("expected %q NOT to be marked as a view but it has is_view: true", name)
			}
			return nil
		}
	}

	return fmt.Errorf("could not find %q in config file", name)
}

// defaultTestValkeyURL matches docker-compose.yml's Valkey, whose password
// defaults to pgproxy-dev (VALKEY_PASSWORD).
const defaultTestValkeyURL = "redis://:pgproxy-dev@localhost:6379"

// testValkeyURL is the Valkey the BDD tests use: TEST_VALKEY_URL when set
// (CI runs Valkey without a password), otherwise the docker-compose one.
func testValkeyURL() string {
	if v := os.Getenv("TEST_VALKEY_URL"); v != "" {
		return v
	}
	if pw := os.Getenv("VALKEY_PASSWORD"); pw != "" {
		return (&url.URL{Scheme: "redis", User: url.UserPassword("", pw), Host: "localhost:6379"}).String()
	}
	return defaultTestValkeyURL
}
