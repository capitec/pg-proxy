package steps

import (
	"context"
	"fmt"
	"strings"
	"time"

	"pgproxy/tests/support"

	"github.com/cucumber/godog"
)

var testCtx *support.TestContext

// InitializeScenario sets up the test context for each scenario
func InitializeScenario(ctx *godog.ScenarioContext) {
	ctx.Before(func(ctx context.Context, sc *godog.Scenario) (context.Context, error) {
		testCtx = support.NewTestContext()
		// Clean up shared state to prevent test contamination
		testCtx.CleanupSharedState()
		return ctx, nil
	})

	ctx.After(func(ctx context.Context, sc *godog.Scenario, err error) (context.Context, error) {
		if testCtx != nil {
			testCtx.CloseRawSession()
			_ = testCtx.StopProxy()
			_ = testCtx.DisconnectDatabases()
		}
		return ctx, nil
	})

	// Given steps - Proxy setup
	ctx.Step(`^the proxy is running in "([^"]*)" mode$`, theProxyIsRunningInMode)
	ctx.Step(`^the proxy is running in "([^"]*)" mode with masking enabled$`, theProxyIsRunningInModeWithMasking)
	ctx.Step(`^the proxy is running in "([^"]*)" mode with masking and LLM inference$`, theProxyIsRunningInModeWithMaskingLLM)
	ctx.Step(`^the proxy is running in "([^"]*)" mode with live LLM$`, theProxyIsRunningInModeWithLiveLLM)
	ctx.Step(`^the proxy is running in "([^"]*)" mode with live LLM and caching$`, theProxyIsRunningInModeWithLiveLLMAndCaching)
	ctx.Step(`^I am connected to the database through the proxy$`, iAmConnectedThroughProxy)
	ctx.Step(`^the reporter database is clean$`, theReporterDatabaseIsClean)
	ctx.Step(`^the config generator is running for schemas "([^"]*)"$`, theConfigGeneratorIsRunning)

	// When steps
	ctx.Step(`^I execute the query "([^"]*)"$`, iExecuteTheQuery)

	// Then steps - Query results
	ctx.Step(`^the query should succeed$`, theQueryShouldSucceed)
	ctx.Step(`^the query "([^"]*)" should succeed$`, theSpecificQueryShouldSucceed)
	ctx.Step(`^the query should fail$`, theQueryShouldFail)
	ctx.Step(`^the query should fail with error containing "([^"]*)"$`, theQueryShouldFailWithError)
	ctx.Step(`^I should see results$`, iShouldSeeResults)
	ctx.Step(`^I should see (\d+) rows?$`, iShouldSeeNRows)

	// Then steps - Reporting verification
	ctx.Step(`^the query should be reported as approved$`, theQueryShouldBeReportedAsApproved)
	ctx.Step(`^the query should be reported as rejected$`, theQueryShouldBeReportedAsRejected)
	ctx.Step(`^the query should be reported as blocked$`, theQueryShouldBeReportedAsBlocked)
	ctx.Step(`^the query should not be reported as blocked$`, theQueryShouldNotBeReportedAsBlocked)
	ctx.Step(`^the query should be reported with routed_to "([^"]*)"$`, theQueryShouldBeReportedWithRoutedTo)
	ctx.Step(`^the reporter should have (\d+) entries?$`, theReporterShouldHaveNEntries)

	// Then steps - Routing verification (shunt mode)
	ctx.Step(`^the query should be routed to the fast node$`, theQueryShouldBeRoutedToFastNode)
	ctx.Step(`^the query should be routed to the shunt node$`, theQueryShouldBeRoutedToShuntNode)

	// Then steps - Masking verification
	ctx.Step(`^sensitive data should be masked in the response$`, sensitiveDataShouldBeMaskedInResponse)
	ctx.Step(`^email addresses should be masked$`, emailAddressesShouldBeMasked)
	ctx.Step(`^the "([^"]*)" column should be masked$`, theColumnShouldBeMasked)
	ctx.Step(`^the "([^"]*)" column should be NULL$`, theColumnShouldBeNULL)
	ctx.Step(`^rows with NULL email should remain NULL$`, rowsWithNullEmailShouldRemainNull)
	ctx.Step(`^rows with non-NULL email should be masked$`, rowsWithNonNullEmailShouldBeMasked)

	// Then steps - Cache verification
	ctx.Step(`^the query should be a cache hit$`, theQueryShouldBeCacheHit)
	ctx.Step(`^the query should be a cache miss$`, theQueryShouldBeCacheMiss)

	// Then steps - Config generator
	ctx.Step(`^a config file should be generated at "([^"]*)"$`, aConfigFileShouldBeGeneratedAt)
	ctx.Step(`^the config file should contain table "([^"]*)"$`, theConfigFileShouldContainTable)
	ctx.Step(`^the config file should contain view "([^"]*)"$`, theConfigFileShouldContainView)
	ctx.Step(`^the config file should mark "([^"]*)" as a view$`, theConfigFileShouldMarkAsView)
	ctx.Step(`^the config file should not mark "([^"]*)" as a view$`, theConfigFileShouldNotMarkAsView)

	initializeSecuritySteps(ctx)
}

// Given step implementations

func theProxyIsRunningInMode(mode string) error {
	testCtx.SetProxyMode(mode)

	if err := testCtx.StartProxy(); err != nil {
		return fmt.Errorf("failed to start proxy: %w", err)
	}

	return nil
}

func theProxyIsRunningInModeWithMasking(mode string) error {
	testCtx.SetProxyMode(mode)
	testCtx.SetMaskingEnabled(true)

	if err := testCtx.StartProxy(); err != nil {
		return fmt.Errorf("failed to start proxy: %w", err)
	}

	return nil
}

func theProxyIsRunningInModeWithMaskingLLM(mode string) error {
	testCtx.SetProxyMode(mode)
	testCtx.SetMaskingEnabledWithLLM(true)

	if err := testCtx.StartProxy(); err != nil {
		return fmt.Errorf("failed to start proxy: %w", err)
	}

	return nil
}

func theProxyIsRunningInModeWithLiveLLM(mode string) error {
	testCtx.SetProxyMode(mode)
	testCtx.UseLiveLLM()

	if err := testCtx.StartProxy(); err != nil {
		return fmt.Errorf("failed to start proxy: %w", err)
	}

	return nil
}

func theProxyIsRunningInModeWithLiveLLMAndCaching(mode string) error {
	testCtx.SetProxyMode(mode)
	testCtx.UseLiveLLMWithCaching()

	if err := testCtx.StartProxy(); err != nil {
		return fmt.Errorf("failed to start proxy: %w", err)
	}

	return nil
}

func theConfigGeneratorIsRunning(schemas string) error {
	// Create a temp file for output
	tmpFile := "/tmp/pgproxy_test_config.yaml"
	testCtx.SetConfigGeneratorMode(schemas, tmpFile)

	// Config generator mode doesn't start a proxy - it generates and exits
	// We need to run it differently
	if err := testCtx.RunConfigGenerator(); err != nil {
		return fmt.Errorf("failed to run config generator: %w", err)
	}

	return nil
}

func iAmConnectedThroughProxy() error {
	return testCtx.ConnectDatabases()
}

func theReporterDatabaseIsClean() error {
	if err := testCtx.CleanupReporterDB(); err != nil {
		// Reporter DB might not be available - that's ok for basic tests
		return nil
	}
	return nil
}

// When step implementations

func iExecuteTheQuery(query string) error {
	return testCtx.ExecuteQueryThroughProxy(query)
}

// Then step implementations

func theQueryShouldSucceed() error {
	if err := testCtx.GetLastError(); err != nil {
		stdout, stderr := testCtx.GetProxyOutput()
		return fmt.Errorf("expected query to succeed, but got error: %v\nProxy stdout: %s\nProxy stderr: %s", err, stdout, stderr)
	}
	return nil
}

func theSpecificQueryShouldSucceed(query string) error {
	if err := testCtx.ExecuteQueryThroughProxy(query); err != nil {
		return err
	}
	return theQueryShouldSucceed()
}

func theQueryShouldFail() error {
	if testCtx.GetLastError() == nil {
		return fmt.Errorf("expected query to fail, but it succeeded")
	}
	return nil
}

func theQueryShouldFailWithError(expected string) error {
	err := testCtx.GetLastError()
	if err == nil {
		return fmt.Errorf("expected query to fail with error containing %q, but it succeeded", expected)
	}
	if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(expected)) {
		return fmt.Errorf("expected error to contain %q, but got: %v", expected, err)
	}
	return nil
}

func iShouldSeeResults() error {
	results := testCtx.GetQueryResults()
	if len(results) == 0 {
		return fmt.Errorf("expected to see results, but got none")
	}
	return nil
}

func iShouldSeeNRows(n int) error {
	results := testCtx.GetQueryResults()
	if len(results) != n {
		return fmt.Errorf("expected %d rows, but got %d", n, len(results))
	}
	return nil
}

func theQueryShouldBeReportedAsApproved() error {
	// Wait a bit for async reporting
	time.Sleep(500 * time.Millisecond)

	results, err := testCtx.QueryReporterDB(
		"SELECT approved FROM query_issues ORDER BY timestamp DESC LIMIT 1",
	)
	if err != nil {
		return fmt.Errorf("failed to query reporter DB: %w", err)
	}
	if len(results) == 0 {
		return fmt.Errorf("no entries found in reporter database")
	}

	approved, ok := results[0]["approved"].(bool)
	if !ok || !approved {
		return fmt.Errorf("expected query to be reported as approved, but it wasn't")
	}
	return nil
}

func theQueryShouldBeReportedAsRejected() error {
	time.Sleep(500 * time.Millisecond)

	results, err := testCtx.QueryReporterDB(
		"SELECT approved FROM query_issues ORDER BY timestamp DESC LIMIT 1",
	)
	if err != nil {
		return fmt.Errorf("failed to query reporter DB: %w", err)
	}
	if len(results) == 0 {
		return fmt.Errorf("no entries found in reporter database")
	}

	approved, ok := results[0]["approved"].(bool)
	if !ok || approved {
		return fmt.Errorf("expected query to be reported as rejected, but it was approved")
	}
	return nil
}

func theQueryShouldBeReportedAsBlocked() error {
	time.Sleep(500 * time.Millisecond)

	results, err := testCtx.QueryReporterDB(
		"SELECT was_blocked FROM query_issues ORDER BY timestamp DESC LIMIT 1",
	)
	if err != nil {
		return fmt.Errorf("failed to query reporter DB: %w", err)
	}
	if len(results) == 0 {
		return fmt.Errorf("no entries found in reporter database")
	}

	blocked, ok := results[0]["was_blocked"].(bool)
	if !ok || !blocked {
		return fmt.Errorf("expected query to be reported as blocked, but it wasn't")
	}
	return nil
}

func theQueryShouldNotBeReportedAsBlocked() error {
	time.Sleep(500 * time.Millisecond)

	results, err := testCtx.QueryReporterDB(
		"SELECT was_blocked FROM query_issues ORDER BY timestamp DESC LIMIT 1",
	)
	if err != nil {
		return fmt.Errorf("failed to query reporter DB: %w", err)
	}
	if len(results) == 0 {
		return fmt.Errorf("no entries found in reporter database")
	}

	blocked, ok := results[0]["was_blocked"].(bool)
	if ok && blocked {
		return fmt.Errorf("expected query NOT to be reported as blocked, but it was")
	}
	return nil
}

func theQueryShouldBeReportedWithRoutedTo(expected string) error {
	time.Sleep(500 * time.Millisecond)

	results, err := testCtx.QueryReporterDB(
		"SELECT routed_to FROM query_issues ORDER BY timestamp DESC LIMIT 1",
	)
	if err != nil {
		return fmt.Errorf("failed to query reporter DB: %w", err)
	}
	if len(results) == 0 {
		return fmt.Errorf("no entries found in reporter database")
	}

	routedTo, _ := results[0]["routed_to"].(string)
	if routedTo != expected {
		return fmt.Errorf("expected routed_to to be %q, but got %q", expected, routedTo)
	}
	return nil
}

func theReporterShouldHaveNEntries(n int) error {
	time.Sleep(500 * time.Millisecond)

	results, err := testCtx.QueryReporterDB("SELECT COUNT(*) as count FROM query_issues")
	if err != nil {
		return fmt.Errorf("failed to query reporter DB: %w", err)
	}

	count, _ := results[0]["count"].(int64)
	if int(count) != n {
		return fmt.Errorf("expected %d entries in reporter, but got %d", n, count)
	}
	return nil
}

func theQueryShouldBeRoutedToFastNode() error {
	return theQueryShouldBeReportedWithRoutedTo("fast")
}

func theQueryShouldBeRoutedToShuntNode() error {
	return theQueryShouldBeReportedWithRoutedTo("shunt")
}

func sensitiveDataShouldBeMaskedInResponse() error {
	results := testCtx.GetQueryResults()
	for _, row := range results {
		for _, val := range row {
			str, ok := val.(string)
			if !ok {
				continue
			}
			// Check for unmasked email patterns
			if strings.Contains(str, "@") && !strings.Contains(str, "***") {
				return fmt.Errorf("found unmasked email address: %s", str)
			}
		}
	}
	return nil
}

func emailAddressesShouldBeMasked() error {
	results := testCtx.GetQueryResults()
	for _, row := range results {
		email, ok := row["email"].(string)
		if !ok {
			continue
		}
		// Check that email is masked (should contain *** or similar)
		if strings.Contains(email, "@") && !strings.Contains(email, "***") {
			return fmt.Errorf("email address is not masked: %s", email)
		}
	}
	return nil
}

func theColumnShouldBeMasked(columnName string) error {
	results := testCtx.GetQueryResults()
	if len(results) == 0 {
		return fmt.Errorf("no results to check")
	}

	for _, row := range results {
		val, exists := row[columnName]
		if !exists {
			return fmt.Errorf("column %q not found in results", columnName)
		}
		// Skip NULL values
		if val == nil {
			continue
		}
		str, ok := val.(string)
		if !ok {
			continue
		}
		// Check that value is masked (should be *** for full mask, or contain ***)
		if str != "***" && !strings.Contains(str, "***") {
			return fmt.Errorf("column %q is not masked: %s", columnName, str)
		}
	}
	return nil
}

func theColumnShouldBeNULL(columnName string) error {
	results := testCtx.GetQueryResults()
	if len(results) == 0 {
		return fmt.Errorf("no results to check")
	}

	for _, row := range results {
		val, exists := row[columnName]
		if !exists {
			return fmt.Errorf("column %q not found in results", columnName)
		}
		if val != nil {
			return fmt.Errorf("expected column %q to be NULL, but got: %v", columnName, val)
		}
	}
	return nil
}

func rowsWithNullEmailShouldRemainNull() error {
	results := testCtx.GetQueryResults()
	// We know from test data that Bob (row 2) and Diana (row 4) have NULL emails
	// Check that NULL values stayed NULL (not converted to '***' or empty string)
	for _, row := range results {
		name, _ := row["name"].(string)
		email := row["email"]

		// Bob and Diana should have NULL emails
		if name == "Bob" || name == "Diana" {
			if email != nil {
				return fmt.Errorf("expected NULL email for %s, but got: %v", name, email)
			}
		}
	}
	return nil
}

func rowsWithNonNullEmailShouldBeMasked() error {
	results := testCtx.GetQueryResults()
	for _, row := range results {
		name, _ := row["name"].(string)
		email := row["email"]

		// Skip NULL emails
		if email == nil {
			continue
		}

		emailStr, ok := email.(string)
		if !ok {
			continue
		}

		// Alice, Charlie, Eve should have masked emails
		if name == "Alice" || name == "Charlie" || name == "Eve" {
			if !strings.Contains(emailStr, "***") {
				return fmt.Errorf("expected masked email for %s, but got: %s", name, emailStr)
			}
		}
	}
	return nil
}

func theQueryShouldBeCacheHit() error {
	time.Sleep(500 * time.Millisecond)

	results, err := testCtx.QueryReporterDB(
		"SELECT cache_hit FROM query_issues ORDER BY timestamp DESC LIMIT 1",
	)
	if err != nil {
		return fmt.Errorf("failed to query reporter DB: %w", err)
	}
	if len(results) == 0 {
		return fmt.Errorf("no entries found in reporter database")
	}

	cacheHit, ok := results[0]["cache_hit"].(bool)
	if !ok || !cacheHit {
		return fmt.Errorf("expected query to be a cache hit, but it wasn't")
	}
	return nil
}

func theQueryShouldBeCacheMiss() error {
	time.Sleep(500 * time.Millisecond)

	results, err := testCtx.QueryReporterDB(
		"SELECT cache_hit FROM query_issues ORDER BY timestamp DESC LIMIT 1",
	)
	if err != nil {
		return fmt.Errorf("failed to query reporter DB: %w", err)
	}
	if len(results) == 0 {
		return fmt.Errorf("no entries found in reporter database")
	}

	cacheHit, ok := results[0]["cache_hit"].(bool)
	if ok && cacheHit {
		return fmt.Errorf("expected query to be a cache miss, but it was a cache hit")
	}
	return nil
}

func aConfigFileShouldBeGeneratedAt(path string) error {
	return testCtx.VerifyFileExists(path)
}

func theConfigFileShouldContainTable(tableName string) error {
	return testCtx.VerifyConfigContainsTable("/tmp/pgproxy_test_config.yaml", tableName)
}

func theConfigFileShouldContainView(viewName string) error {
	return testCtx.VerifyConfigContainsTable("/tmp/pgproxy_test_config.yaml", viewName)
}

func theConfigFileShouldMarkAsView(name string) error {
	return testCtx.VerifyConfigMarksAsView("/tmp/pgproxy_test_config.yaml", name, true)
}

func theConfigFileShouldNotMarkAsView(name string) error {
	return testCtx.VerifyConfigMarksAsView("/tmp/pgproxy_test_config.yaml", name, false)
}
