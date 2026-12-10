package tests

import (
	"os"
	"testing"

	"pgproxy/tests/steps"

	"github.com/cucumber/godog"
	"github.com/cucumber/godog/colors"
)

var opts = godog.Options{
	Output:      colors.Colored(os.Stdout),
	Format:      "pretty",
	Paths:       []string{"features"},
	Randomize:   0, // Run in order
	Concurrency: 1, // Run sequentially
}

func TestFeatures(t *testing.T) {
	// Skip if databases aren't available
	if os.Getenv("INTEGRATION_TESTS") != "true" {
		t.Skip("Skipping integration tests. Set INTEGRATION_TESTS=true to run.")
	}

	suite := godog.TestSuite{
		ScenarioInitializer: steps.InitializeScenario,
		Options:             &opts,
	}

	if suite.Run() != 0 {
		t.Fatal("non-zero status returned, failed to run feature tests")
	}
}

func init() {
	// Allow overriding test output format
	// Options: pretty, progress, cucumber (JSON), junit
	if format := os.Getenv("GODOG_FORMAT"); format != "" {
		opts.Format = format
	}

	// Allow running specific tags
	// Examples:
	//   GODOG_TAGS=@real-bedrock  - only live LLM tests
	//   GODOG_TAGS=@shunt         - only shunt mode tests
	//   GODOG_TAGS=~@real-bedrock - exclude live LLM tests
	if tags := os.Getenv("GODOG_TAGS"); tags != "" {
		opts.Tags = tags
	}

	// JUnit output for CI
	// Set GODOG_FORMAT=junit and redirect output to file
	// Example: GODOG_FORMAT=junit go test ./tests/... > report.xml
}
