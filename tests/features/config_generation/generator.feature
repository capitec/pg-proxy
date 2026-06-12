@real-bedrock @config-generator
Feature: Masking Config Generator
  As a database administrator
  I want to automatically generate masking configuration
  So that sensitive columns are identified without manual inspection

  # These tests use real AWS Bedrock API calls for LLM analysis
  # They require valid AWS credentials and will incur costs
  # Run with: INTEGRATION_TESTS=true GODOG_TAGS=@config-generator go test ./tests/... -v

  @config-generator @generate
  Scenario: Generator creates config file for public schema
    Given the config generator is running for schemas "public"
    Then a config file should be generated at "/tmp/pgproxy_test_config.yaml"
    And the config file should contain table "users"

  @config-generator @generate @tables
  Scenario: Generator identifies multiple tables
    Given the config generator is running for schemas "public"
    Then a config file should be generated at "/tmp/pgproxy_test_config.yaml"
    And the config file should contain table "users"
    And the config file should contain table "orders"
    And the config file should contain table "products"

  @config-generator @views
  Scenario: Generator includes views in config
    Given the config generator is running for schemas "public"
    Then a config file should be generated at "/tmp/pgproxy_test_config.yaml"
    And the config file should contain table "users"
    And the config file should contain view "user_emails"
    And the config file should contain view "order_summary"
    And the config file should contain view "product_catalog"

  @config-generator @views
  Scenario: Generator marks views with is_view flag
    Given the config generator is running for schemas "public"
    Then a config file should be generated at "/tmp/pgproxy_test_config.yaml"
    And the config file should mark "user_emails" as a view
    And the config file should not mark "users" as a view
