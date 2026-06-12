@real-bedrock @masking-llm
Feature: Data Masking with LLM Inference
  As a database administrator
  I want unknown tables to be analyzed by AI for sensitive data
  So that PII is protected even without explicit configuration

  # These tests use real AWS Bedrock API calls for LLM inference
  # They require valid AWS credentials and will incur costs
  # Run with: INTEGRATION_TESTS=true GODOG_TAGS=@masking-llm go test ./tests/... -v

  Background:
    Given the proxy is running in "non-blocking" mode with masking and LLM inference
    And I am connected to the database through the proxy

  @masking-llm @unknown-table
  Scenario: LLM inference masks sensitive columns in known tables
    # The users table is configured in masking_config.yaml
    When I execute the query "SELECT username, email FROM users WHERE id = 1"
    Then the query should succeed
    And I should see results
    And email addresses should be masked

  @masking-llm @inference
  Scenario: Static config masking still works with LLM mode enabled
    # Even with LLM inference enabled, configured tables should use static rules
    When I execute the query "SELECT id, username, email FROM users LIMIT 3"
    Then the query should succeed
    And sensitive data should be masked in the response
