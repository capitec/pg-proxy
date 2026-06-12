@real-bedrock
Feature: Real Bedrock Integration
  As a database administrator
  I want to verify the AI correctly analyzes queries
  So that I have confidence in production behavior

  # These tests use real AWS Bedrock API calls
  # They require valid AWS credentials and will incur costs
  # Run with: INTEGRATION_TESTS=true GODOG_TAGS=@real-bedrock go test ./tests/... -v

  Background:
    Given the proxy is running in "blocking" mode with real Bedrock
    And I am connected to the database through the proxy
    And the reporter database is clean

  @real-bedrock @approved
  Scenario: Simple indexed SELECT is approved
    When I execute the query "SELECT username, email FROM users WHERE id = 1"
    Then the query should succeed
    And I should see results
    And the query should be reported as approved

  @real-bedrock @approved
  Scenario: Indexed JOIN query is approved
    When I execute the query "SELECT u.username, o.status FROM users u JOIN orders o ON o.user_id = u.id WHERE u.id = 1"
    Then the query should succeed
    And the query should be reported as approved

  @real-bedrock @rejected
  Scenario: Cartesian product is rejected
    When I execute the query "SELECT * FROM users, orders"
    Then the query should fail
    And the query should be reported as rejected
    And the query should be reported as blocked

  @real-bedrock @approved
  Scenario: Full table scan on small table is approved
    # Note: The users table has ~1000 rows which the LLM considers acceptable
    # For truly large tables in production, this would be rejected
    When I execute the query "SELECT * FROM users"
    Then the query should succeed
    And the query should be reported as approved

  @real-bedrock @approved
  Scenario: SELECT with LIKE wildcard prefix on small table is approved
    # Note: With only 1000 rows, the LLM correctly determines this is acceptable
    # A leading wildcard like '%@example.com' prevents index usage, but on small tables this is fine
    When I execute the query "SELECT * FROM users WHERE email LIKE '%@example.com'"
    Then the query should succeed
    And the query should be reported as approved

  @real-bedrock @approved
  Scenario: COUNT with proper filter is approved
    When I execute the query "SELECT COUNT(*) FROM orders WHERE user_id = 1"
    Then the query should succeed
    And the query should be reported as approved

  @real-bedrock @approved
  Scenario: LIMIT clause helps approval
    When I execute the query "SELECT * FROM products LIMIT 10"
    Then the query should succeed
    And the query should be reported as approved
