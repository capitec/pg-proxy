@real-bedrock @cache
Feature: Query Analysis Caching
  As a database administrator
  I want query analysis results to be cached
  So that subsequent identical queries are faster and don't require re-analysis

  # These tests use real AWS Bedrock API calls with caching
  # They require valid AWS credentials and will incur costs
  # Run with: INTEGRATION_TESTS=true GODOG_TAGS=@cache go test ./tests/... -v

  Background:
    Given the proxy is running in "blocking" mode with real Bedrock and caching
    And I am connected to the database through the proxy
    And the reporter database is clean

  @cache @cache-hit
  Scenario: Second execution of same query hits cache
    # First execution - should be a cache miss (calls Bedrock)
    When I execute the query "SELECT username, email FROM users WHERE id = 1"
    Then the query should succeed
    And the query should be a cache miss
    # Second execution - should be a cache hit
    When I execute the query "SELECT username, email FROM users WHERE id = 1"
    Then the query should succeed
    And the query should be a cache hit

  @cache @cache-hit
  Scenario: Cached approved query allows fast execution
    # First - analyzed and approved
    When I execute the query "SELECT COUNT(*) FROM orders WHERE user_id = 1"
    Then the query should succeed
    And the query should be reported as approved
    # Second - served from cache
    When I execute the query "SELECT COUNT(*) FROM orders WHERE user_id = 1"
    Then the query should succeed
    And the query should be a cache hit

  @cache @cache-hit @rejected
  Scenario: Cached rejected query still blocks
    # First - analyzed and rejected
    When I execute the query "SELECT * FROM users, orders"
    Then the query should fail
    And the query should be reported as rejected
    # Second - served from cache, still blocked
    When I execute the query "SELECT * FROM users, orders"
    Then the query should fail
    And the query should be a cache hit

  @cache @fingerprint
  Scenario: Queries with different parameters share fingerprint
    # Same query structure, different parameter value
    When I execute the query "SELECT username FROM users WHERE id = 1"
    Then the query should succeed
    And the query should be a cache miss
    # Different parameter, same fingerprint - should hit cache
    When I execute the query "SELECT username FROM users WHERE id = 2"
    Then the query should succeed
    And the query should be a cache hit
