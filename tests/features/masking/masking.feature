Feature: Data Masking
  As a database administrator
  I want sensitive data to be masked in query responses
  So that PII and sensitive information is protected

  Background:
    Given the proxy is running in "non-blocking" mode with masking enabled
    And I am connected to the database through the proxy

  @masking @email
  Scenario: Email addresses are masked in results
    When I execute the query "SELECT username, email FROM users WHERE id = 1"
    Then the query should succeed
    And I should see results
    And email addresses should be masked

  @masking @multiple-rows
  Scenario: Masking works across multiple result rows
    When I execute the query "SELECT username, email FROM users LIMIT 5"
    Then the query should succeed
    And I should see results
    And sensitive data should be masked in the response

  @masking @join
  Scenario: Masking works with JOIN queries
    When I execute the query "SELECT u.username, u.email, o.status FROM users u JOIN orders o ON o.user_id = u.id LIMIT 5"
    Then the query should succeed
    And sensitive data should be masked in the response

  @masking @where-unaffected
  Scenario: Masking does not affect WHERE clause filtering
    When I execute the query "SELECT id, username FROM users WHERE email = 'user1@example.com'"
    Then the query should succeed
    And I should see 1 row

  @masking @non-sensitive
  Scenario: Non-sensitive columns are not masked
    When I execute the query "SELECT id, username, created_at FROM users WHERE id = 1"
    Then the query should succeed
    And I should see results

  # SELECT * tests
  @masking @select-star
  Scenario: SELECT * expands and masks sensitive columns
    When I execute the query "SELECT * FROM users WHERE id = 1"
    Then the query should succeed
    And I should see results
    And email addresses should be masked

  @masking @select-star
  Scenario: SELECT * from table with alias works
    When I execute the query "SELECT * FROM users u WHERE u.id = 1"
    Then the query should succeed
    And I should see results
    And email addresses should be masked

  # View masking tests
  @masking @views
  Scenario: Masking works on simple view
    When I execute the query "SELECT * FROM user_emails WHERE id = 1"
    Then the query should succeed
    And I should see results
    And email addresses should be masked

  @masking @views
  Scenario: Masking works on join view with multiple sensitive columns
    When I execute the query "SELECT * FROM order_summary LIMIT 5"
    Then the query should succeed
    And I should see results
    And email addresses should be masked
    And the "total_amount" column should be masked

  @masking @views
  Scenario: View with no sensitive data passes through unchanged
    When I execute the query "SELECT * FROM product_catalog LIMIT 5"
    Then the query should succeed
    And I should see results

  # NULL handling tests
  @masking @null-handling
  Scenario: NULL values remain NULL after masking
    When I execute the query "SELECT * FROM test_nullable_pii WHERE name = 'Bob'"
    Then the query should succeed
    And I should see 1 row
    And the "email" column should be NULL

  @masking @null-handling
  Scenario: Masking preserves NULLs while masking non-NULL values
    When I execute the query "SELECT name, email, phone FROM test_nullable_pii ORDER BY id"
    Then the query should succeed
    And I should see 5 rows
    And rows with NULL email should remain NULL
    And rows with non-NULL email should be masked
