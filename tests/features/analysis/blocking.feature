Feature: Blocking Mode
  As a database administrator
  I want the proxy to work in blocking mode
  So that I can test query routing without AI analysis

  Background:
    Given the proxy is running in "blocking" mode
    And I am connected to the database through the proxy
    And the reporter database is clean

  @blocking @passthrough
  Scenario: SELECT queries pass through when analysis disabled
    When I execute the query "SELECT username, email FROM users WHERE id = 1"
    Then the query should succeed
    And I should see results

  @blocking @passthrough
  Scenario: INSERT queries pass through
    When I execute the query "INSERT INTO categories (name) VALUES ('Test Category')"
    Then the query should succeed

  @blocking @passthrough
  Scenario: UPDATE queries pass through
    When I execute the query "UPDATE products SET stock_quantity = stock_quantity + 1 WHERE id = 1"
    Then the query should succeed

  @blocking @passthrough
  Scenario: DELETE queries pass through
    When I execute the query "DELETE FROM categories WHERE name = 'Test Category'"
    Then the query should succeed

  @blocking @join
  Scenario: JOIN queries work
    When I execute the query "SELECT u.username, o.status FROM users u JOIN orders o ON o.user_id = u.id LIMIT 5"
    Then the query should succeed
    And I should see results
