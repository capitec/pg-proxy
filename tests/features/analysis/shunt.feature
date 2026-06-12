Feature: Shunt Mode
  As a database administrator
  I want the proxy to work in shunt mode
  So that writes and transactions are blocked

  Background:
    Given the proxy is running in "shunt" mode
    And I am connected to the database through the proxy
    And the reporter database is clean

  @shunt @select
  Scenario: SELECT queries pass through
    When I execute the query "SELECT username, email FROM users WHERE id = 1"
    Then the query should succeed
    And I should see results

  @shunt @write-blocked
  Scenario: INSERT queries are blocked in shunt mode
    When I execute the query "INSERT INTO categories (name) VALUES ('Shunt Test')"
    Then the query should fail with error containing "blocked"

  @shunt @write-blocked
  Scenario: UPDATE queries are blocked in shunt mode
    When I execute the query "UPDATE products SET stock_quantity = 100 WHERE id = 1"
    Then the query should fail with error containing "blocked"

  @shunt @write-blocked
  Scenario: DELETE queries are blocked in shunt mode
    When I execute the query "DELETE FROM categories WHERE id = 999"
    Then the query should fail with error containing "blocked"

  @shunt @transaction-blocked
  Scenario: BEGIN transaction is blocked in shunt mode
    When I execute the query "BEGIN"
    Then the query should fail with error containing "blocked"

  @shunt @transaction-blocked
  Scenario: START TRANSACTION is blocked in shunt mode
    When I execute the query "START TRANSACTION"
    Then the query should fail with error containing "blocked"

  @shunt @select
  Scenario: Complex SELECT queries work
    When I execute the query "SELECT u.username, o.total_amount FROM users u JOIN orders o ON o.user_id = u.id WHERE u.id = 1"
    Then the query should succeed
