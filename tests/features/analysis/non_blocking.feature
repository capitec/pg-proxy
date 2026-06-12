Feature: Non-Blocking Mode
  As a database administrator
  I want the proxy to work in non-blocking mode
  So that queries pass through while being logged

  Background:
    Given the proxy is running in "non-blocking" mode
    And I am connected to the database through the proxy
    And the reporter database is clean

  @non-blocking @passthrough
  Scenario: SELECT queries pass through
    When I execute the query "SELECT username, email FROM users WHERE id = 1"
    Then the query should succeed
    And I should see results

  @non-blocking @full-scan
  Scenario: Full table scan passes through
    When I execute the query "SELECT * FROM users"
    Then the query should succeed
    And I should see results

  @non-blocking @cartesian
  Scenario: Cartesian product passes through
    When I execute the query "SELECT users.username, orders.status FROM users, orders LIMIT 10"
    Then the query should succeed

  @non-blocking @write
  Scenario: Write queries pass through
    When I execute the query "INSERT INTO categories (name) VALUES ('Non-blocking Test')"
    Then the query should succeed
    When I execute the query "DELETE FROM categories WHERE name = 'Non-blocking Test'"
    Then the query should succeed
