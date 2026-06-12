Feature: Configuration Validation
  As a system administrator
  I want the proxy to work correctly in each mode
  So that I can verify the setup

  @config @blocking
  Scenario: Proxy starts and works in blocking mode
    Given the proxy is running in "blocking" mode
    And I am connected to the database through the proxy
    When I execute the query "SELECT 1 AS test"
    Then the query should succeed

  @config @non-blocking
  Scenario: Proxy starts and works in non-blocking mode
    Given the proxy is running in "non-blocking" mode
    And I am connected to the database through the proxy
    When I execute the query "SELECT 1 AS test"
    Then the query should succeed

  @config @shunt
  Scenario: Proxy starts and works in shunt mode
    Given the proxy is running in "shunt" mode
    And I am connected to the database through the proxy
    When I execute the query "SELECT 1 AS test"
    Then the query should succeed
