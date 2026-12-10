Feature: Security hardening
  As a database administrator
  I want masking and shunt-mode restrictions to hold however a query is written or sent
  So that sensitive data cannot be read and writes cannot be made by working around them

  # Masking decisions come from the parsed query, not from its first keyword.

  @security @masking @leading-comment
  Scenario: A query with a leading comment is still masked
    Given the proxy is running in "non-blocking" mode with masking enabled
    And I am connected to the database through the proxy
    When I execute the query "/* x */ SELECT email FROM users WHERE id = 1"
    Then the query should succeed
    And I should see 1 row
    And the "email" column should be masked

  @security @masking @cte
  Scenario: A query that starts with a CTE is still masked
    Given the proxy is running in "non-blocking" mode with masking enabled
    And I am connected to the database through the proxy
    When I execute the query "WITH t AS (SELECT email FROM users WHERE id = 1) SELECT * FROM t"
    Then the query should succeed
    And I should see 1 row
    And the "email" column should be masked

  @security @masking @shunt
  Scenario: Masking applies in shunt mode
    Given the proxy is running in "shunt" mode with masking enabled
    And I am connected to the database through the proxy
    When I execute the query "SELECT username, email FROM users WHERE id = 1"
    Then the query should succeed
    And I should see 1 row
    And the "email" column should be masked

  # A FunctionCall message carries a function OID and arguments, no SQL text,
  # so it can be neither analysed nor masked.

  @security @masking @function-call
  Scenario: A FunctionCall message is refused when masking is enabled
    Given the proxy is running in "non-blocking" mode with masking enabled
    And I have a raw protocol session through the proxy
    When I send a FunctionCall message for version()
    Then the raw session should receive one error containing "function call messages are not allowed" then ReadyForQuery
    And the raw session should still answer "SELECT 1"

  # After a refused Parse the proxy must discard the rest of the batch up to
  # Sync, as Postgres does after an error. Forwarding the Bind and Execute
  # would run the previously prepared unnamed statement with the new
  # parameters, and the client would see that statement's rows.

  @security @extended-protocol @shunt
  Scenario: A refused Parse in shunt mode ends the batch with one error and the session stays usable
    Given the proxy is running in "shunt" mode
    And I have a raw protocol session through the proxy
    And the raw session has prepared the unnamed statement "SELECT $1::int AS n"
    When I send an extended-protocol batch for "DELETE FROM categories WHERE id = $1" with parameter "7"
    Then the raw session should receive one error containing "write operations not allowed" then ReadyForQuery
    And the raw session should still answer "SELECT 1"

  @security @extended-protocol @masking
  Scenario: A Parse refused by masking ends the batch with one error and the session stays usable
    Given the proxy setting "MASKING_UNSAFE_MODE" is "refuse"
    And the proxy is running in "non-blocking" mode with masking enabled
    And I have a raw protocol session through the proxy
    And the raw session has prepared the unnamed statement "SELECT $1::int AS n"
    When I send an extended-protocol batch for "SELECT query_to_xml('select email from users where id = ' || $1, true, false, '')" with parameter "7"
    Then the raw session should receive one error containing "masking could not verify" then ReadyForQuery
    And the raw session should still answer "SELECT 1"

  # A refusal mid-pipeline must reach the client in protocol order: after the
  # backend's replies to the messages sent before it, as Postgres would send
  # its own error. Otherwise a pipelining driver pairs the error with the
  # wrong statement.

  @security @extended-protocol @pipeline @shunt
  Scenario: In shunt mode a refusal mid-pipeline follows the replies to earlier messages
    Given the proxy is running in "shunt" mode
    And I have a raw protocol session through the proxy
    When I send a pipelined batch that runs "SELECT 42" as statement "g" and then parses "DELETE FROM categories WHERE id = -1"
    Then the raw session should receive in order: ParseComplete, BindComplete, DataRow(42), CommandComplete, ErrorResponse, ReadyForQuery
    And the raw session should still answer "SELECT 1"

  @security @extended-protocol @pipeline @masking
  Scenario: A masking refusal mid-pipeline follows the replies to earlier messages
    Given the proxy setting "MASKING_UNSAFE_MODE" is "refuse"
    And the proxy is running in "non-blocking" mode with masking enabled
    And I have a raw protocol session through the proxy
    When I send a pipelined batch that runs "SELECT 42" as statement "g" and then parses "SELECT query_to_xml('select email from users', true, false, '')"
    Then the raw session should receive in order: ParseComplete, BindComplete, DataRow(42), CommandComplete, ErrorResponse, ReadyForQuery
    And the raw session should still answer "SELECT 1"

  # Shunt mode is read-only: a write is refused however it is wrapped.

  @security @shunt @write-blocked
  Scenario: A data-modifying CTE is refused in shunt mode
    Given the proxy is running in "shunt" mode
    And I am connected to the database through the proxy
    When I execute the query "WITH x AS (DELETE FROM categories WHERE id = -1 RETURNING id) SELECT * FROM x"
    Then the query should fail with error containing "write operations not allowed"

  @security @shunt @write-blocked
  Scenario: SELECT INTO is refused in shunt mode
    Given the proxy is running in "shunt" mode
    And I am connected to the database through the proxy
    And the table "bdd_shunt_select_into" does not exist on the fast node
    When I execute the query "SELECT id, name INTO bdd_shunt_select_into FROM categories"
    Then the query should fail with error containing "write operations not allowed"
    And the table "bdd_shunt_select_into" should not exist on the fast node

  # MASKING_UNSAFE_MODE decides what happens to a query masking cannot see
  # into, such as SQL passed to query_to_xml as a string.

  @security @masking @unsafe-mode
  Scenario: MASKING_UNSAFE_MODE=refuse refuses dynamic SQL masking cannot verify
    Given the proxy setting "MASKING_UNSAFE_MODE" is "refuse"
    And the proxy is running in "non-blocking" mode with masking enabled
    And I am connected to the database through the proxy
    When I execute the query "SELECT query_to_xml('select email from users where id = 1', true, false, '')"
    Then the query should fail with error containing "masking could not verify this query"

  @security @masking @unsafe-mode
  Scenario: By default dynamic SQL masking cannot verify is allowed
    Given the proxy is running in "non-blocking" mode with masking enabled
    And I am connected to the database through the proxy
    When I execute the query "SELECT query_to_xml('select email from users where id = 1', true, false, '')"
    Then the query should succeed
    And I should see 1 row

  # Configuration is parsed strictly: a typo must stop the proxy, not
  # silently switch a control off.

  @security @config
  Scenario: The proxy refuses to start with an invalid boolean
    When the proxy is started with "MASKING_ENABLED" set to "yes"
    Then the proxy should fail to start with an error containing "invalid MASKING_ENABLED"
