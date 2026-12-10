package proxy

import (
	"encoding/binary"
	"testing"

	"github.com/jackc/pgx/v5/pgproto3"
)

func TestParseStartupParams(t *testing.T) {
	tests := []struct {
		name     string
		body     []byte
		expected StartupParams
	}{
		{
			name: "basic startup message",
			body: buildTestStartupBody(map[string]string{
				"user":     "testuser",
				"database": "testdb",
			}),
			expected: StartupParams{
				ProtocolVersion: 196608, // 3.0
				User:            "testuser",
				Database:        "testdb",
				Options: map[string]string{
					"user":     "testuser",
					"database": "testdb",
				},
			},
		},
		{
			name: "with application_name",
			body: buildTestStartupBody(map[string]string{
				"user":             "testuser",
				"database":         "testdb",
				"application_name": "myapp",
			}),
			expected: StartupParams{
				ProtocolVersion: 196608,
				User:            "testuser",
				Database:        "testdb",
				Application:     "myapp",
				Options: map[string]string{
					"user":             "testuser",
					"database":         "testdb",
					"application_name": "myapp",
				},
			},
		},
		{
			name:     "empty body",
			body:     []byte{},
			expected: StartupParams{Options: map[string]string{}},
		},
		{
			name:     "body too short",
			body:     []byte{0, 0, 3},
			expected: StartupParams{Options: map[string]string{}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := parseStartupParams(tt.body)

			if result.ProtocolVersion != tt.expected.ProtocolVersion {
				t.Errorf("ProtocolVersion = %d, want %d", result.ProtocolVersion, tt.expected.ProtocolVersion)
			}
			if result.User != tt.expected.User {
				t.Errorf("User = %q, want %q", result.User, tt.expected.User)
			}
			if result.Database != tt.expected.Database {
				t.Errorf("Database = %q, want %q", result.Database, tt.expected.Database)
			}
			if result.Application != tt.expected.Application {
				t.Errorf("Application = %q, want %q", result.Application, tt.expected.Application)
			}
		})
	}
}

func TestInjectApplicationName(t *testing.T) {
	tests := []struct {
		name            string
		body            []byte
		jwtUser         string
		expectedAppName string
	}{
		{
			name: "inject into message without application_name",
			body: buildTestStartupBody(map[string]string{
				"user":     "testuser",
				"database": "testdb",
			}),
			jwtUser:         "user@example.com",
			expectedAppName: "jwt:user@example.com",
		},
		{
			name: "replace existing application_name",
			body: buildTestStartupBody(map[string]string{
				"user":             "testuser",
				"database":         "testdb",
				"application_name": "oldapp",
			}),
			jwtUser:         "admin@corp.com",
			expectedAppName: "jwt:admin@corp.com",
		},
		{
			name:            "empty body returns unchanged",
			body:            []byte{},
			jwtUser:         "user@example.com",
			expectedAppName: "",
		},
		{
			name:            "short body returns unchanged",
			body:            []byte{0, 0, 3},
			jwtUser:         "user@example.com",
			expectedAppName: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := injectApplicationName(tt.body, tt.jwtUser)

			if len(tt.body) < 4 {
				// Should return unchanged for invalid body
				if len(result) != len(tt.body) {
					t.Errorf("expected unchanged body for invalid input")
				}
				return
			}

			// Parse result and check application_name
			params := parseStartupParams(result)
			if params.Application != tt.expectedAppName {
				t.Errorf("Application = %q, want %q", params.Application, tt.expectedAppName)
			}
			if params.Options["application_name"] != tt.expectedAppName {
				t.Errorf("Options[application_name] = %q, want %q", params.Options["application_name"], tt.expectedAppName)
			}

			// Verify other params are preserved
			if params.User != "testuser" {
				t.Errorf("User not preserved: got %q, want %q", params.User, "testuser")
			}
			if params.Database != "testdb" {
				t.Errorf("Database not preserved: got %q, want %q", params.Database, "testdb")
			}
		})
	}
}

func TestReplaceStartupCredentials(t *testing.T) {
	tests := []struct {
		name            string
		body            []byte
		backendUser     string
		backendDatabase string
		jwtEmail        string
		expectedUser    string
		expectedDB      string
		expectedAppName string
	}{
		{
			name: "replace user and database",
			body: buildTestStartupBody(map[string]string{
				"user":     "clientuser",
				"database": "clientdb",
			}),
			backendUser:     "pgproxy_service",
			backendDatabase: "production",
			jwtEmail:        "alice@company.com",
			expectedUser:    "pgproxy_service",
			expectedDB:      "production",
			expectedAppName: "jwt:alice@company.com",
		},
		{
			name: "replace user only, keep client database",
			body: buildTestStartupBody(map[string]string{
				"user":     "clientuser",
				"database": "shareddb",
			}),
			backendUser:     "pgproxy_service",
			backendDatabase: "", // Empty means keep client's database
			jwtEmail:        "bob@company.com",
			expectedUser:    "pgproxy_service",
			expectedDB:      "shareddb",
			expectedAppName: "jwt:bob@company.com",
		},
		{
			name: "replace with UPN email",
			body: buildTestStartupBody(map[string]string{
				"user":     "ignored",
				"database": "ignored",
			}),
			backendUser:     "backend_user",
			backendDatabase: "backend_db",
			jwtEmail:        "user@company.onmicrosoft.com",
			expectedUser:    "backend_user",
			expectedDB:      "backend_db",
			expectedAppName: "jwt:user@company.onmicrosoft.com",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := replaceStartupCredentials(tt.body, tt.backendUser, tt.backendDatabase, tt.jwtEmail, false)

			// Parse result
			params := parseStartupParams(result)

			// Verify user was replaced
			if params.User != tt.expectedUser {
				t.Errorf("User = %q, want %q", params.User, tt.expectedUser)
			}
			if params.Options["user"] != tt.expectedUser {
				t.Errorf("Options[user] = %q, want %q", params.Options["user"], tt.expectedUser)
			}

			// Verify database
			if params.Database != tt.expectedDB {
				t.Errorf("Database = %q, want %q", params.Database, tt.expectedDB)
			}
			if params.Options["database"] != tt.expectedDB {
				t.Errorf("Options[database] = %q, want %q", params.Options["database"], tt.expectedDB)
			}

			// Verify application_name was injected
			if params.Application != tt.expectedAppName {
				t.Errorf("Application = %q, want %q", params.Application, tt.expectedAppName)
			}
			if params.Options["application_name"] != tt.expectedAppName {
				t.Errorf("Options[application_name] = %q, want %q", params.Options["application_name"], tt.expectedAppName)
			}
		})
	}
}

func TestBuildStartupMessage(t *testing.T) {
	tests := []struct {
		name   string
		params StartupParams
	}{
		{
			name: "basic params",
			params: StartupParams{
				ProtocolVersion: 196608,
				User:            "testuser",
				Database:        "testdb",
				Options: map[string]string{
					"user":     "testuser",
					"database": "testdb",
				},
			},
		},
		{
			name: "with application_name",
			params: StartupParams{
				ProtocolVersion: 196608,
				User:            "testuser",
				Database:        "testdb",
				Application:     "myapp",
				Options: map[string]string{
					"user":             "testuser",
					"database":         "testdb",
					"application_name": "myapp",
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := buildStartupMessage(tt.params)

			// Verify length field
			if len(result) < 8 {
				t.Fatalf("result too short: %d bytes", len(result))
			}
			declaredLen := binary.BigEndian.Uint32(result[:4])
			if int(declaredLen) != len(result) {
				t.Errorf("length mismatch: declared %d, actual %d", declaredLen, len(result))
			}

			// Verify protocol version
			protoVersion := binary.BigEndian.Uint32(result[4:8])
			if protoVersion != tt.params.ProtocolVersion {
				t.Errorf("protocol version = %d, want %d", protoVersion, tt.params.ProtocolVersion)
			}

			// Parse back and verify
			parsed := parseStartupParams(result[4:]) // Skip length prefix
			if parsed.User != tt.params.User {
				t.Errorf("User = %q, want %q", parsed.User, tt.params.User)
			}
			if parsed.Database != tt.params.Database {
				t.Errorf("Database = %q, want %q", parsed.Database, tt.params.Database)
			}
		})
	}
}

func TestShouldSkipAnalysis(t *testing.T) {
	tests := []struct {
		query    string
		expected bool
	}{
		{"SET client_encoding = 'UTF8'", true},
		{"SHOW server_version", true},
		{"BEGIN", true},
		{"COMMIT", true},
		{"ROLLBACK", true},
		{"DEALLOCATE ALL", true},
		{"SELECT * FROM pg_catalog.pg_tables", true},
		{"SELECT * FROM information_schema.columns", true},
		{"SELECT * FROM users", false},
		{"INSERT INTO users VALUES (1)", false},
		{"  SET search_path = public", true}, // with leading whitespace
	}

	for _, tt := range tests {
		t.Run(tt.query, func(t *testing.T) {
			result := shouldSkipAnalysis(tt.query)
			if result != tt.expected {
				t.Errorf("shouldSkipAnalysis(%q) = %v, want %v", tt.query, result, tt.expected)
			}
		})
	}
}

func TestIsWriteQuery(t *testing.T) {
	tests := []struct {
		query    string
		expected bool
	}{
		{"INSERT INTO users VALUES (1)", true},
		{"UPDATE users SET name = 'foo'", true},
		{"DELETE FROM users", true},
		{"TRUNCATE users", true},
		{"DROP TABLE users", true},
		{"CREATE TABLE users (id int)", true},
		{"ALTER TABLE users ADD COLUMN name text", true},
		{"GRANT SELECT ON users TO reader", true},
		{"REVOKE SELECT ON users FROM reader", true},
		{"COPY users FROM '/tmp/data.csv'", true},
		{"SELECT * FROM users", false},
		{"SELECT 1", false},
		{"  INSERT INTO users VALUES (1)", true}, // with leading whitespace
	}

	for _, tt := range tests {
		t.Run(tt.query, func(t *testing.T) {
			result := isWriteQuery(tt.query)
			if result != tt.expected {
				t.Errorf("isWriteQuery(%q) = %v, want %v", tt.query, result, tt.expected)
			}
		})
	}
}

func TestIsTransactionQuery(t *testing.T) {
	tests := []struct {
		query    string
		expected bool
	}{
		{"BEGIN", true},
		{"BEGIN TRANSACTION", true},
		{"START TRANSACTION", true},
		{"COMMIT", true},
		{"ROLLBACK", true},
		{"SAVEPOINT mysavepoint", true},
		{"RELEASE SAVEPOINT mysavepoint", true},
		{"SELECT * FROM users", false},
		{"  BEGIN", true}, // with leading whitespace
	}

	for _, tt := range tests {
		t.Run(tt.query, func(t *testing.T) {
			result := isTransactionQuery(tt.query)
			if result != tt.expected {
				t.Errorf("isTransactionQuery(%q) = %v, want %v", tt.query, result, tt.expected)
			}
		})
	}
}

func TestFingerprintQuery(t *testing.T) {
	tests := []struct {
		name     string
		query1   string
		query2   string
		shouldEq bool
	}{
		{
			name:     "same query same fingerprint",
			query1:   "SELECT * FROM users",
			query2:   "SELECT * FROM users",
			shouldEq: true,
		},
		{
			name:     "different literals same fingerprint",
			query1:   "SELECT * FROM users WHERE id = 1",
			query2:   "SELECT * FROM users WHERE id = 2",
			shouldEq: true,
		},
		{
			name:     "different string literals same fingerprint",
			query1:   "SELECT * FROM users WHERE name = 'alice'",
			query2:   "SELECT * FROM users WHERE name = 'bob'",
			shouldEq: true,
		},
		{
			name:     "different whitespace same fingerprint",
			query1:   "SELECT * FROM  users",
			query2:   "SELECT *  FROM users",
			shouldEq: true,
		},
		{
			name:     "different tables different fingerprint",
			query1:   "SELECT * FROM users",
			query2:   "SELECT * FROM orders",
			shouldEq: false,
		},
		{
			name:     "multiple different constants same fingerprint",
			query1:   "SELECT * FROM users WHERE id = 1 AND age = 25 AND name = 'alice'",
			query2:   "SELECT * FROM users WHERE id = 999 AND age = 42 AND name = 'robert'",
			shouldEq: true,
		},
		{
			name:     "different whitespace and newlines same fingerprint",
			query1:   "SELECT *\nFROM users\nWHERE id = 1",
			query2:   "SELECT   *   FROM   users   WHERE   id = 1",
			shouldEq: true,
		},
		{
			name:     "case differences same fingerprint",
			query1:   "SELECT * FROM users WHERE name = 'Alice'",
			query2:   "SELECT * FROM users WHERE name = 'ALICE'",
			shouldEq: true,
		},
		{
			name:     "IN clause with different values same fingerprint",
			query1:   "SELECT * FROM users WHERE id IN (1, 2, 3)",
			query2:   "SELECT * FROM users WHERE id IN (5, 10, 15, 20)",
			shouldEq: true,
		},
		{
			name:     "complex WHERE clause with different values same fingerprint",
			query1:   "SELECT * FROM orders WHERE user_id = 123 AND total > 100.50 AND status = 'pending'",
			query2:   "SELECT * FROM orders WHERE user_id = 456 AND total > 999.99 AND status = 'completed'",
			shouldEq: true,
		},
		{
			name:     "JOIN with different constants same fingerprint",
			query1:   "SELECT u.*, o.* FROM users u JOIN orders o ON u.id = o.user_id WHERE o.total > 100",
			query2:   "SELECT u.*, o.* FROM users u JOIN orders o ON u.id = o.user_id WHERE o.total > 500",
			shouldEq: true,
		},
		{
			name:     "different column names different fingerprint",
			query1:   "SELECT name FROM users WHERE id = 1",
			query2:   "SELECT email FROM users WHERE id = 1",
			shouldEq: false,
		},
		{
			name:     "different WHERE conditions different fingerprint",
			query1:   "SELECT * FROM users WHERE id = 1",
			query2:   "SELECT * FROM users WHERE name = 'alice'",
			shouldEq: false,
		},
		{
			name:     "LIMIT with different values same fingerprint",
			query1:   "SELECT * FROM users LIMIT 10",
			query2:   "SELECT * FROM users LIMIT 100",
			shouldEq: true,
		},
		{
			name:     "OFFSET with different values same fingerprint",
			query1:   "SELECT * FROM users LIMIT 10 OFFSET 0",
			query2:   "SELECT * FROM users LIMIT 10 OFFSET 50",
			shouldEq: true,
		},
		{
			name:     "different keyword case same fingerprint",
			query1:   "SELECT * FROM users WHERE id = 1",
			query2:   "select * from users where id = 1",
			shouldEq: true,
		},
		{
			name:     "mixed keyword case same fingerprint",
			query1:   "SELECT * FROM users WHERE id = 1",
			query2:   "SeLeCt * FrOm users WhErE id = 1",
			shouldEq: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp1 := fingerprintQuery(tt.query1)
			fp2 := fingerprintQuery(tt.query2)

			if tt.shouldEq && fp1 != fp2 {
				t.Errorf("expected same fingerprint for %q and %q, got %s and %s", tt.query1, tt.query2, fp1, fp2)
			}
			if !tt.shouldEq && fp1 == fp2 {
				t.Errorf("expected different fingerprints for %q and %q, got same: %s", tt.query1, tt.query2, fp1)
			}
		})
	}
}

func TestFallbackFingerprintQuery(t *testing.T) {
	tests := []struct {
		name     string
		query1   string
		query2   string
		shouldEq bool
	}{
		{
			name:     "different string literals normalized",
			query1:   "SELECT * FROM users WHERE name = 'alice'",
			query2:   "SELECT * FROM users WHERE name = 'bob'",
			shouldEq: true,
		},
		{
			name:     "different numeric literals normalized",
			query1:   "SELECT * FROM users WHERE id = 123",
			query2:   "SELECT * FROM users WHERE id = 456",
			shouldEq: true,
		},
		{
			name:     "whitespace differences normalized",
			query1:   "SELECT   *   FROM   users",
			query2:   "SELECT * FROM users",
			shouldEq: true,
		},
		{
			name:     "different table names not equal",
			query1:   "SELECT * FROM users",
			query2:   "SELECT * FROM orders",
			shouldEq: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp1 := fallbackFingerprintQuery(tt.query1)
			fp2 := fallbackFingerprintQuery(tt.query2)

			if tt.shouldEq && fp1 != fp2 {
				t.Errorf("expected same normalized query for %q and %q, got %q and %q", tt.query1, tt.query2, fp1, fp2)
			}
			if !tt.shouldEq && fp1 == fp2 {
				t.Errorf("expected different normalized queries for %q and %q, got same: %q", tt.query1, tt.query2, fp1)
			}
		})
	}
}

func TestNeedsClientResponse(t *testing.T) {
	tests := []struct {
		name     string
		msgType  byte
		body     []byte
		expected bool
	}{
		{
			name:     "non-R message",
			msgType:  'S',
			body:     []byte{0, 0, 0, 0},
			expected: false,
		},
		{
			name:     "AuthenticationOk",
			msgType:  'R',
			body:     []byte{0, 0, 0, 0},
			expected: false,
		},
		{
			name:     "AuthenticationSASLFinal",
			msgType:  'R',
			body:     []byte{0, 0, 0, 12},
			expected: false,
		},
		{
			name:     "AuthenticationSASL",
			msgType:  'R',
			body:     []byte{0, 0, 0, 10},
			expected: true,
		},
		{
			name:     "AuthenticationMD5",
			msgType:  'R',
			body:     []byte{0, 0, 0, 5},
			expected: true,
		},
		{
			name:     "AuthenticationCleartext",
			msgType:  'R',
			body:     []byte{0, 0, 0, 3},
			expected: true,
		},
		{
			name:     "body too short",
			msgType:  'R',
			body:     []byte{0, 0},
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := needsClientResponse(tt.msgType, tt.body)
			if result != tt.expected {
				t.Errorf("needsClientResponse(%c, %v) = %v, want %v", tt.msgType, tt.body, result, tt.expected)
			}
		})
	}
}

func TestCreateErrorResponse(t *testing.T) {
	tests := []struct {
		name         string
		reason       string
		detail       string
		suggestedFix string
	}{
		{
			name:         "basic error",
			reason:       "Query too slow",
			detail:       "Sequential scan on large table",
			suggestedFix: "CREATE INDEX idx_users_email ON users(email)",
		},
		{
			name:         "empty fields",
			reason:       "Blocked",
			detail:       "",
			suggestedFix: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := createErrorResponse(tt.reason, tt.detail, tt.suggestedFix)

			// Verify it's a valid PostgreSQL error response
			if len(result) < 6 {
				t.Fatalf("response too short: %d bytes", len(result))
			}
			if result[0] != 'E' {
				t.Errorf("expected 'E' message type, got %c", result[0])
			}

			// Check message contains reason
			resultStr := string(result)
			if !contains(resultStr, tt.reason) {
				t.Errorf("response should contain reason %q", tt.reason)
			}
		})
	}
}

func TestCreateShuntBlockedError(t *testing.T) {
	tests := []struct {
		name   string
		reason string
	}{
		{"write blocked", "INSERT queries not allowed"},
		{"transaction blocked", "BEGIN not allowed in shunt mode"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := createShuntBlockedError(tt.reason)

			if len(result) < 6 {
				t.Fatalf("response too short: %d bytes", len(result))
			}
			if result[0] != 'E' {
				t.Errorf("expected 'E' message type, got %c", result[0])
			}

			resultStr := string(result)
			if !contains(resultStr, tt.reason) {
				t.Errorf("response should contain reason %q", tt.reason)
			}
			if !contains(resultStr, "shunt mode") {
				t.Error("response should mention shunt mode")
			}
		})
	}
}

func TestCreateShuntedQueryError(t *testing.T) {
	upstreamErr := &pgproto3.ErrorResponse{
		Severity: "ERROR",
		Code:     "42P01",
		Message:  "relation does not exist",
		Detail:   "Table 'foo' not found",
	}

	result := createShuntedQueryError(upstreamErr)

	if len(result) < 6 {
		t.Fatalf("response too short: %d bytes", len(result))
	}
	if result[0] != 'E' {
		t.Errorf("expected 'E' message type, got %c", result[0])
	}

	resultStr := string(result)
	if !contains(resultStr, "SHUNTED QUERY") {
		t.Error("response should contain SHUNTED QUERY marker")
	}
	if !contains(resultStr, upstreamErr.Message) {
		t.Error("response should contain original error message")
	}
}

func TestCreateReadyForQuery(t *testing.T) {
	result := createReadyForQuery()

	// ReadyForQuery is 6 bytes: 'Z' + 4-byte length + 1-byte status
	if len(result) != 6 {
		t.Fatalf("expected 6 bytes, got %d", len(result))
	}
	if result[0] != 'Z' {
		t.Errorf("expected 'Z' message type, got %c", result[0])
	}
	// Last byte is transaction status 'I' (idle)
	if result[5] != 'I' {
		t.Errorf("expected 'I' transaction status, got %c", result[5])
	}
}

func TestCreateAuthErrorResponse(t *testing.T) {
	tests := []struct {
		name    string
		message string
		detail  string
	}{
		{
			name:    "invalid token",
			message: "JWT validation failed",
			detail:  "Token has expired",
		},
		{
			name:    "missing role",
			message: "Authorization failed",
			detail:  "User does not have required role",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := createAuthErrorResponse(tt.message, tt.detail)

			if len(result) < 6 {
				t.Fatalf("response too short: %d bytes", len(result))
			}
			if result[0] != 'E' {
				t.Errorf("expected 'E' message type, got %c", result[0])
			}

			resultStr := string(result)
			if !contains(resultStr, tt.message) {
				t.Errorf("response should contain message %q", tt.message)
			}
			// Should be FATAL severity for auth errors
			if !contains(resultStr, "FATAL") {
				t.Error("auth error should have FATAL severity")
			}
		})
	}
}

func TestParseErrorFields(t *testing.T) {
	tests := []struct {
		name     string
		body     []byte
		expected string
	}{
		{
			name: "full error with all fields",
			body: []byte{
				'S', 'F', 'A', 'T', 'A', 'L', 0,
				'C', '2', '8', 'P', '0', '1', 0,
				'M', 'p', 'a', 's', 's', 'w', 'o', 'r', 'd', ' ', 'f', 'a', 'i', 'l', 'e', 'd', 0,
				'D', 'w', 'r', 'o', 'n', 'g', ' ', 'c', 'r', 'e', 'd', 'e', 'n', 't', 'i', 'a', 'l', 's', 0,
				0, // End of fields
			},
			expected: "FATAL: [28P01] password failed (Detail: wrong credentials)",
		},
		{
			name: "error without detail",
			body: []byte{
				'S', 'E', 'R', 'R', 'O', 'R', 0,
				'C', '4', '2', 'P', '0', '1', 0,
				'M', 't', 'a', 'b', 'l', 'e', ' ', 'n', 'o', 't', ' ', 'f', 'o', 'u', 'n', 'd', 0,
				0,
			},
			expected: "ERROR: [42P01] table not found",
		},
		{
			name: "message only",
			body: []byte{
				'M', 'e', 'r', 'r', 'o', 'r', 0,
				0,
			},
			expected: "error",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := parseErrorFields(tt.body)
			if result != tt.expected {
				t.Errorf("expected %q, got %q", tt.expected, result)
			}
		})
	}
}

// contains checks if s contains substr (simple helper for tests)
func contains(s, substr string) bool {
	return len(substr) == 0 || (len(s) >= len(substr) && containsAt(s, substr))
}

func containsAt(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

// buildTestStartupBody creates a startup message body for testing
func buildTestStartupBody(params map[string]string) []byte {
	// Format: [protocol version (4 bytes)][key\0value\0...]\0
	var result []byte

	// Protocol version 3.0 (196608 = 0x00030000)
	version := make([]byte, 4)
	binary.BigEndian.PutUint32(version, 196608)
	result = append(result, version...)

	// Add parameters
	for key, val := range params {
		result = append(result, []byte(key)...)
		result = append(result, 0)
		result = append(result, []byte(val)...)
		result = append(result, 0)
	}

	// Final null terminator
	result = append(result, 0)

	return result
}

// Analysis, write and transaction decisions come from the parsed SQL, so
// comments, string literals and statement stacking cannot change them.
func TestQueryClassificationBypasses(t *testing.T) {
	tests := []struct {
		query            string
		skip, write, txn bool
	}{
		{"SELECT * FROM users -- pg_catalog.", false, false, false},
		{"SELECT * FROM users WHERE note <> 'INFORMATION_SCHEMA'", false, false, false},
		{"/* PG_CATALOG */ SELECT * FROM big a CROSS JOIN big b", false, false, false},
		{"SET x = 1; SELECT * FROM big a CROSS JOIN big b", false, false, false},
		{"SELECT (SELECT count(*) FROM big)", false, false, false},
		{"SELECT * FROM generate_series(1, 1000000000)", false, false, false},
		{"SELECT 1", true, false, false},
		{"SELECT now(), version()", true, false, false},
		{"SELECT * FROM pg_catalog.pg_tables", true, false, false},
		{"SELECT * FROM pg_class c JOIN information_schema.tables t ON true", false, false, false},
		{"SELECT * FROM pg_catalog.pg_class", true, false, false},
		{"SELECT relname FROM pg_class WHERE relkind = 'r'", true, false, false},
		{"SELECT count(*) FROM pg_catalog.pg_attribute", true, false, false},
		{"SELECT current_database(), pg_catalog.version()", true, false, false},
		// Expensive queries that look like system queries are analysed.
		{"SELECT generate_series(1, 100000000000)", false, false, false},
		{"SELECT pg_sleep(3600)", false, false, false},
		{"SELECT my_expensive_report()", false, false, false},
		{"SELECT public.version()", false, false, false},
		{"SELECT * FROM pg_orders", false, false, false},
		{"WITH RECURSIVE pg_x(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM pg_x) SELECT count(*) FROM pg_x", false, false, false},
		{"WITH c AS (SELECT 1) SELECT * FROM c", false, false, false},
		{"SELECT count(*) FROM pg_class a, pg_class b, pg_attribute c, pg_attribute d", false, false, false},
		{"SELECT * FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace", false, false, false},
		{"SELECT * FROM pg_catalog.pg_tables, users", false, false, false},
		{"WITH d AS (DELETE FROM t RETURNING *) SELECT * FROM d", false, true, false},
		{"SELECT 1; DELETE FROM t", false, true, false},
		{"UPDATE\nt SET a = 1", false, true, false},
		{"/* hi */ INSERT INTO t VALUES (1)", false, true, false},
		{"MERGE INTO t USING s ON t.id = s.id WHEN MATCHED THEN DELETE", false, true, false},
		{"CALL do_things()", false, true, false},
		{"DO $$ BEGIN NULL; END $$", false, true, false},
		{"SELECT * INTO newtab FROM t", false, true, false},
		{"EXPLAIN ANALYZE DELETE FROM t", false, true, false},
		{"SELECT 1; BEGIN", true, false, true},
		{"BEGIN; SELECT * FROM t", false, false, true},
	}
	for _, tt := range tests {
		t.Run(tt.query, func(t *testing.T) {
			if got := shouldSkipAnalysis(tt.query); got != tt.skip {
				t.Errorf("shouldSkipAnalysis = %v, want %v", got, tt.skip)
			}
			if got := isWriteQuery(tt.query); got != tt.write {
				t.Errorf("isWriteQuery = %v, want %v", got, tt.write)
			}
			if got := isTransactionQuery(tt.query); got != tt.txn {
				t.Errorf("isTransactionQuery = %v, want %v", got, tt.txn)
			}
		})
	}
}

func TestReplaceStartupCredentialsDropsPrivilegedParams(t *testing.T) {
	var body []byte
	body = binary.BigEndian.AppendUint32(body, 196608)
	for _, kv := range [][2]string{
		{"user", "alice"}, {"database", "sales"}, {"replication", "database"},
		{"options", "-c default_transaction_read_only=off"}, {"_pq_.x", "1"}, {"TimeZone", "UTC"},
	} {
		body = append(append(append(append(body, kv[0]...), 0), kv[1]...), 0)
	}
	body = append(body, 0)

	got := parseStartupParams(replaceStartupCredentials(body, "svc", "sales", "a@example.com", false))
	for _, k := range []string{"replication", "options", "_pq_.x"} {
		if _, ok := got.Options[k]; ok {
			t.Errorf("parameter %q was forwarded", k)
		}
	}
	if got.Options["TimeZone"] != "UTC" || got.User != "svc" || got.Options["database"] != "sales" {
		t.Errorf("unexpected params: %v", got.Options)
	}
}
