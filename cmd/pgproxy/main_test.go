package main

import (
	"testing"
)

func TestParseCredentials(t *testing.T) {
	tests := []struct {
		name             string
		url              string
		expectedUser     string
		expectedPassword string
		expectedDatabase string
	}{
		{
			name:             "simple credentials",
			url:              "postgres://testuser:testpass@localhost:5432/testdb",
			expectedUser:     "testuser",
			expectedPassword: "testpass",
			expectedDatabase: "testdb",
		},
		{
			name:             "URL-encoded password with special characters",
			url:              "postgres://a6334a08ppktogdo:my%2Bspecial%26password@localhost:5432/testdb",
			expectedUser:     "a6334a08ppktogdo",
			expectedPassword: "my+special&password",
			expectedDatabase: "testdb",
		},
		{
			name:             "URL-encoded password with percent sign",
			url:              "postgres://user:pass%25word@localhost:5432/testdb",
			expectedUser:     "user",
			expectedPassword: "pass%word",
			expectedDatabase: "testdb",
		},
		{
			name:             "URL-encoded password with equals and question mark",
			url:              "postgres://user:test%3Dvalue%3F@localhost:5432/testdb",
			expectedUser:     "user",
			expectedPassword: "test=value?",
			expectedDatabase: "testdb",
		},
		{
			name:             "URL-encoded username",
			url:              "postgres://test%40user:password@localhost:5432/testdb",
			expectedUser:     "test@user",
			expectedPassword: "password",
			expectedDatabase: "testdb",
		},
		{
			name:             "empty URL",
			url:              "",
			expectedUser:     "",
			expectedPassword: "",
			expectedDatabase: "",
		},
		{
			name:             "no password",
			url:              "postgres://testuser@localhost:5432/testdb",
			expectedUser:     "testuser",
			expectedPassword: "",
			expectedDatabase: "testdb",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			user, password, database := parseCredentials(tt.url)

			if user != tt.expectedUser {
				t.Errorf("user: got %q, want %q", user, tt.expectedUser)
			}
			if password != tt.expectedPassword {
				t.Errorf("password: got %q, want %q", password, tt.expectedPassword)
			}
			if database != tt.expectedDatabase {
				t.Errorf("database: got %q, want %q", database, tt.expectedDatabase)
			}
		})
	}
}

func TestExtractDatabaseName(t *testing.T) {
	tests := []struct {
		name     string
		url      string
		expected string
	}{
		{
			name:     "database in path",
			url:      "postgres://user:pass@localhost:5432/mydb",
			expected: "mydb",
		},
		{
			name:     "database as query parameter",
			url:      "postgres://user:pass@localhost:5432?dbname=mydb",
			expected: "mydb",
		},
		{
			name:     "database with slash and query parameter",
			url:      "postgres://user:pass@localhost:5432/?dbname=mydb",
			expected: "mydb",
		},
		{
			name:     "path takes precedence over query parameter",
			url:      "postgres://user:pass@localhost:5432/pathdb?dbname=querydb",
			expected: "pathdb",
		},
		{
			name:     "empty database defaults to postgres",
			url:      "postgres://user:pass@localhost:5432",
			expected: "postgres",
		},
		{
			name:     "empty path with slash defaults to postgres",
			url:      "postgres://user:pass@localhost:5432/",
			expected: "postgres",
		},
		{
			name:     "complex database name with underscores",
			url:      "postgres://user:pass@localhost:5432/my_test_db_123",
			expected: "my_test_db_123",
		},
		{
			name:     "database in query param with other params",
			url:      "postgres://user:pass@localhost:5432?sslmode=require&dbname=mydb&connect_timeout=10",
			expected: "mydb",
		},
		{
			name:     "invalid URL returns unknown",
			url:      "not a valid url!@#$%",
			expected: "unknown",
		},
		{
			name:     "missing scheme parses as scheme:path (url.Parse quirk), defaults to postgres",
			url:      "localhost:5432/mydb",
			expected: "postgres", // url.Parse treats this as scheme="localhost" path="5432/mydb", no database found
		},
		{
			name:     "URL with only host and port defaults to postgres",
			url:      "postgres://localhost:5432",
			expected: "postgres",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := extractDatabaseName(tt.url)
			if got != tt.expected {
				t.Errorf("extractDatabaseName(%q) = %q, want %q", tt.url, got, tt.expected)
			}
		})
	}
}
