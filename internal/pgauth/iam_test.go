package pgauth

import (
	"context"
	"strings"
	"testing"

	"pgproxy/internal/config"
)

func TestGenerateRDSIAMToken_ValidationErrors(t *testing.T) {
	tests := []struct {
		name        string
		cfg         *config.Config
		endpoint    string
		expectError string
	}{
		{
			name: "missing username",
			cfg: &config.Config{
				PostgreSQLIAMAuth:     true,
				PostgreSQLIAMUsername: "",
				PostgreSQLAWSRegion:   "us-east-1",
			},
			endpoint:    "mydb.123456.us-east-1.rds.amazonaws.com:5432",
			expectError: "PG_IAM_USERNAME is required",
		},
		{
			name: "missing region",
			cfg: &config.Config{
				PostgreSQLIAMAuth:     true,
				PostgreSQLIAMUsername: "testuser",
				PostgreSQLAWSRegion:   "",
			},
			endpoint:    "mydb.123456.us-east-1.rds.amazonaws.com:5432",
			expectError: "PG_AWS_REGION is required",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := GenerateRDSIAMToken(context.Background(), tt.cfg, tt.endpoint)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tt.expectError)
			}
			if !strings.Contains(err.Error(), tt.expectError) {
				t.Errorf("expected error containing %q, got %q", tt.expectError, err.Error())
			}
		})
	}
}

func TestApplyIAMAuthToConnectionString_Disabled(t *testing.T) {
	cfg := &config.Config{
		PostgreSQLIAMAuth: false,
	}

	originalURL := "postgres://user:pass@localhost:5432/testdb"
	result, err := ApplyIAMAuthToConnectionString(context.Background(), cfg, originalURL)

	if err != nil {
		t.Fatalf("expected no error when IAM auth is disabled, got %v", err)
	}

	if result != originalURL {
		t.Errorf("expected URL to be unchanged when IAM auth is disabled, got %s", result)
	}
}

func TestApplyIAMAuthToConnectionString_InvalidURL(t *testing.T) {
	cfg := &config.Config{
		PostgreSQLIAMAuth:     true,
		PostgreSQLIAMUsername: "testuser",
		PostgreSQLAWSRegion:   "us-east-1",
	}

	invalidURL := "not a valid url"
	_, err := ApplyIAMAuthToConnectionString(context.Background(), cfg, invalidURL)

	if err == nil {
		t.Fatal("expected error for invalid URL, got nil")
	}

	// Should fail at either parse or missing host stage
	if !strings.Contains(err.Error(), "failed to parse connection URL") &&
		!strings.Contains(err.Error(), "missing host") {
		t.Errorf("expected parse or missing host error, got %v", err)
	}
}

// Note: Testing actual token generation requires AWS credentials and is covered by integration tests
// Unit tests focus on validation and error handling
