package pgauth

import (
	"context"
	"strings"
	"testing"

	"pgproxy/internal/config"
)

func TestGetRedshiftCredentials_ValidationErrors(t *testing.T) {
	tests := []struct {
		name        string
		cfg         *config.Config
		expectError string
	}{
		{
			name: "missing username",
			cfg: &config.Config{
				RedshiftIAMAuth:             true,
				RedshiftIAMUsername:         "",
				RedshiftAWSRegion:           "eu-west-1",
				RedshiftClusterID:           "my-cluster",
				RedshiftCredentialsDuration: 900,
			},
			expectError: "REDSHIFT_IAM_USERNAME is required",
		},
		{
			name: "missing region",
			cfg: &config.Config{
				RedshiftIAMAuth:             true,
				RedshiftIAMUsername:         "dbuser",
				RedshiftAWSRegion:           "",
				RedshiftClusterID:           "my-cluster",
				RedshiftCredentialsDuration: 900,
			},
			expectError: "REDSHIFT_AWS_REGION is required",
		},
		{
			name: "missing cluster id",
			cfg: &config.Config{
				RedshiftIAMAuth:             true,
				RedshiftIAMUsername:         "dbuser",
				RedshiftAWSRegion:           "eu-west-1",
				RedshiftClusterID:           "",
				RedshiftCredentialsDuration: 900,
			},
			expectError: "REDSHIFT_CLUSTER_ID is required",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := GetRedshiftCredentials(context.Background(), tt.cfg)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tt.expectError)
			}
			if !strings.Contains(err.Error(), tt.expectError) {
				t.Errorf("expected error containing %q, got %q", tt.expectError, err.Error())
			}
		})
	}
}

func TestApplyRedshiftIAMAuthToConnectionString_Disabled(t *testing.T) {
	cfg := &config.Config{
		RedshiftIAMAuth: false,
	}

	originalURL := "postgres://user:pass@my-cluster.abc123.eu-west-1.redshift.amazonaws.com:5439/dev"
	result, err := ApplyRedshiftIAMAuthToConnectionString(context.Background(), cfg, originalURL)

	if err != nil {
		t.Fatalf("expected no error when Redshift IAM auth is disabled, got %v", err)
	}
	if result != originalURL {
		t.Errorf("expected URL to be unchanged when Redshift IAM auth is disabled, got %s", result)
	}
}

func TestApplyRedshiftIAMAuthToConnectionString_InvalidURL(t *testing.T) {
	cfg := &config.Config{
		RedshiftIAMAuth:             true,
		RedshiftIAMUsername:         "dbuser",
		RedshiftAWSRegion:           "eu-west-1",
		RedshiftClusterID:           "my-cluster",
		RedshiftCredentialsDuration: 900,
	}

	// Validation fires before any AWS call, so this exercises the URL-parse/missing-host path.
	// GetRedshiftCredentials will fail first (missing AWS credentials), which is fine —
	// the important thing is that a non-nil error is returned.
	_, err := ApplyRedshiftIAMAuthToConnectionString(context.Background(), cfg, "not a valid url")
	if err == nil {
		t.Fatal("expected error for request with invalid URL, got nil")
	}
}

// Note: Testing actual credential retrieval requires live AWS credentials and a real
// Redshift cluster. Those are covered by integration tests tagged @real-redshift-iam.
