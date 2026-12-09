package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestValidateToken(t *testing.T) {
	// Generate a test RSA key pair
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	kid := "test-key-1"

	// Use a pointer so the closure can access the URL after server starts
	var serverURL string

	// Create mock OIDC server
	mockServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":   serverURL,
				"jwks_uri": serverURL + "/certs",
			})
		case "/certs":
			// Return JWKS with our test key
			jwks := jwksResponse{
				Keys: []jwkKey{
					{
						Kid: kid,
						Kty: "RSA",
						Alg: "RS256",
						Use: "sig",
						N:   base64.RawURLEncoding.EncodeToString(privateKey.N.Bytes()),
						E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(privateKey.E)).Bytes()),
					},
				},
			}
			_ = json.NewEncoder(w).Encode(jwks)
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockServer.Close()

	// Set the server URL after server starts (closure captures the variable)
	serverURL = mockServer.URL

	// Create auth provider
	auth, err := NewKeycloakAuth(KeycloakConfig{
		DiscoveryURL:       mockServer.URL + "/.well-known/openid-configuration",
		AllowHTTPDiscovery: true,
		Audiences:          []string{"YODA", "test-audience"},
		AllowedRoles:       []string{"CECContHandOverServiceClient", "admin"},
	})
	if err != nil {
		t.Fatalf("failed to create auth: %v", err)
	}

	// Initialize (fetch OIDC config and JWKS)
	ctx := context.Background()
	if err := auth.Initialize(ctx); err != nil {
		t.Fatalf("failed to initialize: %v", err)
	}

	t.Run("valid token", func(t *testing.T) {
		// Create a valid token
		token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
			"iss":                mockServer.URL,
			"aud":                "YODA",
			"sub":                "user-123",
			"email":              "test@email.com",
			"email_verified":     true,
			"preferred_username": "testuser",
			"exp":                time.Now().Add(time.Hour).Unix(),
			"iat":                time.Now().Unix(),
			"realm_access": map[string]interface{}{
				"roles": []interface{}{"CECContHandOverServiceClient", "user"},
			},
		})
		token.Header["kid"] = kid

		tokenString, err := token.SignedString(privateKey)
		if err != nil {
			t.Fatalf("failed to sign token: %v", err)
		}

		session, err := auth.ValidateToken(ctx, tokenString)
		if err != nil {
			t.Fatalf("validation failed: %v", err)
		}

		if session.User != "test@email.com" {
			t.Errorf("expected user test@email.com, got %s", session.User)
		}

		if session.Email != "test@email.com" {
			t.Errorf("expected email test@email.com, got %s", session.Email)
		}

		if len(session.Roles) != 2 {
			t.Errorf("expected 2 roles, got %d", len(session.Roles))
		}
	})

	t.Run("token with upn instead of email (EntraID)", func(t *testing.T) {
		// Create a token with upn claim (Microsoft/EntraID style)
		token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
			"iss":                mockServer.URL,
			"aud":                "YODA",
			"sub":                "user-456",
			"upn":                "user@company.onmicrosoft.com",
			"preferred_username": "user",
			"exp":                time.Now().Add(time.Hour).Unix(),
			"iat":                time.Now().Unix(),
			"realm_access": map[string]interface{}{
				"roles": []interface{}{"CECContHandOverServiceClient"},
			},
		})
		token.Header["kid"] = kid

		tokenString, err := token.SignedString(privateKey)
		if err != nil {
			t.Fatalf("failed to sign token: %v", err)
		}

		session, err := auth.ValidateToken(ctx, tokenString)
		if err != nil {
			t.Fatalf("validation failed: %v", err)
		}

		// User should be extracted from upn
		if session.User != "user@company.onmicrosoft.com" {
			t.Errorf("expected user user@company.onmicrosoft.com, got %s", session.User)
		}

		// Email should also be from upn
		if session.Email != "user@company.onmicrosoft.com" {
			t.Errorf("expected email user@company.onmicrosoft.com, got %s", session.Email)
		}
	})

	t.Run("expired token", func(t *testing.T) {
		token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
			"iss": mockServer.URL,
			"aud": "YODA",
			"sub": "user-123",
			"exp": time.Now().Add(-time.Hour).Unix(), // Expired
			"iat": time.Now().Add(-2 * time.Hour).Unix(),
		})
		token.Header["kid"] = kid

		tokenString, _ := token.SignedString(privateKey)

		_, err := auth.ValidateToken(ctx, tokenString)
		if err == nil {
			t.Error("expected error for expired token")
		}
	})

	t.Run("wrong audience", func(t *testing.T) {
		token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
			"iss": mockServer.URL,
			"aud": "wrong-audience",
			"sub": "user-123",
			"exp": time.Now().Add(time.Hour).Unix(),
		})
		token.Header["kid"] = kid

		tokenString, _ := token.SignedString(privateKey)

		_, err := auth.ValidateToken(ctx, tokenString)
		if err == nil {
			t.Error("expected error for wrong audience")
		}
	})

	t.Run("missing required role", func(t *testing.T) {
		token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
			"iss": mockServer.URL,
			"aud": "YODA",
			"sub": "user-123",
			"exp": time.Now().Add(time.Hour).Unix(),
			"realm_access": map[string]interface{}{
				"roles": []interface{}{"some-other-role"},
			},
		})
		token.Header["kid"] = kid

		tokenString, _ := token.SignedString(privateKey)

		_, err := auth.ValidateToken(ctx, tokenString)
		if err == nil {
			t.Error("expected error for missing required role")
		}
	})

	t.Run("wrong issuer", func(t *testing.T) {
		token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
			"iss": "https://wrong-issuer.com",
			"aud": "YODA",
			"sub": "user-123",
			"exp": time.Now().Add(time.Hour).Unix(),
			"realm_access": map[string]interface{}{
				"roles": []interface{}{"CECContHandOverServiceClient"},
			},
		})
		token.Header["kid"] = kid

		tokenString, _ := token.SignedString(privateKey)

		_, err := auth.ValidateToken(ctx, tokenString)
		if err == nil {
			t.Error("expected error for wrong issuer")
		}
	})

	t.Run("issuer override for EntraID", func(t *testing.T) {
		// Create auth provider with issuer override (simulating EntraID scenario)
		authWithOverride, err := NewKeycloakAuth(KeycloakConfig{
			DiscoveryURL:       mockServer.URL + "/.well-known/openid-configuration",
			AllowHTTPDiscovery: true,
			IssuerOverride:     "https://sts.windows.net/a428b46f-c29b-4a6c-85f1-8e05c10b6671/",
			Audiences:          []string{"YODA"},
			AllowedRoles:       []string{"CECContHandOverServiceClient"},
		})
		if err != nil {
			t.Fatalf("failed to create auth with override: %v", err)
		}

		if err := authWithOverride.Initialize(ctx); err != nil {
			t.Fatalf("failed to initialize auth with override: %v", err)
		}

		// Create token with EntraID-style issuer (different from discovery issuer)
		token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
			"iss":            "https://sts.windows.net/a428b46f-c29b-4a6c-85f1-8e05c10b6671/",
			"aud":            "YODA",
			"sub":            "user-123",
			"email":          "test@example.com",
			"email_verified": true,
			"exp":            time.Now().Add(time.Hour).Unix(),
			"iat":            time.Now().Unix(),
			"realm_access": map[string]interface{}{
				"roles": []interface{}{"CECContHandOverServiceClient"},
			},
		})
		token.Header["kid"] = kid

		tokenString, err := token.SignedString(privateKey)
		if err != nil {
			t.Fatalf("failed to sign token: %v", err)
		}

		// Should succeed because override matches token issuer
		session, err := authWithOverride.ValidateToken(ctx, tokenString)
		if err != nil {
			t.Fatalf("validation with override failed: %v", err)
		}

		if session.Email != "test@example.com" {
			t.Errorf("expected email test@example.com, got %s", session.Email)
		}
	})
}

func TestExtractRoles(t *testing.T) {
	auth := &KeycloakAuth{config: KeycloakConfig{ClientID: "my-client"}}

	tests := []struct {
		name     string
		claims   jwt.MapClaims
		expected []string
	}{
		{
			name: "realm_access roles",
			claims: jwt.MapClaims{
				"realm_access": map[string]interface{}{
					"roles": []interface{}{"role1", "role2"},
				},
			},
			expected: []string{"role1", "role2"},
		},
		{
			// A top-level roles claim is not a grant for this client.
			name: "top-level roles ignored",
			claims: jwt.MapClaims{
				"roles": []interface{}{"role3", "role4"},
			},
			expected: nil,
		},
		{
			name: "other client's roles ignored",
			claims: jwt.MapClaims{
				"resource_access": map[string]interface{}{
					"other-client": map[string]interface{}{
						"roles": []interface{}{"admin"},
					},
				},
			},
			expected: nil,
		},
		{
			name: "resource_access roles",
			claims: jwt.MapClaims{
				"resource_access": map[string]interface{}{
					"my-client": map[string]interface{}{
						"roles": []interface{}{"client-role"},
					},
				},
			},
			expected: []string{"client-role"},
		},
		{
			name:     "no roles",
			claims:   jwt.MapClaims{},
			expected: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			roles := auth.extractRoles(tt.claims)
			if len(roles) != len(tt.expected) {
				t.Errorf("expected %d roles, got %d", len(tt.expected), len(roles))
				return
			}
			for i, role := range roles {
				if role != tt.expected[i] {
					t.Errorf("expected role %s, got %s", tt.expected[i], role)
				}
			}
		})
	}
}

func TestExtractEmailClaim(t *testing.T) {
	auth := &KeycloakAuth{}

	tests := []struct {
		name     string
		claims   jwt.MapClaims
		expected string
	}{
		{
			name: "email claim present",
			claims: jwt.MapClaims{
				"email":          "user@example.com",
				"email_verified": true,
			},
			expected: "user@example.com",
		},
		{
			name: "upn fallback when email missing",
			claims: jwt.MapClaims{
				"upn": "user@company.com",
			},
			expected: "user@company.com",
		},
		{
			name: "email preferred over upn",
			claims: jwt.MapClaims{
				"email":          "primary@example.com",
				"email_verified": true,
				"upn":            "secondary@example.com",
			},
			expected: "primary@example.com",
		},
		{
			name:     "both missing returns empty",
			claims:   jwt.MapClaims{},
			expected: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := auth.extractEmailClaim(tt.claims)
			if result != tt.expected {
				t.Errorf("expected %s, got %s", tt.expected, result)
			}
		})
	}
}

func TestExtractUserIdentifier(t *testing.T) {
	auth := &KeycloakAuth{}

	tests := []struct {
		name     string
		claims   jwt.MapClaims
		expected string
	}{
		{
			name: "email preferred",
			claims: jwt.MapClaims{
				"email":              "email@example.com",
				"email_verified":     true,
				"upn":                "upn@example.com",
				"preferred_username": "username",
				"sub":                "sub-123",
			},
			expected: "email@example.com",
		},
		{
			name: "upn when email missing",
			claims: jwt.MapClaims{
				"upn":                "upn@example.com",
				"preferred_username": "username",
				"sub":                "sub-123",
			},
			expected: "upn@example.com",
		},
		{
			name: "preferred_username when email and upn missing",
			claims: jwt.MapClaims{
				"preferred_username": "username",
				"sub":                "sub-123",
			},
			expected: "username",
		},
		{
			name: "sub when all others missing",
			claims: jwt.MapClaims{
				"sub": "sub-123",
			},
			expected: "sub-123",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := auth.extractUserIdentifier(tt.claims)
			if result != tt.expected {
				t.Errorf("expected %s, got %s", tt.expected, result)
			}
		})
	}
}

func TestConfigFromEnv(t *testing.T) {
	// Set test environment variables
	t.Setenv("OIDC_DISCOVERY_URL", "https://test.keycloak.com/.well-known/openid-configuration")
	t.Setenv("OIDC_ISSUER_OVERRIDE", "https://sts.windows.net/test-tenant/")
	t.Setenv("OIDC_AUDIENCE", "aud1, aud2, aud3")
	t.Setenv("OIDC_ALLOWED_ROLES", "role1,role2")
	t.Setenv("OIDC_CERT_PATH", "/path/to/cert.pem")

	cfg := ConfigFromEnv()

	if cfg.DiscoveryURL != "https://test.keycloak.com/.well-known/openid-configuration" {
		t.Errorf("unexpected discovery URL: %s", cfg.DiscoveryURL)
	}

	if cfg.IssuerOverride != "https://sts.windows.net/test-tenant/" {
		t.Errorf("unexpected issuer override: %s", cfg.IssuerOverride)
	}

	if len(cfg.Audiences) != 3 {
		t.Errorf("expected 3 audiences, got %d", len(cfg.Audiences))
	}

	if len(cfg.AllowedRoles) != 2 {
		t.Errorf("expected 2 roles, got %d", len(cfg.AllowedRoles))
	}

	if cfg.CertPath != "/path/to/cert.pem" {
		t.Errorf("unexpected cert path: %s", cfg.CertPath)
	}
}

func TestSessionCaching(t *testing.T) {
	// Generate a test RSA key pair
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	kid := "test-key-1"
	var serverURL string

	mockServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":   serverURL,
				"jwks_uri": serverURL + "/certs",
			})
		case "/certs":
			jwks := jwksResponse{
				Keys: []jwkKey{
					{
						Kid: kid,
						Kty: "RSA",
						Alg: "RS256",
						Use: "sig",
						N:   base64.RawURLEncoding.EncodeToString(privateKey.N.Bytes()),
						E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(privateKey.E)).Bytes()),
					},
				},
			}
			_ = json.NewEncoder(w).Encode(jwks)
		}
	}))
	defer mockServer.Close()
	serverURL = mockServer.URL

	auth, err := NewKeycloakAuth(KeycloakConfig{
		DiscoveryURL:       mockServer.URL + "/.well-known/openid-configuration",
		AllowHTTPDiscovery: true,
		Audiences:          []string{"YODA"},
		AllowedRoles:       []string{"admin"},
	})
	if err != nil {
		t.Fatalf("failed to create auth: %v", err)
	}

	ctx := context.Background()
	if err := auth.Initialize(ctx); err != nil {
		t.Fatalf("failed to initialize: %v", err)
	}

	// Create a valid token
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss":            serverURL,
		"aud":            "YODA",
		"sub":            "user-123",
		"email":          "test@example.com",
		"email_verified": true,
		"exp":            time.Now().Add(time.Hour).Unix(),
		"iat":            time.Now().Unix(),
		"realm_access": map[string]interface{}{
			"roles": []interface{}{"admin"},
		},
	})
	token.Header["kid"] = kid
	tokenString, _ := token.SignedString(privateKey)

	t.Run("cache miss then hit", func(t *testing.T) {
		// Verify cache is empty
		if auth.SessionCacheSize() != 0 {
			t.Errorf("expected empty cache, got %d", auth.SessionCacheSize())
		}

		// First validation - cache miss
		session1, err := auth.ValidateToken(ctx, tokenString)
		if err != nil {
			t.Fatalf("first validation failed: %v", err)
		}

		// Verify session is cached
		if auth.SessionCacheSize() != 1 {
			t.Errorf("expected 1 cached session, got %d", auth.SessionCacheSize())
		}

		// Second validation - cache hit
		session2, err := auth.ValidateToken(ctx, tokenString)
		if err != nil {
			t.Fatalf("second validation failed: %v", err)
		}

		// Same session should be returned
		if session1.User != session2.User || session1.Subject != session2.Subject {
			t.Error("cached session does not match original")
		}
	})

	t.Run("invalidate session", func(t *testing.T) {
		// Invalidate the session
		auth.InvalidateSession(tokenString)

		// Verify cache is empty
		if auth.SessionCacheSize() != 0 {
			t.Errorf("expected empty cache after invalidation, got %d", auth.SessionCacheSize())
		}
	})

	t.Run("expired session cleanup", func(t *testing.T) {
		// Manually inject an expired session into the cache
		// (since JWT validation would reject already-expired tokens)
		auth.sessionCacheMu.Lock()
		auth.sessionCache["test-expired-hash"] = &cachedSession{
			session: &Session{
				User:      "expired-user",
				Subject:   "expired-subject",
				ExpiresAt: time.Now().Add(-time.Hour), // Already expired
			},
			expiresAt: time.Now().Add(-time.Hour),
		}
		auth.sessionCacheMu.Unlock()

		if auth.SessionCacheSize() != 1 {
			t.Errorf("expected 1 cached session, got %d", auth.SessionCacheSize())
		}

		// Cleanup should remove expired session
		cleaned := auth.CleanupExpiredSessions()
		if cleaned != 1 {
			t.Errorf("expected 1 session cleaned, got %d", cleaned)
		}

		if auth.SessionCacheSize() != 0 {
			t.Errorf("expected empty cache after cleanup, got %d", auth.SessionCacheSize())
		}
	})
}
