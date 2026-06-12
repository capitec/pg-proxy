// Package auth provides authentication services for pgproxy.
package auth

import (
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// KeycloakConfig holds the configuration for Keycloak authentication.
type KeycloakConfig struct {
	// DiscoveryURL is the OIDC discovery endpoint (e.g., https://idp-non-prod.int.capinet/auth/realms/UI-DEV/.well-known/openid-configuration)
	DiscoveryURL string

	// IssuerOverride allows overriding the expected issuer claim in tokens.
	// Some providers like EntraID have discovery URLs that differ from token issuers.
	// Example: discovery URL "https://login.microsoftonline.com/{tenant}/v2.0/.well-known/openid-configuration"
	//          but token issuer is "https://sts.windows.net/{tenant}/"
	// If empty, the issuer from the OIDC discovery response is used.
	IssuerOverride string

	// Audiences is a list of allowed audience values in the JWT
	Audiences []string

	// AllowedRoles is a list of roles that are allowed to authenticate (empty = all roles allowed)
	AllowedRoles []string

	// CertPath is the path to a custom CA certificate for TLS verification
	CertPath string

	// JWKSRefreshInterval is how often to refresh the JWKS cache (default: 1 hour)
	JWKSRefreshInterval time.Duration
}

// Session represents an authenticated user session.
type Session struct {
	// User is the authenticated user's identifier (extracted from email, upn, preferred_username, or sub in that order)
	User string

	// Email is the user's email address (extracted from email or upn claim)
	Email string

	// Roles contains the user's roles from the JWT
	Roles []string

	// Subject is the JWT subject claim
	Subject string

	// ExpiresAt is when the session expires
	ExpiresAt time.Time

	// IssuedAt is when the token was issued
	IssuedAt time.Time

	// Raw contains the raw JWT claims for additional access
	Raw map[string]interface{}
}

// GetUser implements the AuthSession interface.
func (s *Session) GetUser() string {
	return s.User
}

// GetEmail implements the AuthSession interface.
func (s *Session) GetEmail() string {
	return s.Email
}

// GetRoles implements the AuthSession interface.
func (s *Session) GetRoles() []string {
	return s.Roles
}

// KeycloakAuth provides JWT validation against Keycloak.
type KeycloakAuth struct {
	config     KeycloakConfig
	httpClient *http.Client

	// OIDC configuration cache
	oidcConfig   *oidcConfiguration
	oidcConfigMu sync.RWMutex

	// JWKS cache
	jwks          *jwksCache
	jwksMu        sync.RWMutex
	jwksLastFetch time.Time

	// Session cache - keyed by token hash
	sessionCache   map[string]*cachedSession
	sessionCacheMu sync.RWMutex
}

// cachedSession wraps a session with its expiry time for cache eviction.
type cachedSession struct {
	session   *Session
	expiresAt time.Time
}

type oidcConfiguration struct {
	Issuer   string `json:"issuer"`
	JWKSURI  string `json:"jwks_uri"`
	TokenURL string `json:"token_endpoint"`
}

type jwksCache struct {
	Keys map[string]*rsa.PublicKey
}

type jwksResponse struct {
	Keys []jwkKey `json:"keys"`
}

type jwkKey struct {
	Kid string `json:"kid"`
	Kty string `json:"kty"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
}

// NewKeycloakAuth creates a new Keycloak authentication provider.
func NewKeycloakAuth(cfg KeycloakConfig) (*KeycloakAuth, error) {
	if cfg.DiscoveryURL == "" {
		return nil, fmt.Errorf("discovery URL is required")
	}

	if cfg.JWKSRefreshInterval == 0 {
		cfg.JWKSRefreshInterval = time.Hour
	}

	// Create HTTP client with optional custom CA
	httpClient, err := createHTTPClient(cfg.CertPath)
	if err != nil {
		return nil, fmt.Errorf("failed to create HTTP client: %w", err)
	}

	auth := &KeycloakAuth{
		config:       cfg,
		httpClient:   httpClient,
		sessionCache: make(map[string]*cachedSession),
	}

	return auth, nil
}

// Initialize fetches and caches the OIDC configuration and JWKS.
// This should be called at startup to warm the cache.
func (k *KeycloakAuth) Initialize(ctx context.Context) error {
	slog.Info("initializing Keycloak auth", "discovery_url", k.config.DiscoveryURL)

	// Fetch OIDC configuration
	if err := k.fetchOIDCConfig(ctx); err != nil {
		return fmt.Errorf("failed to fetch OIDC config: %w", err)
	}

	// Fetch JWKS
	if err := k.fetchJWKS(ctx); err != nil {
		return fmt.Errorf("failed to fetch JWKS: %w", err)
	}

	issuerInfo := k.oidcConfig.Issuer
	if k.config.IssuerOverride != "" {
		issuerInfo = fmt.Sprintf("%s (overridden from %s)", k.config.IssuerOverride, k.oidcConfig.Issuer)
	}

	slog.Info("Keycloak auth initialized successfully",
		"issuer", issuerInfo,
		"audiences", k.config.Audiences,
		"allowed_roles", k.config.AllowedRoles,
	)

	return nil
}

// ValidateToken validates a JWT token and returns a Session if valid.
// Results are cached to avoid re-validating the same token multiple times.
func (k *KeycloakAuth) ValidateToken(ctx context.Context, tokenString string) (*Session, error) {
	// Check session cache first
	tokenHash := hashToken(tokenString)
	if session := k.getSessionFromCache(tokenHash); session != nil {
		slog.Debug("session cache hit", "user", session.User)
		return session, nil
	}

	// Ensure JWKS is loaded
	if k.jwks == nil {
		if err := k.fetchJWKS(ctx); err != nil {
			return nil, fmt.Errorf("failed to fetch JWKS: %w", err)
		}
	}

	// Check if JWKS needs refresh
	k.jwksMu.RLock()
	needsRefresh := time.Since(k.jwksLastFetch) > k.config.JWKSRefreshInterval
	k.jwksMu.RUnlock()

	if needsRefresh {
		// Refresh in background, don't block validation
		go func() {
			if err := k.fetchJWKS(context.Background()); err != nil {
				slog.Warn("background JWKS refresh failed", "error", err)
			}
		}()
	}

	// Parse and validate the token
	token, err := jwt.Parse(tokenString, func(token *jwt.Token) (interface{}, error) {
		// Validate signing method
		if _, ok := token.Method.(*jwt.SigningMethodRSA); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}

		// Get the key ID
		kid, ok := token.Header["kid"].(string)
		if !ok {
			return nil, fmt.Errorf("token missing kid header")
		}

		// Look up the key
		k.jwksMu.RLock()
		key, exists := k.jwks.Keys[kid]
		k.jwksMu.RUnlock()

		if !exists {
			// Key not found, try refreshing JWKS (handles key rotation)
			slog.Warn("key not found in JWKS cache, refreshing", "kid", kid)
			if err := k.fetchJWKS(ctx); err != nil {
				return nil, fmt.Errorf("failed to refresh JWKS: %w", err)
			}

			k.jwksMu.RLock()
			key, exists = k.jwks.Keys[kid]
			k.jwksMu.RUnlock()

			if !exists {
				return nil, fmt.Errorf("key %s not found in JWKS", kid)
			}
		}

		return key, nil
	})

	if err != nil {
		return nil, fmt.Errorf("token validation failed: %w", err)
	}

	if !token.Valid {
		return nil, fmt.Errorf("token is not valid")
	}

	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return nil, fmt.Errorf("failed to parse claims")
	}

	// Validate issuer
	k.oidcConfigMu.RLock()
	expectedIssuer := k.oidcConfig.Issuer
	k.oidcConfigMu.RUnlock()

	// Use override if configured (for providers like EntraID where discovery and token issuers differ)
	if k.config.IssuerOverride != "" {
		expectedIssuer = k.config.IssuerOverride
	}

	if iss, _ := claims["iss"].(string); iss != expectedIssuer {
		return nil, fmt.Errorf("invalid issuer: got %s, expected %s", iss, expectedIssuer)
	}

	// Validate audience
	if err := k.validateAudience(claims); err != nil {
		return nil, err
	}

	// Validate expiry — exp is mandatory (IPT-003).
	// A 60-second leeway absorbs clock skew between IdP and proxy (IPT-011).
	const jwtLeeway = 60 // seconds
	expRaw, hasExp := claims["exp"].(float64)
	if !hasExp {
		return nil, fmt.Errorf("token missing required exp claim")
	}
	if time.Now().Unix() > int64(expRaw)+jwtLeeway {
		return nil, fmt.Errorf("token has expired")
	}

	// Validate not-before with the same leeway.
	if nbf, ok := claims["nbf"].(float64); ok {
		if time.Now().Unix() < int64(nbf)-jwtLeeway {
			return nil, fmt.Errorf("token not yet valid (nbf)")
		}
	}

	// Extract roles
	roles := k.extractRoles(claims)

	// Check allowed roles (if configured)
	if len(k.config.AllowedRoles) > 0 {
		if !k.hasAllowedRole(roles) {
			return nil, fmt.Errorf("user does not have any allowed roles")
		}
	}

	// Build session
	session := &Session{
		User:      k.extractUserIdentifier(claims),
		Email:     k.extractEmailClaim(claims),
		Roles:     roles,
		Subject:   getStringClaim(claims, "sub"),
		Raw:       claims,
		ExpiresAt: time.Unix(int64(expRaw), 0),
	}

	if iat, ok := claims["iat"].(float64); ok {
		session.IssuedAt = time.Unix(int64(iat), 0)
	}

	// Cache the session
	k.cacheSession(tokenHash, session)

	slog.Debug("token validated successfully",
		"user", session.User,
		"roles", session.Roles,
		"expires_at", session.ExpiresAt,
	)

	return session, nil
}

func (k *KeycloakAuth) fetchOIDCConfig(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, "GET", k.config.DiscoveryURL, nil)
	if err != nil {
		return err
	}

	resp, err := k.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("failed to fetch OIDC config: %w", err)
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			slog.Warn("failed to close response body", "error", err)
		}
	}()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return fmt.Errorf("OIDC config request failed with status %d: %s", resp.StatusCode, string(body))
	}

	var cfg oidcConfiguration
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&cfg); err != nil {
		return fmt.Errorf("failed to decode OIDC config: %w", err)
	}

	k.oidcConfigMu.Lock()
	k.oidcConfig = &cfg
	k.oidcConfigMu.Unlock()

	slog.Debug("fetched OIDC configuration", "issuer", cfg.Issuer, "jwks_uri", cfg.JWKSURI)
	return nil
}

func (k *KeycloakAuth) fetchJWKS(ctx context.Context) error {
	k.oidcConfigMu.RLock()
	if k.oidcConfig == nil {
		k.oidcConfigMu.RUnlock()
		if err := k.fetchOIDCConfig(ctx); err != nil {
			return err
		}
		k.oidcConfigMu.RLock()
	}
	jwksURI := k.oidcConfig.JWKSURI
	k.oidcConfigMu.RUnlock()

	req, err := http.NewRequestWithContext(ctx, "GET", jwksURI, nil)
	if err != nil {
		return err
	}

	resp, err := k.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("failed to fetch JWKS: %w", err)
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			slog.Warn("failed to close response body", "error", err)
		}
	}()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return fmt.Errorf("JWKS request failed with status %d: %s", resp.StatusCode, string(body))
	}

	var jwksResp jwksResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&jwksResp); err != nil {
		return fmt.Errorf("failed to decode JWKS: %w", err)
	}

	// Parse keys
	keys := make(map[string]*rsa.PublicKey)
	for _, key := range jwksResp.Keys {
		if key.Kty != "RSA" {
			continue
		}

		pubKey, err := parseRSAPublicKey(key.N, key.E)
		if err != nil {
			slog.Warn("failed to parse RSA key", "kid", key.Kid, "error", err)
			continue
		}

		keys[key.Kid] = pubKey
	}

	k.jwksMu.Lock()
	k.jwks = &jwksCache{Keys: keys}
	k.jwksLastFetch = time.Now()
	k.jwksMu.Unlock()

	slog.Debug("fetched JWKS", "key_count", len(keys))
	return nil
}

func (k *KeycloakAuth) validateAudience(claims jwt.MapClaims) error {
	if len(k.config.Audiences) == 0 {
		return nil // No audience validation configured
	}

	aud := claims["aud"]
	if aud == nil {
		return fmt.Errorf("token missing audience claim")
	}

	// Audience can be string or array of strings
	var audiences []string
	switch v := aud.(type) {
	case string:
		audiences = []string{v}
	case []interface{}:
		for _, a := range v {
			if s, ok := a.(string); ok {
				audiences = append(audiences, s)
			}
		}
	default:
		return fmt.Errorf("invalid audience claim type")
	}

	// Check if any token audience matches any allowed audience
	for _, tokenAud := range audiences {
		for _, allowedAud := range k.config.Audiences {
			if tokenAud == allowedAud {
				return nil
			}
		}
	}

	return fmt.Errorf("token audience %v not in allowed list %v", audiences, k.config.Audiences)
}

func (k *KeycloakAuth) extractRoles(claims jwt.MapClaims) []string {
	var roles []string

	// Try realm_access.roles (Keycloak standard)
	if realmAccess, ok := claims["realm_access"].(map[string]interface{}); ok {
		if realmRoles, ok := realmAccess["roles"].([]interface{}); ok {
			for _, r := range realmRoles {
				if s, ok := r.(string); ok {
					roles = append(roles, s)
				}
			}
		}
	}

	// Try resource_access.<client>.roles
	if resourceAccess, ok := claims["resource_access"].(map[string]interface{}); ok {
		for _, client := range resourceAccess {
			if clientData, ok := client.(map[string]interface{}); ok {
				if clientRoles, ok := clientData["roles"].([]interface{}); ok {
					for _, r := range clientRoles {
						if s, ok := r.(string); ok {
							roles = append(roles, s)
						}
					}
				}
			}
		}
	}

	// Try top-level roles claim
	if topRoles, ok := claims["roles"].([]interface{}); ok {
		for _, r := range topRoles {
			if s, ok := r.(string); ok {
				roles = append(roles, s)
			}
		}
	}

	return roles
}

func (k *KeycloakAuth) hasAllowedRole(userRoles []string) bool {
	for _, userRole := range userRoles {
		for _, allowedRole := range k.config.AllowedRoles {
			if userRole == allowedRole {
				return true
			}
		}
	}
	return false
}

func (k *KeycloakAuth) extractUserIdentifier(claims jwt.MapClaims) string {
	// Prefer email, then upn, then preferred_username, then sub
	if email := getStringClaim(claims, "email"); email != "" {
		return email
	}
	if upn := getStringClaim(claims, "upn"); upn != "" {
		return upn
	}
	if username := getStringClaim(claims, "preferred_username"); username != "" {
		return username
	}
	return getStringClaim(claims, "sub")
}

func (k *KeycloakAuth) extractEmailClaim(claims jwt.MapClaims) string {
	// Prefer email, fall back to upn (Microsoft/EntraID uses upn)
	if email := getStringClaim(claims, "email"); email != "" {
		return email
	}
	return getStringClaim(claims, "upn")
}

func getStringClaim(claims jwt.MapClaims, key string) string {
	if v, ok := claims[key].(string); ok {
		return v
	}
	return ""
}

func parseRSAPublicKey(nStr, eStr string) (*rsa.PublicKey, error) {
	// Decode N (modulus)
	nBytes, err := base64.RawURLEncoding.DecodeString(nStr)
	if err != nil {
		return nil, fmt.Errorf("failed to decode N: %w", err)
	}

	// Decode E (exponent)
	eBytes, err := base64.RawURLEncoding.DecodeString(eStr)
	if err != nil {
		return nil, fmt.Errorf("failed to decode E: %w", err)
	}

	// Convert E to int
	var e int
	for _, b := range eBytes {
		e = e<<8 + int(b)
	}

	return &rsa.PublicKey{
		N: new(big.Int).SetBytes(nBytes),
		E: e,
	}, nil
}

func createHTTPClient(certPath string) (*http.Client, error) {
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
	}

	if certPath != "" {
		certPEM, err := os.ReadFile(certPath)
		if err != nil {
			return nil, fmt.Errorf("failed to read certificate: %w", err)
		}

		certPool := x509.NewCertPool()
		if !certPool.AppendCertsFromPEM(certPEM) {
			return nil, fmt.Errorf("failed to parse certificate")
		}

		transport.TLSClientConfig.RootCAs = certPool
		slog.Debug("using custom CA certificate", "path", certPath)
	}

	return &http.Client{
		Transport: transport,
		Timeout:   30 * time.Second,
	}, nil
}

// ConfigFromEnv creates a KeycloakConfig from environment variables.
// Environment variables:
//   - OIDC_DISCOVERY_URL: Required. The OIDC discovery endpoint.
//   - OIDC_ISSUER_OVERRIDE: Optional. Override the expected issuer claim (for providers like EntraID).
//   - OIDC_AUDIENCE: Comma-separated list of allowed audiences.
//   - OIDC_ALLOWED_ROLES: Comma-separated list of allowed roles.
//   - OIDC_CERT_PATH: Path to custom CA certificate.
func ConfigFromEnv() KeycloakConfig {
	cfg := KeycloakConfig{
		DiscoveryURL:        os.Getenv("OIDC_DISCOVERY_URL"),
		IssuerOverride:      os.Getenv("OIDC_ISSUER_OVERRIDE"),
		CertPath:            os.Getenv("OIDC_CERT_PATH"),
		JWKSRefreshInterval: time.Hour,
	}

	if aud := os.Getenv("OIDC_AUDIENCE"); aud != "" {
		cfg.Audiences = splitAndTrim(aud, ",")
	}

	if roles := os.Getenv("OIDC_ALLOWED_ROLES"); roles != "" {
		cfg.AllowedRoles = splitAndTrim(roles, ",")
	}

	return cfg
}

func splitAndTrim(s, sep string) []string {
	parts := strings.Split(s, sep)
	result := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			result = append(result, trimmed)
		}
	}
	return result
}

// hashToken creates a SHA-256 hash of the token for cache keying.
// This avoids storing the raw token in memory.
func hashToken(token string) string {
	hash := sha256.Sum256([]byte(token))
	return hex.EncodeToString(hash[:])
}

// getSessionFromCache retrieves a session from the cache if it exists and is not expired.
func (k *KeycloakAuth) getSessionFromCache(tokenHash string) *Session {
	k.sessionCacheMu.RLock()
	cached, exists := k.sessionCache[tokenHash]
	k.sessionCacheMu.RUnlock()

	if !exists {
		return nil
	}

	// Check if session has expired
	if time.Now().After(cached.expiresAt) {
		// Remove expired session
		k.sessionCacheMu.Lock()
		delete(k.sessionCache, tokenHash)
		k.sessionCacheMu.Unlock()
		return nil
	}

	return cached.session
}

// cacheSession stores a session in the cache.
// Cache lifetime is capped at 5 minutes regardless of token exp so that
// IdP-side revocation takes effect within a bounded window (IPT-008).
func (k *KeycloakAuth) cacheSession(tokenHash string, session *Session) {
	k.sessionCacheMu.Lock()
	defer k.sessionCacheMu.Unlock()

	const maxCacheDuration = 5 * time.Minute
	cacheExpiry := session.ExpiresAt
	if cap := time.Now().Add(maxCacheDuration); cacheExpiry.After(cap) {
		cacheExpiry = cap
	}

	k.sessionCache[tokenHash] = &cachedSession{
		session:   session,
		expiresAt: cacheExpiry,
	}
}

// InvalidateSession removes a session from the cache.
// This can be called when a connection closes or when a token is revoked.
func (k *KeycloakAuth) InvalidateSession(tokenString string) {
	tokenHash := hashToken(tokenString)
	k.sessionCacheMu.Lock()
	delete(k.sessionCache, tokenHash)
	k.sessionCacheMu.Unlock()
}

// CleanupExpiredSessions removes all expired sessions from the cache.
// This can be called periodically to prevent memory growth.
func (k *KeycloakAuth) CleanupExpiredSessions() int {
	k.sessionCacheMu.Lock()
	defer k.sessionCacheMu.Unlock()

	now := time.Now()
	cleaned := 0
	for hash, cached := range k.sessionCache {
		if now.After(cached.expiresAt) {
			delete(k.sessionCache, hash)
			cleaned++
		}
	}

	if cleaned > 0 {
		slog.Debug("cleaned up expired sessions", "count", cleaned)
	}

	return cleaned
}

// SessionCacheSize returns the current number of cached sessions.
func (k *KeycloakAuth) SessionCacheSize() int {
	k.sessionCacheMu.RLock()
	defer k.sessionCacheMu.RUnlock()
	return len(k.sessionCache)
}
