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
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/sync/singleflight"
)

const (
	// jwtLeeway absorbs clock skew between the IdP and the proxy when
	// checking exp, nbf and iat.
	jwtLeeway = 60 * time.Second

	// unknownKidRefreshCooldown bounds how often a token carrying a key ID
	// that is not in the cached JWKS may trigger a refetch. The key lookup
	// runs before the signature is checked, so without a bound any
	// unauthenticated client could force one IdP request per attempt.
	unknownKidRefreshCooldown = 30 * time.Second

	// jwksRetryInterval is the minimum gap between background refresh
	// attempts after a failure, so a down IdP is not hammered on every login.
	jwksRetryInterval = 30 * time.Second

	// httpClientTimeout bounds discovery and JWKS requests.
	httpClientTimeout = 10 * time.Second
)

// validSigningMethods are the JWT algorithms accepted. Only RSA PKCS#1 v1.5
// keys are loaded from the JWKS, so only these can ever verify.
var validSigningMethods = []string{
	jwt.SigningMethodRS256.Alg(),
	jwt.SigningMethodRS384.Alg(),
	jwt.SigningMethodRS512.Alg(),
}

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

	// ClientID is this proxy's OIDC client ID (OIDC_CLIENT_ID). Client roles
	// are read from resource_access[ClientID].roles, and a token's azp claim
	// (if present) must equal it. When empty, client roles are read under
	// the first audience instead and azp is not checked.
	ClientID string

	// AllowHTTPDiscovery permits a plain-http discovery URL. Development only:
	// the discovery document decides which signing keys are trusted.
	AllowHTTPDiscovery bool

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

// GetExpiresAt returns the token's exp time.
func (s *Session) GetExpiresAt() time.Time {
	return s.ExpiresAt
}

// GetClaim returns the raw value of a token claim, or nil.
func (s *Session) GetClaim(name string) interface{} {
	if s.Raw == nil {
		return nil
	}
	return s.Raw[name]
}

// KeycloakAuth provides JWT validation against Keycloak.
type KeycloakAuth struct {
	config     KeycloakConfig
	httpClient *http.Client

	// OIDC configuration cache
	oidcConfig   *oidcConfiguration
	oidcConfigMu sync.RWMutex

	// JWKS cache. jwks, jwksLastFetch, jwksLastAttempt and kidRefresh are
	// guarded by jwksMu.
	jwks            *jwksCache
	jwksMu          sync.RWMutex
	jwksLastFetch   time.Time
	jwksLastAttempt time.Time

	// jwksFetches collapses concurrent JWKS fetches into one request.
	jwksFetches singleflight.Group

	// kidRefresh is the most recent refetch triggered by an unknown kid.
	// While it is younger than unknownKidRefreshCooldown, further unknown
	// kids wait for it instead of starting another fetch.
	kidRefresh *kidRefreshCall

	// bgRefreshRunning ensures at most one background refresh at a time.
	bgRefreshRunning atomic.Bool

	// roleClientID is the resource_access key client roles are read from:
	// ClientID, or the first audience when ClientID is not set.
	roleClientID string

	// Session cache - keyed by token hash
	sessionCache   map[string]*cachedSession
	sessionCacheMu sync.RWMutex
	// nextSweep is the cache size at which cacheSession next drops expired
	// entries (guarded by sessionCacheMu).
	nextSweep int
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

// kidRefreshCall records one refetch triggered by an unknown key ID.
type kidRefreshCall struct {
	started time.Time
	done    chan struct{}
	err     error // written before done is closed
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
	if err := validateDiscoveryURL(cfg.DiscoveryURL, cfg.AllowHTTPDiscovery); err != nil {
		return nil, err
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
		roleClientID: cfg.ClientID,
	}
	if auth.roleClientID == "" && len(cfg.Audiences) > 0 {
		auth.roleClientID = cfg.Audiences[0]
		slog.Info("OIDC_CLIENT_ID not set: reading client roles from resource_access of the first audience",
			"client", auth.roleClientID, "audiences", cfg.Audiences)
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
	if !k.hasJWKS() {
		if err := k.fetchJWKS(ctx); err != nil {
			return nil, fmt.Errorf("failed to fetch JWKS: %w", err)
		}
	}

	// Refresh a stale JWKS in the background without blocking validation.
	k.maybeStartBackgroundRefresh()

	expectedIssuer, err := k.expectedIssuer()
	if err != nil {
		return nil, err
	}

	// Parse and validate the token: signature, algorithm, exp (required),
	// nbf and iat with leeway, and issuer.
	parser := jwt.NewParser(
		jwt.WithValidMethods(validSigningMethods),
		jwt.WithLeeway(jwtLeeway),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithIssuer(expectedIssuer),
	)
	token, err := parser.Parse(tokenString, func(token *jwt.Token) (interface{}, error) {
		// Validate signing method
		if _, ok := token.Method.(*jwt.SigningMethodRSA); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}

		// Get the key ID
		kid, ok := token.Header["kid"].(string)
		if !ok {
			return nil, fmt.Errorf("token missing kid header")
		}

		return k.lookupKey(ctx, kid)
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

	// Validate audience
	if err = k.validateAudience(claims); err != nil {
		return nil, err
	}
	if err = k.validateTypeAndParty(claims); err != nil {
		return nil, err
	}

	// exp is guaranteed present and valid by WithExpirationRequired.
	exp, err := claims.GetExpirationTime()
	if err != nil || exp == nil {
		return nil, fmt.Errorf("token missing required exp claim")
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
		ExpiresAt: exp.Time,
	}
	// Email is used as the audit identity downstream. When the token has no
	// verified email and no upn, fall back to the user identifier rather than
	// auditing an empty name. A token with no identity at all is refused.
	if session.Email == "" {
		session.Email = session.User
	}
	if session.Email == "" {
		return nil, fmt.Errorf("token has no usable identity claim (email, upn, preferred_username or sub)")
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
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if readErr != nil {
			return fmt.Errorf("OIDC config request failed with status %d (reading body: %w)", resp.StatusCode, readErr)
		}
		return fmt.Errorf("OIDC config request failed with status %d: %s", resp.StatusCode, string(body))
	}

	var cfg oidcConfiguration
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&cfg); err != nil {
		return fmt.Errorf("failed to decode OIDC config: %w", err)
	}

	if err := validateJWKSURI(k.config.DiscoveryURL, cfg.JWKSURI); err != nil {
		return err
	}

	k.oidcConfigMu.Lock()
	k.oidcConfig = &cfg
	k.oidcConfigMu.Unlock()

	slog.Debug("fetched OIDC configuration", "issuer", cfg.Issuer, "jwks_uri", cfg.JWKSURI)
	return nil
}

// fetchJWKS fetches the JWKS, collapsing concurrent callers into a single
// request. The fetch is detached from the first caller's cancellation so one
// client disconnecting does not fail everyone waiting on it; the HTTP client
// timeout still bounds it.
func (k *KeycloakAuth) fetchJWKS(ctx context.Context) error {
	ch := k.jwksFetches.DoChan("jwks", func() (interface{}, error) {
		return nil, k.doFetchJWKS(context.WithoutCancel(ctx))
	})
	select {
	case res := <-ch:
		return res.Err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (k *KeycloakAuth) doFetchJWKS(ctx context.Context) error {
	k.jwksMu.Lock()
	k.jwksLastAttempt = time.Now()
	k.jwksMu.Unlock()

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
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if readErr != nil {
			return fmt.Errorf("JWKS request failed with status %d (reading body: %w)", resp.StatusCode, readErr)
		}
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

	// Never replace a working key set with an empty one: a transient IdP
	// fault would otherwise lock every user out until the next refresh.
	if len(keys) == 0 {
		return fmt.Errorf("JWKS contained no usable RSA keys; keeping previous key set")
	}

	k.jwksMu.Lock()
	k.jwks = &jwksCache{Keys: keys}
	k.jwksLastFetch = time.Now()
	k.jwksMu.Unlock()

	slog.Debug("fetched JWKS", "key_count", len(keys))
	return nil
}

// hasJWKS reports whether a key set has been loaded.
func (k *KeycloakAuth) hasJWKS() bool {
	k.jwksMu.RLock()
	defer k.jwksMu.RUnlock()
	return k.jwks != nil
}

// cachedKey returns the cached key for kid, if any.
func (k *KeycloakAuth) cachedKey(kid string) (*rsa.PublicKey, bool) {
	k.jwksMu.RLock()
	defer k.jwksMu.RUnlock()
	if k.jwks == nil {
		return nil, false
	}
	key, ok := k.jwks.Keys[kid]
	return key, ok
}

// lookupKey returns the key for kid. An unknown kid triggers at most one JWKS
// refetch per unknownKidRefreshCooldown (to pick up key rotation); callers
// arriving within the cooldown wait for that refetch and re-check the cache
// rather than starting another one.
func (k *KeycloakAuth) lookupKey(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	if key, ok := k.cachedKey(kid); ok {
		return key, nil
	}

	k.jwksMu.Lock()
	call := k.kidRefresh
	if call == nil || time.Since(call.started) >= unknownKidRefreshCooldown {
		call = &kidRefreshCall{started: time.Now(), done: make(chan struct{})}
		k.kidRefresh = call
		k.jwksMu.Unlock()

		slog.Warn("key not found in JWKS cache, refreshing", "kid", kid)
		go func() {
			call.err = k.fetchJWKS(context.WithoutCancel(ctx))
			close(call.done)
		}()
	} else {
		k.jwksMu.Unlock()
	}

	select {
	case <-call.done:
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	if key, ok := k.cachedKey(kid); ok {
		return key, nil
	}
	if call.err != nil {
		return nil, fmt.Errorf("key %s not found in JWKS (refresh failed: %w)", kid, call.err)
	}
	return nil, fmt.Errorf("key %s not found in JWKS", kid)
}

// maybeStartBackgroundRefresh starts a JWKS refresh if the cache is older
// than JWKSRefreshInterval. At most one runs at a time, and after a failed
// attempt the next is delayed by jwksRetryInterval.
func (k *KeycloakAuth) maybeStartBackgroundRefresh() {
	k.jwksMu.RLock()
	stale := time.Since(k.jwksLastFetch) > k.config.JWKSRefreshInterval &&
		time.Since(k.jwksLastAttempt) > jwksRetryInterval
	k.jwksMu.RUnlock()
	if !stale {
		return
	}
	if !k.bgRefreshRunning.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer k.bgRefreshRunning.Store(false)
		if err := k.fetchJWKS(context.Background()); err != nil {
			slog.Warn("background JWKS refresh failed", "error", err)
		}
	}()
}

// expectedIssuer returns the issuer tokens must carry: the override if set,
// otherwise the issuer from OIDC discovery.
func (k *KeycloakAuth) expectedIssuer() (string, error) {
	if k.config.IssuerOverride != "" {
		return k.config.IssuerOverride, nil
	}
	k.oidcConfigMu.RLock()
	defer k.oidcConfigMu.RUnlock()
	if k.oidcConfig == nil || k.oidcConfig.Issuer == "" {
		return "", fmt.Errorf("no expected issuer: OIDC discovery returned no issuer and OIDC_ISSUER_OVERRIDE is not set")
	}
	return k.oidcConfig.Issuer, nil
}

// validateDiscoveryURL requires an https discovery URL unless allowHTTP is set.
func validateDiscoveryURL(discoveryURL string, allowHTTP bool) error {
	u, err := url.Parse(discoveryURL)
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid OIDC discovery URL %q", discoveryURL)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		if allowHTTP {
			return nil
		}
		return fmt.Errorf("OIDC discovery URL must use https (set OIDC_ALLOW_HTTP_DISCOVERY=true for development only)")
	default:
		return fmt.Errorf("OIDC discovery URL has unsupported scheme %q", u.Scheme)
	}
}

// refuseInsecureRedirect is the CheckRedirect policy for IdP requests: a
// redirect may not leave the original host or downgrade from https to http.
func refuseInsecureRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return fmt.Errorf("stopped after 10 redirects")
	}
	orig := via[0].URL
	if !strings.EqualFold(req.URL.Host, orig.Host) {
		return fmt.Errorf("refusing redirect from host %q to %q", orig.Host, req.URL.Host)
	}
	if strings.EqualFold(orig.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https") {
		return fmt.Errorf("refusing redirect from https to %s", req.URL.Scheme)
	}
	return nil
}

// validateJWKSURI requires the JWKS endpoint to use https. Plain http is
// accepted only when the discovery URL itself is http (local development),
// since the keys fetched there decide which tokens are trusted.
func validateJWKSURI(discoveryURL, jwksURI string) error {
	if jwksURI == "" {
		return fmt.Errorf("OIDC discovery document has no jwks_uri")
	}
	u, err := url.Parse(jwksURI)
	if err != nil || u.Host == "" {
		return fmt.Errorf("OIDC discovery returned an invalid jwks_uri %q", jwksURI)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		d, err := url.Parse(discoveryURL)
		if err == nil && strings.EqualFold(d.Scheme, "http") {
			return nil
		}
		return fmt.Errorf("OIDC discovery returned a non-https jwks_uri %q", jwksURI)
	default:
		return fmt.Errorf("OIDC discovery returned a jwks_uri with unsupported scheme %q", jwksURI)
	}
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

// validateTypeAndParty rejects tokens that are not access tokens for this
// client: a typ claim other than Bearer (an ID or refresh token), and an azp
// naming a different client when OIDC_CLIENT_ID is configured.
func (k *KeycloakAuth) validateTypeAndParty(claims jwt.MapClaims) error {
	if typ, present := claims["typ"]; present {
		if s, ok := typ.(string); !ok || !strings.EqualFold(s, "Bearer") {
			return fmt.Errorf("token typ %v is not Bearer", typ)
		}
	}
	if k.config.ClientID != "" {
		if azp, present := claims["azp"]; present {
			if s, ok := azp.(string); !ok || s != k.config.ClientID {
				return fmt.Errorf("token azp %v does not match the configured client ID", azp)
			}
		}
	}
	return nil
}

// extractRoles reads roles from realm_access.roles, the top-level roles claim
// (EntraID app roles, issued only for the token's audience, which is
// required) and resource_access[roleClientID].roles. Roles granted under
// resource_access for other clients are ignored: they are not grants for
// this proxy.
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

	// Top-level roles claim (EntraID app roles)
	if topRoles, ok := claims["roles"].([]interface{}); ok {
		for _, r := range topRoles {
			if s, ok := r.(string); ok {
				roles = append(roles, s)
			}
		}
	}

	// resource_access.<this client>.roles only
	if k.roleClientID == "" {
		return roles
	}
	if resourceAccess, ok := claims["resource_access"].(map[string]interface{}); ok {
		if clientData, ok := resourceAccess[k.roleClientID].(map[string]interface{}); ok {
			if clientRoles, ok := clientData["roles"].([]interface{}); ok {
				for _, r := range clientRoles {
					if s, ok := r.(string); ok {
						roles = append(roles, s)
					}
				}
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
	// Prefer verified email, then upn, then preferred_username, then sub.
	// An unverified email is skipped: users can often set it themselves.
	if email := verifiedEmail(claims); email != "" {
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
	// Prefer verified email, fall back to upn (Microsoft/EntraID uses upn,
	// which the tenant controls).
	if email := verifiedEmail(claims); email != "" {
		return email
	}
	return getStringClaim(claims, "upn")
}

// verifiedEmail returns the email claim only when email_verified is true
// (a JSON boolean, or a string such as "true" as some IdPs send).
func verifiedEmail(claims jwt.MapClaims) string {
	email := getStringClaim(claims, "email")
	if email == "" {
		return ""
	}
	switch v := claims["email_verified"].(type) {
	case bool:
		if v {
			return email
		}
	case string:
		if b, err := strconv.ParseBool(v); err == nil && b {
			return email
		}
	}
	return ""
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
		Transport:     transport,
		Timeout:       httpClientTimeout,
		CheckRedirect: refuseInsecureRedirect,
	}, nil
}

// ConfigFromEnv creates a KeycloakConfig from environment variables.
// Environment variables:
//   - OIDC_DISCOVERY_URL: Required. The OIDC discovery endpoint.
//   - OIDC_ISSUER_OVERRIDE: Optional. Override the expected issuer claim (for providers like EntraID).
//   - OIDC_AUDIENCE: Comma-separated list of allowed audiences (required by config.LoadFromEnv when OIDC_AUTH is true).
//   - OIDC_ALLOWED_ROLES: Comma-separated list of allowed roles.
//   - OIDC_CERT_PATH: Path to custom CA certificate.
//   - OIDC_CLIENT_ID: This proxy's client ID (client roles and azp check).
//   - OIDC_ALLOW_HTTP_DISCOVERY: Permit an http discovery URL (development only).
func ConfigFromEnv() KeycloakConfig {
	cfg := KeycloakConfig{
		DiscoveryURL:        os.Getenv("OIDC_DISCOVERY_URL"),
		IssuerOverride:      os.Getenv("OIDC_ISSUER_OVERRIDE"),
		CertPath:            os.Getenv("OIDC_CERT_PATH"),
		ClientID:            os.Getenv("OIDC_CLIENT_ID"),
		JWKSRefreshInterval: time.Hour,
	}
	if v, err := strconv.ParseBool(strings.TrimSpace(os.Getenv("OIDC_ALLOW_HTTP_DISCOVERY"))); err == nil {
		cfg.AllowHTTPDiscovery = v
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

	// An expired entry was only removed when its token came back, so every
	// token refresh grew the cache for good. Expired entries are swept each
	// time the cache doubles (amortised O(1)), and past a hard cap a
	// session is not cached at all: it is then validated again next time.
	if len(k.sessionCache) >= k.nextSweep {
		k.dropExpiredLocked()
		k.nextSweep = max(2*len(k.sessionCache), minSessionSweep)
	}
	if len(k.sessionCache) >= maxCachedSessions {
		return
	}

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
	return k.dropExpiredLocked()
}

// Session cache bounds: see cacheSession.
const (
	minSessionSweep   = 1024
	maxCachedSessions = 100_000
)

// dropExpiredLocked removes expired sessions; sessionCacheMu must be held.
func (k *KeycloakAuth) dropExpiredLocked() int {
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
