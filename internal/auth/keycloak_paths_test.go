package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestSessionAccessors(t *testing.T) {
	exp := time.Unix(1_900_000_000, 0)
	s := &Session{ExpiresAt: exp}
	if !s.GetExpiresAt().Equal(exp) {
		t.Errorf("GetExpiresAt = %v", s.GetExpiresAt())
	}
	if s.GetClaim("sid") != nil {
		t.Error("claim from a session without raw claims")
	}
	s.Raw = map[string]interface{}{"sid": "abc"}
	if s.GetClaim("sid") != "abc" || s.GetClaim("missing") != nil {
		t.Errorf("GetClaim = %v / %v", s.GetClaim("sid"), s.GetClaim("missing"))
	}
}

// Without a loaded key set ValidateToken fetches one; when that fails the
// token is refused.
func TestValidateToken_JWKSUnavailable(t *testing.T) {
	idp := newTestIdP(t)
	idp.serveEmpty.Store(true)
	a, err := NewKeycloakAuth(KeycloakConfig{
		DiscoveryURL:       idp.srv.URL + "/.well-known/openid-configuration",
		AllowHTTPDiscovery: true,
		Audiences:          []string{testAudience},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = a.ValidateToken(context.Background(), idp.sign(t, jwt.SigningMethodRS256, idp.kid, idp.claims()))
	if err == nil || !strings.Contains(err.Error(), "failed to fetch JWKS") {
		t.Fatalf("err = %v", err)
	}
}

// A discovery document without an issuer and no override leaves nothing to
// check iss against: every token is refused.
func TestValidateToken_NoExpectedIssuer(t *testing.T) {
	idp := newTestIdP(t)
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/openid-configuration" {
			_ = json.NewEncoder(w).Encode(map[string]string{"jwks_uri": idp.srv.URL + "/certs"})
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	a, err := NewKeycloakAuth(KeycloakConfig{DiscoveryURL: srv.URL + "/.well-known/openid-configuration", AllowHTTPDiscovery: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Initialize(context.Background()); err != nil {
		t.Fatal(err)
	}
	_, err = a.ValidateToken(context.Background(), idp.sign(t, jwt.SigningMethodRS256, idp.kid, idp.claims()))
	if err == nil || !strings.Contains(err.Error(), "no expected issuer") {
		t.Fatalf("err = %v", err)
	}
}

// A caller that gives up while the shared JWKS fetch runs gets its own
// context error.
func TestFetchJWKS_CallerCancelled(t *testing.T) {
	idp := newTestIdP(t)
	idp.jwksDelay = 300 * time.Millisecond
	a := idp.newAuth(t, time.Hour)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := a.fetchJWKS(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v, want the caller's deadline", err)
	}
}

func TestLookupKey_UnknownKidPaths(t *testing.T) {
	idp := newTestIdP(t)

	// Before any key set is loaded the cache has nothing.
	fresh, err := NewKeycloakAuth(KeycloakConfig{DiscoveryURL: idp.srv.URL + "/.well-known/openid-configuration", AllowHTTPDiscovery: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := fresh.cachedKey(idp.kid); ok {
		t.Error("key found before JWKS was loaded")
	}

	// The refetch for an unknown kid fails: the error says so.
	a := idp.newAuth(t, time.Hour)
	idp.serveEmpty.Store(true)
	_, err = a.lookupKey(context.Background(), "rotated-kid")
	if err == nil || !strings.Contains(err.Error(), "refresh failed") {
		t.Errorf("err = %v", err)
	}
	if _, ok := a.cachedKey(idp.kid); !ok {
		t.Error("failed refetch dropped the working key set")
	}

	// A caller that gives up while waiting for the refetch.
	slow := newTestIdP(t)
	slow.jwksDelay = 300 * time.Millisecond
	b := slow.newAuth(t, time.Hour)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := b.lookupKey(ctx, "other-kid"); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v, want the caller's deadline", err)
	}
}

func TestBackgroundRefresh_RunningAndFailing(t *testing.T) {
	idp := newTestIdP(t)
	a := idp.newAuth(t, time.Nanosecond)
	a.jwksMu.Lock()
	a.jwksLastAttempt = time.Time{}
	a.jwksMu.Unlock()
	before := idp.jwksFetches.Load()

	// A refresh already running: no second one.
	a.bgRefreshRunning.Store(true)
	a.maybeStartBackgroundRefresh()
	time.Sleep(50 * time.Millisecond)
	if idp.jwksFetches.Load() != before {
		t.Error("second background refresh started")
	}
	a.bgRefreshRunning.Store(false)

	// A failing refresh keeps the old keys and records the attempt.
	idp.serveEmpty.Store(true)
	a.maybeStartBackgroundRefresh()
	deadline := time.Now().Add(2 * time.Second)
	for a.bgRefreshRunning.Load() || idp.jwksFetches.Load() == before {
		if time.Now().After(deadline) {
			t.Fatal("background refresh did not run")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, ok := a.cachedKey(idp.kid); !ok {
		t.Error("failed background refresh dropped the key set")
	}
	a.jwksMu.RLock()
	attempted := !a.jwksLastAttempt.IsZero()
	a.jwksMu.RUnlock()
	if !attempted {
		t.Error("failed attempt not recorded, so retries are not delayed")
	}
}

func TestURLAndRedirectChecks(t *testing.T) {
	for _, u := range []string{"https://", "://no-scheme", "https://%zz/x"} {
		if err := validateDiscoveryURL(u, true); err == nil {
			t.Errorf("validateDiscoveryURL(%q) accepted", u)
		}
	}
	if err := validateJWKSURI("https://idp.example/x", "ftp://idp.example/certs"); err == nil || !strings.Contains(err.Error(), "unsupported scheme") {
		t.Errorf("ftp jwks_uri: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "https://idp.example/x", nil)
	via := make([]*http.Request, 10)
	for i := range via {
		via[i] = req
	}
	if err := refuseInsecureRedirect(req, via); err == nil || !strings.Contains(err.Error(), "10 redirects") {
		t.Errorf("redirect loop: %v", err)
	}
}

// Without a client ID or audience, client roles are not read from any
// resource_access entry.
func TestExtractRoles_NoRoleClient(t *testing.T) {
	a, err := NewKeycloakAuth(KeycloakConfig{DiscoveryURL: "https://idp.example/x"})
	if err != nil {
		t.Fatal(err)
	}
	roles := a.extractRoles(jwt.MapClaims{
		"realm_access":    map[string]interface{}{"roles": []interface{}{"reader"}},
		"resource_access": map[string]interface{}{"other-app": map[string]interface{}{"roles": []interface{}{"admin"}}},
	})
	if len(roles) != 1 || roles[0] != "reader" {
		t.Errorf("roles = %v, want [reader]", roles)
	}
}

func TestConfigFromEnv_AllowHTTPDiscovery(t *testing.T) {
	t.Setenv("OIDC_ALLOW_HTTP_DISCOVERY", " true ")
	if !ConfigFromEnv().AllowHTTPDiscovery {
		t.Error("OIDC_ALLOW_HTTP_DISCOVERY=true not read")
	}
	t.Setenv("OIDC_ALLOW_HTTP_DISCOVERY", "maybe")
	if ConfigFromEnv().AllowHTTPDiscovery {
		t.Error("unparseable OIDC_ALLOW_HTTP_DISCOVERY enabled http")
	}
}
