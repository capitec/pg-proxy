package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const testAudience = "pgproxy"

// testIdP is a minimal OIDC provider that counts JWKS fetches and can be told
// to serve an empty key set.
type testIdP struct {
	srv         *httptest.Server
	key         *rsa.PrivateKey
	kid         string
	jwksFetches atomic.Int64
	serveEmpty  atomic.Bool
	jwksDelay   time.Duration
}

func newTestIdP(t *testing.T) *testIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	idp := &testIdP{key: key, kid: "kid-1"}
	idp.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":   idp.srv.URL,
				"jwks_uri": idp.srv.URL + "/certs",
			})
		case "/certs":
			idp.jwksFetches.Add(1)
			if idp.jwksDelay > 0 {
				time.Sleep(idp.jwksDelay)
			}
			resp := jwksResponse{Keys: []jwkKey{}}
			if !idp.serveEmpty.Load() {
				resp.Keys = append(resp.Keys, jwkKey{
					Kid: idp.kid, Kty: "RSA", Alg: "RS256", Use: "sig",
					N: base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
					E: base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
				})
			}
			_ = json.NewEncoder(w).Encode(resp)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(idp.srv.Close)
	return idp
}

func (idp *testIdP) newAuth(t *testing.T, refresh time.Duration) *KeycloakAuth {
	t.Helper()
	a, err := NewKeycloakAuth(KeycloakConfig{
		DiscoveryURL:        idp.srv.URL + "/.well-known/openid-configuration",
		AllowHTTPDiscovery:  true,
		Audiences:           []string{testAudience},
		JWKSRefreshInterval: refresh,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Initialize(context.Background()); err != nil {
		t.Fatal(err)
	}
	return a
}

func (idp *testIdP) claims() jwt.MapClaims {
	return jwt.MapClaims{
		"iss": idp.srv.URL,
		"aud": testAudience,
		"sub": "user-1",
		"exp": time.Now().Add(time.Hour).Unix(),
		"iat": time.Now().Unix(),
		"jti": fmt.Sprintf("%d", time.Now().UnixNano()),
	}
}

func (idp *testIdP) sign(t *testing.T, method jwt.SigningMethod, kid string, claims jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(method, claims)
	tok.Header["kid"] = kid
	var key interface{} = idp.key
	if _, ok := method.(*jwt.SigningMethodHMAC); ok {
		key = []byte("shared-secret")
	}
	s, err := tok.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// An unauthenticated client sending tokens with random kids must not be able
// to force one JWKS fetch per attempt.
func TestUnknownKidStormFetchesAtMostOnce(t *testing.T) {
	idp := newTestIdP(t)
	idp.jwksDelay = 20 * time.Millisecond
	a := idp.newAuth(t, time.Hour)
	before := idp.jwksFetches.Load() // the Initialize fetch

	var wg sync.WaitGroup
	var accepted atomic.Int64
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			tok := idp.sign(t, jwt.SigningMethodRS256, fmt.Sprintf("random-kid-%d", i), idp.claims())
			if _, err := a.ValidateToken(context.Background(), tok); err == nil {
				accepted.Add(1)
			}
		}(i)
	}
	wg.Wait()

	// A second wave inside the cooldown must not fetch again.
	for i := 0; i < 20; i++ {
		tok := idp.sign(t, jwt.SigningMethodRS256, fmt.Sprintf("second-wave-%d", i), idp.claims())
		_, _ = a.ValidateToken(context.Background(), tok)
	}

	if accepted.Load() != 0 {
		t.Fatalf("%d tokens with unknown kids were accepted", accepted.Load())
	}
	if got := idp.jwksFetches.Load() - before; got > 1 {
		t.Fatalf("unknown-kid storm caused %d JWKS fetches, want at most 1", got)
	}
	if total := idp.jwksFetches.Load(); total > 2 {
		t.Fatalf("total JWKS fetches = %d, want <= 2", total)
	}

	// The known key still works throughout.
	if _, err := a.ValidateToken(context.Background(), idp.sign(t, jwt.SigningMethodRS256, idp.kid, idp.claims())); err != nil {
		t.Fatalf("valid token rejected: %v", err)
	}
}

// A rotated key is picked up by the unknown-kid refetch.
func TestUnknownKidPicksUpRotatedKey(t *testing.T) {
	idp := newTestIdP(t)
	a := idp.newAuth(t, time.Hour)

	idp.kid = "kid-rotated" // server now publishes the key under a new kid
	if _, err := a.ValidateToken(context.Background(), idp.sign(t, jwt.SigningMethodRS256, "kid-rotated", idp.claims())); err != nil {
		t.Fatalf("token signed with rotated kid rejected: %v", err)
	}
}

// Many logins hitting a stale cache start one background refresh, not one
// goroutine and request per login.
func TestStaleRefreshStampede(t *testing.T) {
	idp := newTestIdP(t)
	idp.jwksDelay = 20 * time.Millisecond
	a := idp.newAuth(t, time.Hour)
	before := idp.jwksFetches.Load()

	// Make the cache look stale and the last attempt old.
	a.jwksMu.Lock()
	a.jwksLastFetch = time.Now().Add(-2 * time.Hour)
	a.jwksLastAttempt = time.Now().Add(-2 * time.Hour)
	a.jwksMu.Unlock()

	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c := idp.claims()
			c["jti"] = fmt.Sprintf("stampede-%d", i) // distinct tokens, no session cache hits
			if _, err := a.ValidateToken(context.Background(), idp.sign(t, jwt.SigningMethodRS256, idp.kid, c)); err != nil {
				t.Errorf("valid token rejected: %v", err)
			}
		}(i)
	}
	wg.Wait()

	deadline := time.Now().Add(5 * time.Second)
	for a.bgRefreshRunning.Load() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := idp.jwksFetches.Load() - before; got != 1 {
		t.Fatalf("stale-cache stampede caused %d JWKS fetches, want exactly 1", got)
	}
}

// A JWKS response with no usable keys must not wipe out the cached keys.
func TestEmptyJWKSKeepsOldKeys(t *testing.T) {
	idp := newTestIdP(t)
	a := idp.newAuth(t, time.Hour)

	idp.serveEmpty.Store(true)
	if err := a.fetchJWKS(context.Background()); err == nil {
		t.Fatal("expected an error for an empty JWKS")
	}
	if _, err := a.ValidateToken(context.Background(), idp.sign(t, jwt.SigningMethodRS256, idp.kid, idp.claims())); err != nil {
		t.Fatalf("cached key was dropped after empty JWKS: %v", err)
	}
}

func TestTokenValidationParserOptions(t *testing.T) {
	idp := newTestIdP(t)
	a := idp.newAuth(t, time.Hour)
	ctx := context.Background()

	withClaims := func(mut func(jwt.MapClaims)) jwt.MapClaims {
		c := idp.claims()
		mut(c)
		return c
	}

	tests := []struct {
		name   string
		token  string
		wantOK bool
	}{
		{"RS256 accepted", idp.sign(t, jwt.SigningMethodRS256, idp.kid, idp.claims()), true},
		{"RS512 accepted", idp.sign(t, jwt.SigningMethodRS512, idp.kid, idp.claims()), true},
		{"PS256 rejected", idp.sign(t, jwt.SigningMethodPS256, idp.kid, idp.claims()), false},
		{"HS256 rejected", idp.sign(t, jwt.SigningMethodHS256, idp.kid, idp.claims()), false},
		{"expired within leeway accepted", idp.sign(t, jwt.SigningMethodRS256, idp.kid, withClaims(func(c jwt.MapClaims) {
			c["exp"] = time.Now().Add(-30 * time.Second).Unix()
		})), true},
		{"expired beyond leeway rejected", idp.sign(t, jwt.SigningMethodRS256, idp.kid, withClaims(func(c jwt.MapClaims) {
			c["exp"] = time.Now().Add(-2 * time.Minute).Unix()
		})), false},
		{"nbf within leeway accepted", idp.sign(t, jwt.SigningMethodRS256, idp.kid, withClaims(func(c jwt.MapClaims) {
			c["nbf"] = time.Now().Add(30 * time.Second).Unix()
		})), true},
		{"nbf beyond leeway rejected", idp.sign(t, jwt.SigningMethodRS256, idp.kid, withClaims(func(c jwt.MapClaims) {
			c["nbf"] = time.Now().Add(2 * time.Minute).Unix()
		})), false},
		{"missing exp rejected", idp.sign(t, jwt.SigningMethodRS256, idp.kid, withClaims(func(c jwt.MapClaims) {
			delete(c, "exp")
		})), false},
		{"wrong issuer rejected", idp.sign(t, jwt.SigningMethodRS256, idp.kid, withClaims(func(c jwt.MapClaims) {
			c["iss"] = "https://evil.example/"
		})), false},
		{"missing issuer rejected", idp.sign(t, jwt.SigningMethodRS256, idp.kid, withClaims(func(c jwt.MapClaims) {
			delete(c, "iss")
		})), false},
		{"wrong audience rejected", idp.sign(t, jwt.SigningMethodRS256, idp.kid, withClaims(func(c jwt.MapClaims) {
			c["aud"] = "some-other-client"
		})), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := a.ValidateToken(ctx, tt.token)
			if (err == nil) != tt.wantOK {
				t.Fatalf("ValidateToken err = %v, wantOK %v", err, tt.wantOK)
			}
		})
	}
}

func TestUnverifiedEmailIsNotUsedAsIdentity(t *testing.T) {
	idp := newTestIdP(t)
	a := idp.newAuth(t, time.Hour)

	c := idp.claims()
	c["email"] = "ceo@example.com" // self-asserted, not verified
	c["preferred_username"] = "mallory"
	s, err := a.ValidateToken(context.Background(), idp.sign(t, jwt.SigningMethodRS256, idp.kid, c))
	if err != nil {
		t.Fatal(err)
	}
	if s.User != "mallory" || s.Email != "mallory" {
		t.Fatalf("unverified email used as identity: user=%q email=%q", s.User, s.Email)
	}

	c = idp.claims()
	c["email"] = "alice@example.com"
	c["email_verified"] = "true"
	s, err = a.ValidateToken(context.Background(), idp.sign(t, jwt.SigningMethodRS256, idp.kid, c))
	if err != nil {
		t.Fatal(err)
	}
	if s.User != "alice@example.com" || s.Email != "alice@example.com" {
		t.Fatalf("verified email not used: user=%q email=%q", s.User, s.Email)
	}
}

func TestVerifiedEmail(t *testing.T) {
	tests := []struct {
		name   string
		claims jwt.MapClaims
		want   string
	}{
		{"verified bool", jwt.MapClaims{"email": "a@x", "email_verified": true}, "a@x"},
		{"verified string", jwt.MapClaims{"email": "a@x", "email_verified": "true"}, "a@x"},
		{"unverified bool", jwt.MapClaims{"email": "a@x", "email_verified": false}, ""},
		{"missing flag", jwt.MapClaims{"email": "a@x"}, ""},
		{"garbage flag", jwt.MapClaims{"email": "a@x", "email_verified": "yes please"}, ""},
		{"no email", jwt.MapClaims{"email_verified": true}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := verifiedEmail(tt.claims); got != tt.want {
				t.Errorf("verifiedEmail = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestValidateJWKSURI(t *testing.T) {
	tests := []struct {
		discovery, jwks string
		wantErr         bool
	}{
		{"https://idp/.well-known/openid-configuration", "https://idp/certs", false},
		{"https://idp/.well-known/openid-configuration", "http://idp/certs", true},
		{"http://localhost:8080/.well-known/openid-configuration", "http://localhost:8080/certs", false},
		{"https://idp/.well-known/openid-configuration", "", true},
		{"https://idp/.well-known/openid-configuration", "file:///etc/keys.json", true},
		{"https://idp/.well-known/openid-configuration", "/relative/certs", true},
	}
	for _, tt := range tests {
		err := validateJWKSURI(tt.discovery, tt.jwks)
		if (err != nil) != tt.wantErr {
			t.Errorf("validateJWKSURI(%q, %q) err = %v, wantErr %v", tt.discovery, tt.jwks, err, tt.wantErr)
		}
	}
}

func TestDiscoveryRejectsHTTPJWKSFromHTTPSDiscovery(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":   "https://idp.example",
			"jwks_uri": "http://idp.example/certs",
		})
	}))
	defer srv.Close()
	a, err := NewKeycloakAuth(KeycloakConfig{DiscoveryURL: srv.URL + "/.well-known/openid-configuration", Audiences: []string{testAudience}})
	if err != nil {
		t.Fatal(err)
	}
	a.httpClient = srv.Client()
	err = a.Initialize(context.Background())
	if err == nil || !strings.Contains(err.Error(), "non-https jwks_uri") {
		t.Fatalf("expected non-https jwks_uri error, got %v", err)
	}
}

func TestHTTPClientTimeout(t *testing.T) {
	c, err := createHTTPClient("")
	if err != nil {
		t.Fatal(err)
	}
	if c.Timeout != 10*time.Second {
		t.Fatalf("HTTP client timeout = %v, want 10s", c.Timeout)
	}
}

// Exercised under -race: validation while the key set is being replaced.
func TestConcurrentValidateAndRefresh(t *testing.T) {
	idp := newTestIdP(t)
	a := idp.newAuth(t, time.Hour)
	tok := idp.sign(t, jwt.SigningMethodRS256, idp.kid, idp.claims())

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			_ = a.fetchJWKS(context.Background())
		}()
		go func() {
			defer wg.Done()
			a.InvalidateSession(tok)
			if _, err := a.ValidateToken(context.Background(), tok); err != nil {
				t.Errorf("valid token rejected: %v", err)
			}
		}()
	}
	wg.Wait()
}
