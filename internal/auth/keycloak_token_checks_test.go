package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

func TestTypAndAzpChecks(t *testing.T) {
	idp := newTestIdP(t)
	a := idp.newAuth(t, 0)
	a.config.ClientID = "pgproxy-client"

	tests := []struct {
		name    string
		mutate  func(jwt.MapClaims)
		wantErr string
	}{
		{"no typ or azp", func(jwt.MapClaims) {}, ""},
		{"typ Bearer", func(c jwt.MapClaims) { c["typ"] = "Bearer" }, ""},
		{"typ ID token", func(c jwt.MapClaims) { c["typ"] = "ID" }, "not Bearer"},
		{"typ Refresh", func(c jwt.MapClaims) { c["typ"] = "Refresh" }, "not Bearer"},
		{"typ non-string", func(c jwt.MapClaims) { c["typ"] = 1 }, "not Bearer"},
		{"azp matches", func(c jwt.MapClaims) { c["azp"] = "pgproxy-client" }, ""},
		{"azp other client", func(c jwt.MapClaims) { c["azp"] = "other-app" }, "azp"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := idp.claims()
			tt.mutate(c)
			_, err := a.ValidateToken(context.Background(), idp.sign(t, jwt.SigningMethodRS256, idp.kid, c))
			if tt.wantErr == "" && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("error = %v, want containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestAzpNotCheckedWithoutClientID(t *testing.T) {
	idp := newTestIdP(t)
	a := idp.newAuth(t, 0)
	c := idp.claims()
	c["azp"] = "any-client"
	if _, err := a.ValidateToken(context.Background(), idp.sign(t, jwt.SigningMethodRS256, idp.kid, c)); err != nil {
		t.Fatalf("azp must not be checked without OIDC_CLIENT_ID: %v", err)
	}
}

func TestTokenWithoutIdentityIsRefused(t *testing.T) {
	idp := newTestIdP(t)
	a := idp.newAuth(t, 0)
	c := idp.claims()
	delete(c, "sub")
	if _, err := a.ValidateToken(context.Background(), idp.sign(t, jwt.SigningMethodRS256, idp.kid, c)); err == nil {
		t.Fatal("a token with no identity claim must be refused")
	}
}

func TestAuditIdentityFallsBackToSub(t *testing.T) {
	idp := newTestIdP(t)
	a := idp.newAuth(t, 0)
	c := idp.claims()
	c["email"] = "unverified@example.com" // email_verified absent
	s, err := a.ValidateToken(context.Background(), idp.sign(t, jwt.SigningMethodRS256, idp.kid, c))
	if err != nil {
		t.Fatal(err)
	}
	if s.GetEmail() != "user-1" {
		t.Fatalf("audit identity = %q, want sub %q", s.GetEmail(), "user-1")
	}
}

func TestDiscoveryURLMustBeHTTPS(t *testing.T) {
	if _, err := NewKeycloakAuth(KeycloakConfig{DiscoveryURL: "http://idp.example/.well-known/openid-configuration"}); err == nil {
		t.Fatal("http discovery URL must be refused by default")
	}
	if _, err := NewKeycloakAuth(KeycloakConfig{DiscoveryURL: "http://idp.example/x", AllowHTTPDiscovery: true}); err != nil {
		t.Fatalf("OIDC_ALLOW_HTTP_DISCOVERY must permit http: %v", err)
	}
	if _, err := NewKeycloakAuth(KeycloakConfig{DiscoveryURL: "https://idp.example/x"}); err != nil {
		t.Fatalf("https discovery URL refused: %v", err)
	}
	if _, err := NewKeycloakAuth(KeycloakConfig{DiscoveryURL: "ftp://idp.example/x", AllowHTTPDiscovery: true}); err == nil {
		t.Fatal("non-http scheme must be refused")
	}
}

func TestHTTPClientRefusesUnsafeRedirects(t *testing.T) {
	var self *httptest.Server
	self = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cross-host":
			// Same server, different host name: still a change of host.
			http.Redirect(w, r, strings.Replace(self.URL, "127.0.0.1", "localhost", 1)+"/final", http.StatusFound)
		case "/same-host":
			http.Redirect(w, r, self.URL+"/final", http.StatusFound)
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer self.Close()

	c, err := createHTTPClient("")
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := c.Get(self.URL + "/cross-host"); err == nil {
		_ = resp.Body.Close()
		t.Fatal("redirect to another host must be refused")
	}
	resp, err := c.Get(self.URL + "/same-host")
	if err != nil {
		t.Fatalf("same-host redirect refused: %v", err)
	}
	_ = resp.Body.Close()

	// A downgrade from https to http is refused even on the same host.
	from, _ := url.Parse("https://idp.example/a")
	to, _ := url.Parse("http://idp.example/b")
	if err := refuseInsecureRedirect(&http.Request{URL: to}, []*http.Request{{URL: from}}); err == nil {
		t.Fatal("https to http redirect must be refused")
	}
}
