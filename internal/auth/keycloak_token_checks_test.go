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

// newRoleAuth builds an authenticator that requires role "db_reader".
func (idp *testIdP) newRoleAuth(t *testing.T, audiences []string, clientID string) *KeycloakAuth {
	t.Helper()
	a, err := NewKeycloakAuth(KeycloakConfig{
		DiscoveryURL:       idp.srv.URL + "/.well-known/openid-configuration",
		AllowHTTPDiscovery: true,
		Audiences:          audiences,
		ClientID:           clientID,
		AllowedRoles:       []string{"db_reader"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Initialize(context.Background()); err != nil {
		t.Fatal(err)
	}
	return a
}

// EntraID puts app roles for the token's audience in a top-level roles claim.
func TestEntraIDTopLevelRolesAccepted(t *testing.T) {
	idp := newTestIdP(t)
	a := idp.newRoleAuth(t, []string{testAudience}, "")
	c := idp.claims()
	c["roles"] = []interface{}{"db_reader"}
	s, err := a.ValidateToken(context.Background(), idp.sign(t, jwt.SigningMethodRS256, idp.kid, c))
	if err != nil {
		t.Fatalf("EntraID token with top-level roles refused: %v", err)
	}
	if len(s.Roles) != 1 || s.Roles[0] != "db_reader" {
		t.Fatalf("roles = %v", s.Roles)
	}
}

// Without OIDC_CLIENT_ID, client roles are read under the (first) audience,
// so existing Keycloak setups keep working; other clients' roles still don't count.
func TestKeycloakClientRolesUnderAudienceWithoutClientID(t *testing.T) {
	idp := newTestIdP(t)
	a := idp.newRoleAuth(t, []string{testAudience, "second-aud"}, "")

	c := idp.claims()
	c["resource_access"] = map[string]interface{}{
		testAudience: map[string]interface{}{"roles": []interface{}{"db_reader"}},
	}
	if _, err := a.ValidateToken(context.Background(), idp.sign(t, jwt.SigningMethodRS256, idp.kid, c)); err != nil {
		t.Fatalf("client roles under resource_access[aud] refused: %v", err)
	}

	c = idp.claims()
	c["resource_access"] = map[string]interface{}{
		"other-client": map[string]interface{}{"roles": []interface{}{"db_reader"}},
	}
	if _, err := a.ValidateToken(context.Background(), idp.sign(t, jwt.SigningMethodRS256, idp.kid, c)); err == nil {
		t.Fatal("another client's roles must not count")
	}

	// azp is not checked when OIDC_CLIENT_ID is only defaulted.
	c = idp.claims()
	c["azp"] = "some-frontend"
	c["realm_access"] = map[string]interface{}{"roles": []interface{}{"db_reader"}}
	if _, err := a.ValidateToken(context.Background(), idp.sign(t, jwt.SigningMethodRS256, idp.kid, c)); err != nil {
		t.Fatalf("azp checked against a defaulted client ID: %v", err)
	}
}

func TestExplicitClientIDOverridesAudienceForRoles(t *testing.T) {
	idp := newTestIdP(t)
	a := idp.newRoleAuth(t, []string{testAudience}, "pgproxy-client")
	c := idp.claims()
	c["resource_access"] = map[string]interface{}{
		testAudience: map[string]interface{}{"roles": []interface{}{"db_reader"}},
	}
	if _, err := a.ValidateToken(context.Background(), idp.sign(t, jwt.SigningMethodRS256, idp.kid, c)); err == nil {
		t.Fatal("with OIDC_CLIENT_ID set, roles under the audience's entry must not count")
	}
	c["resource_access"] = map[string]interface{}{
		"pgproxy-client": map[string]interface{}{"roles": []interface{}{"db_reader"}},
	}
	if _, err := a.ValidateToken(context.Background(), idp.sign(t, jwt.SigningMethodRS256, idp.kid, c)); err != nil {
		t.Fatalf("roles under resource_access[OIDC_CLIENT_ID] refused: %v", err)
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
	get := func(path string) (*http.Response, error) {
		req, rerr := http.NewRequestWithContext(t.Context(), http.MethodGet, self.URL+path, nil)
		if rerr != nil {
			t.Fatal(rerr)
		}
		return c.Do(req)
	}
	if resp, gerr := get("/cross-host"); gerr == nil {
		_ = resp.Body.Close()
		t.Fatal("redirect to another host must be refused")
	}
	resp, err := get("/same-host")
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
