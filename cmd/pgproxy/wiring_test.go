package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"

	"pgproxy/internal/cache"
	"pgproxy/internal/config"
	"pgproxy/internal/masking"
	"pgproxy/internal/proxy"
)

// captureSlog sends the default logger to a buffer for the rest of the test.
func captureSlog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return &buf
}

type stubAuthenticator struct{}

func (stubAuthenticator) ValidateToken(context.Context, string) (proxy.AuthSession, error) {
	return nil, errors.New("not used")
}

func TestBuildProxyConfig_WiresSettings(t *testing.T) {
	cidrs := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	cfg := &config.Config{
		ListenAddr:                   ":6432",
		BackendURL:                   "postgres://svc:p%40ss@db.internal:5433/app?sslmode=require",
		ShuntNodeURL:                 "postgres://sh:shpw@shunt.internal:5434/sdb?sslmode=disable",
		Mode:                         config.ModeShunt,
		RequireClientTLS:             true,
		MaxConnsPerIPPerMin:          30,
		MaxMessageSizeMB:             2,
		StoreRawQuery:                true,
		AllowMD5Auth:                 true,
		AllowInsecureBackendPassword: true,
		ShuntAsServiceAccount:        true,
		BackendAuthStrict:            true,
		MaxPreAuthConns:              7,
		MaxConnsPerIP:                9,
		BackendDialTimeout:           3 * time.Second,
		BackendStartupTimeout:        7 * time.Second,
		ProxyProtocolTrustedCIDRs:    cidrs,
		AnalysisFailureMode:          config.AnalysisFailClosed,
		OIDCAllowedDatabases:         []string{"app"},
		AllowJWTWithoutTLS:           true,
		MaxSessionLifetime:           time.Hour,
		OIDCRoleClaim:                "groups",
		OIDCRoleMap:                  map[string]string{"analysts": "pg_analyst"},
		OIDCAllowedPGRoles:           []string{"pg_analyst"},
	}
	filter, err := proxy.NewQueryFilter([]string{"^SELECT 1$"})
	if err != nil {
		t.Fatal(err)
	}
	clientTLS := &tls.Config{MinVersion: tls.VersionTLS12}
	got := buildProxyConfig(cfg, proxyComponents{
		approvalCache: cache.NewMemoryApprovalCache(),
		authenticator: stubAuthenticator{},
		tlsConfig:     clientTLS,
		queryFilter:   filter,
	})

	checks := []struct {
		name      string
		got, want any
	}{
		{"BackendAddr", got.BackendAddr, "db.internal:5433"},
		{"BackendSSLMode", got.BackendSSLMode, "require"},
		{"BackendUser", got.BackendUser, "svc"},
		{"BackendPassword", got.BackendPassword, "p@ss"},
		{"BackendDatabase", got.BackendDatabase, "app"},
		{"ShuntAddr", got.ShuntAddr, "shunt.internal:5434"},
		{"ShuntSSLMode", got.ShuntSSLMode, "disable"},
		{"ShuntUser", got.ShuntUser, "sh"},
		{"ShuntPassword", got.ShuntPassword, "shpw"},
		{"ShuntDatabase", got.ShuntDatabase, "sdb"},
		{"Mode", got.Mode, config.ModeShunt},
		{"RequireClientTLS", got.RequireClientTLS, true},
		{"MaxConnsPerIPPerMin", got.MaxConnsPerIPPerMin, 30},
		{"MaxMessageSize", got.MaxMessageSize, uint32(2 * 1024 * 1024)},
		{"StoreRawQuery", got.StoreRawQuery, true},
		{"AllowMD5Auth", got.AllowMD5Auth, true},
		{"AllowInsecureBackendPassword", got.AllowInsecureBackendPassword, true},
		{"ShuntAsServiceAccount", got.ShuntAsServiceAccount, true},
		{"BackendAuthStrict", got.BackendAuthStrict, true},
		{"MaxPreAuthConns", got.MaxPreAuthConns, 7},
		{"MaxConnsPerIP", got.MaxConnsPerIP, 9},
		{"BackendDialTimeout", got.BackendDialTimeout, 3 * time.Second},
		{"BackendStartupTimeout", got.BackendStartupTimeout, 7 * time.Second},
		{"AnalysisFailClosed", got.AnalysisFailClosed, true},
		{"Session.AllowJWTWithoutTLS", got.Session.AllowJWTWithoutTLS, true},
		{"Session.MaxSessionLifetime", got.Session.MaxSessionLifetime, time.Hour},
		{"Session.RoleClaim", got.Session.RoleClaim, "groups"},
		{"Session.RoleMap[analysts]", got.Session.RoleMap["analysts"], "pg_analyst"},
		{"Session.AllowedPGRoles", strings.Join(got.Session.AllowedPGRoles, ","), "pg_analyst"},
		{"AllowedDatabases", strings.Join(got.AllowedDatabases, ","), "app"},
		{"ProxyProtocolTrustedCIDRs", len(got.ProxyProtocolTrustedCIDRs), 1},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s = %v, want %v", c.name, c.got, c.want)
		}
	}
	if got.TLSConfig != clientTLS {
		t.Error("client TLS config not passed through")
	}
	if got.BackendTLSConfig == nil || !got.BackendTLSConfig.InsecureSkipVerify {
		t.Errorf("sslmode=require without a CA must encrypt without verification, got %+v", got.BackendTLSConfig)
	}
	if got.ShuntTLSConfig != nil {
		t.Error("sslmode=disable on the shunt URL must give no shunt TLS config")
	}
	if got.Authenticator == nil || got.QueryFilter != filter || got.Cache == nil {
		t.Error("authenticator, query filter or cache not passed through")
	}
}

// Without an authenticator the JWT session settings must not reach the proxy,
// and absent components must stay nil interfaces (a typed nil *masking.Service
// in the QueryMasker interface would read as masking enabled and panic).
func TestBuildProxyConfig_AbsentComponents(t *testing.T) {
	cfg := &config.Config{
		BackendURL:           "postgres://svc:pw@db:5432/app",
		Mode:                 config.ModeBlocking,
		AnalysisFailureMode:  config.AnalysisFailOpen,
		OIDCAllowedDatabases: []string{"app"},
		AllowJWTWithoutTLS:   true,
		OIDCRoleClaim:        "groups",
	}
	got := buildProxyConfig(cfg, proxyComponents{})
	if got.Masker != nil {
		t.Errorf("Masker = %#v, want a nil interface", got.Masker)
	}
	if got.Authenticator != nil || got.QueryFilter != nil {
		t.Error("absent authenticator or filter must stay nil")
	}
	if got.Session.AllowJWTWithoutTLS || got.Session.RoleClaim != "" || got.AllowedDatabases != nil {
		t.Errorf("JWT session settings applied without JWT auth: %+v, %v", got.Session, got.AllowedDatabases)
	}
	if got.AnalysisFailClosed {
		t.Error("ANALYSIS_FAILURE_MODE=open must not fail closed")
	}
	if got.BackendSSLMode != "disable" || got.BackendTLSConfig != nil || got.ShuntAddr != "" {
		t.Errorf("no sslmode: got mode %q, tls %v, shunt %q", got.BackendSSLMode, got.BackendTLSConfig, got.ShuntAddr)
	}
}

func TestLogSecurityWarnings(t *testing.T) {
	tests := []struct {
		name     string
		cfg      config.Config
		sslMode  string
		want     []string
		dontWant []string
	}{
		{
			name:    "JWT with weakened settings",
			cfg:     config.Config{AuthEnabled: true, AllowJWTWithoutTLS: true, OIDCAllowHTTPDiscovery: true, TLSEnabled: true, MaskingEnabled: true},
			sslMode: "verify-full",
			want: []string{
				"OIDC_ALLOWED_DATABASES not set",
				"OIDC_ALLOWED_ROLES not set",
				"ALLOW_JWT_WITHOUT_TLS=true",
				"OIDC_ALLOW_HTTP_DISCOVERY=true",
				"JWT users share the backend service role",
			},
			dontWant: []string{"authentication is disabled", "client TLS is disabled", "masking is disabled", "sslmode="},
		},
		{
			name:     "per-user roles and an allowlist",
			cfg:      config.Config{AuthEnabled: true, OIDCRoleClaim: "groups", OIDCAllowedDatabases: []string{"app"}, OIDCAllowedRoles: []string{"analyst"}, TLSEnabled: true, MaskingEnabled: true},
			sslMode:  "verify-ca",
			dontWant: []string{"share the backend service role", "OIDC_ALLOWED_DATABASES", "OIDC_ALLOWED_ROLES", "ALLOW_JWT_WITHOUT_TLS", "OIDC_ALLOW_HTTP_DISCOVERY"},
		},
		{
			name:    "fail-closed analysis",
			cfg:     config.Config{AnalysisEnabled: true, AnalysisFailureMode: config.AnalysisFailClosed},
			sslMode: "require",
			want:    []string{"ANALYSIS_FAILURE_MODE=closed", "authentication is disabled", "client TLS is disabled", "masking is disabled", "certificate is NOT verified"},
		},
		{
			name:     "shunt node TLS and identity",
			cfg:      config.Config{Mode: config.ModeShunt, ShuntNodeURL: "postgres://s@shunt:5432/db?sslmode=prefer", ShuntAsServiceAccount: true},
			sslMode:  "verify-full",
			want:     []string{"shunt node sslmode=prefer", "SHUNT_RUN_AS_SERVICE_ACCOUNT=true"},
			dontWant: []string{"backend sslmode"},
		},
		{
			name:     "fail-closed setting ignored without analysis",
			cfg:      config.Config{AnalysisFailureMode: config.AnalysisFailClosed},
			sslMode:  "disable",
			want:     []string{"backend connection is unencrypted"},
			dontWant: []string{"ANALYSIS_FAILURE_MODE"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logs := captureSlog(t)
			logSecurityWarnings(&tt.cfg, tt.sslMode)
			out := logs.String()
			for _, w := range tt.want {
				if !strings.Contains(out, w) {
					t.Errorf("missing %q in:\n%s", w, out)
				}
			}
			for _, w := range tt.dontWant {
				if strings.Contains(out, w) {
					t.Errorf("unexpected %q in:\n%s", w, out)
				}
			}
		})
	}
}

func TestInitCache_ValkeyStoreOptions(t *testing.T) {
	mr := miniredis.RunT(t)
	logs := captureSlog(t)
	cfg := &config.Config{
		ValkeyURL:           "redis://" + mr.Addr(),
		ValkeyKeyPrefix:     "tenant-a:",
		ValkeyHMACKey:       []byte("0123456789abcdef0123456789abcdef"),
		ValkeyMaxValueBytes: 4096,
	}
	approvals, meta, inference, store := initCache(context.Background(), cfg)
	t.Cleanup(func() { _ = approvals.Close() })

	if store == nil {
		t.Fatal("no shared Valkey store returned")
	}
	if store.Prefix() != "tenant-a:" || !store.Signed() || store.MaxValueBytes() != 4096 {
		t.Fatalf("store options not applied: prefix=%q signed=%v max=%d", store.Prefix(), store.Signed(), store.MaxValueBytes())
	}
	if _, ok := approvals.(*cache.ValkeyApprovalCache); !ok {
		t.Fatalf("approval cache is %T, want Valkey", approvals)
	}
	if _, ok := meta.(*masking.ValkeyMetadataCache); !ok {
		t.Fatalf("metadata cache is %T, want Valkey", meta)
	}
	if _, ok := inference.(*masking.ValkeyInferenceCache); !ok {
		t.Fatalf("inference cache is %T, want Valkey", inference)
	}
	if strings.Contains(logs.String(), "VALKEY_HMAC_KEY is not set") {
		t.Error("warned about a missing HMAC key that is set")
	}

	// Writes land under the configured prefix.
	ctx := context.Background()
	if err := approvals.Set(ctx, "k", &cache.ApprovedQuery{Fingerprint: "f", Status: cache.StatusApproved}, time.Minute); err != nil {
		t.Fatal(err)
	}
	keys := mr.Keys()
	if len(keys) == 0 {
		t.Fatal("nothing written to Valkey")
	}
	for _, k := range keys {
		if !strings.HasPrefix(k, "tenant-a:") {
			t.Errorf("key %q outside the configured prefix", k)
		}
	}
	if got, err := approvals.Get(ctx, "k"); err != nil || got == nil || got.Status != cache.StatusApproved {
		t.Fatalf("signed round trip failed: %+v, %v", got, err)
	}
}

// Previous HMAC keys from config reach the shared store: a value signed
// with the previous key is read, and new values are signed with the current
// key only.
func TestInitCache_ValkeyHMACPreviousKeys(t *testing.T) {
	mr := miniredis.RunT(t)
	cur := []byte("0123456789abcdef0123456789abcdef")
	old := []byte("ffffffffffffffffffffffffffffffff")
	ctx := context.Background()

	// A proxy still on the old key writes an approval.
	before, _, _, _ := initCache(ctx, &config.Config{ValkeyURL: "redis://" + mr.Addr(), ValkeyKeyPrefix: "t:", ValkeyHMACKey: old})
	if err := before.Set(ctx, "k", &cache.ApprovedQuery{Fingerprint: "f", Status: cache.StatusApproved}, time.Minute); err != nil {
		t.Fatal(err)
	}
	_ = before.Close()

	approvals, _, _, store := initCache(ctx, &config.Config{
		ValkeyURL:              "redis://" + mr.Addr(),
		ValkeyKeyPrefix:        "t:",
		ValkeyHMACKey:          cur,
		ValkeyHMACPreviousKeys: [][]byte{old},
	})
	t.Cleanup(func() { _ = approvals.Close() })
	if store.PreviousKeyCount() != 1 {
		t.Fatalf("PreviousKeyCount() = %d, want 1", store.PreviousKeyCount())
	}
	if got, err := approvals.Get(ctx, "k"); err != nil || got == nil || got.Status != cache.StatusApproved {
		t.Fatalf("value signed with the previous key not read: %+v, %v", got, err)
	}

	// A proxy that has dropped the old key treats it as a miss, not an error.
	after, _, _, _ := initCache(ctx, &config.Config{ValkeyURL: "redis://" + mr.Addr(), ValkeyKeyPrefix: "t:", ValkeyHMACKey: cur})
	t.Cleanup(func() { _ = after.Close() })
	if got, err := after.Get(ctx, "k"); err != nil || got != nil {
		t.Fatalf("retired-key value: got %+v, err %v; want a miss", got, err)
	}
}

func TestInitCache_UnsignedValkeyWarns(t *testing.T) {
	mr := miniredis.RunT(t)
	logs := captureSlog(t)
	approvals, _, _, store := initCache(context.Background(), &config.Config{ValkeyURL: "redis://" + mr.Addr()})
	t.Cleanup(func() { _ = approvals.Close() })
	if store == nil || store.Signed() {
		t.Fatalf("store = %v, want an unsigned store", store)
	}
	if !strings.Contains(logs.String(), "VALKEY_HMAC_KEY is not set") {
		t.Errorf("no warning for unsigned Valkey values:\n%s", logs.String())
	}
}

func TestInitCache_FallsBackToMemory(t *testing.T) {
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close() // nothing listens: the connection is refused

	logs := captureSlog(t)
	approvals, meta, inference, store := initCache(context.Background(), &config.Config{ValkeyURL: "redis://:secretpw@" + addr})
	t.Cleanup(func() { _ = approvals.Close() })
	if store != nil {
		t.Fatal("a failed Valkey connection must not return a store")
	}
	if _, ok := approvals.(*cache.MemoryApprovalCache); !ok {
		t.Errorf("approval cache is %T, want memory", approvals)
	}
	if _, ok := meta.(*masking.MemoryMetadataCache); !ok {
		t.Errorf("metadata cache is %T, want memory", meta)
	}
	if _, ok := inference.(*masking.MemoryInferenceCache); !ok {
		t.Errorf("inference cache is %T, want memory", inference)
	}
	out := logs.String()
	if !strings.Contains(out, "falling back to in-memory cache") {
		t.Errorf("fallback not logged:\n%s", out)
	}
	if strings.Contains(out, "secretpw") {
		t.Errorf("Valkey password logged:\n%s", out)
	}
}

// MASKING_UNSAFE_MODE must reach the masking service: in refuse mode a query
// masking cannot verify is refused, in allow mode it is forwarded.
func TestInitMasking_UnsafeMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "masking.yaml")
	if err := os.WriteFile(path, []byte("tables: []\nsettings:\n  unknown_table_behavior: passthrough\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const unparsable = "SELEC name FROM customers"
	base := config.Config{MaskingEnabled: true, MaskingConfigPath: path, BackendURL: "postgres://u:p@h:5432/app"}

	refuseCfg := base
	refuseCfg.MaskingUnsafeMode = masking.UnsafeModeRefuse
	svc := initMasking(context.Background(), &refuseCfg, nil, masking.NewMemoryMetadataCache(), masking.NewMemoryInferenceCache())
	if svc == nil {
		t.Fatal("masking service not created")
	}
	if _, err := svc.RewriteQuery(context.Background(), unparsable); !errors.Is(err, masking.ErrUnverifiedQuery) {
		t.Fatalf("refuse mode: err = %v, want ErrUnverifiedQuery", err)
	}

	allowCfg := base
	allowCfg.MaskingUnsafeMode = masking.UnsafeModeAllow
	svc = initMasking(context.Background(), &allowCfg, nil, nil, nil)
	if out, err := svc.RewriteQuery(context.Background(), unparsable); err != nil || out != unparsable {
		t.Fatalf("allow mode: out=%q err=%v", out, err)
	}

	if initMasking(context.Background(), &config.Config{}, nil, nil, nil) != nil {
		t.Fatal("masking disabled must give no service")
	}
}

// oidcServer serves an OIDC discovery document and a JWKS with one RSA key.
func oidcServer(t *testing.T) *httptest.Server {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwks, _ := json.Marshal(map[string]any{"keys": []map[string]string{{
		"kty": "RSA", "kid": "k1", "use": "sig", "alg": "RS256",
		"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
	}}})
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{"issuer": srv.URL, "jwks_uri": srv.URL + "/certs"})
		case "/certs":
			_, _ = w.Write(jwks)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestInitAuth(t *testing.T) {
	if initAuth(context.Background(), &config.Config{}) != nil {
		t.Fatal("auth disabled must give no authenticator")
	}
	srv := oidcServer(t)
	logs := captureSlog(t)
	a := initAuth(context.Background(), &config.Config{
		AuthEnabled:            true,
		OIDCDiscoveryURL:       srv.URL + "/.well-known/openid-configuration",
		OIDCAllowHTTPDiscovery: true,
		OIDCAudiences:          []string{"pgproxy"},
		OIDCRoleClaim:          "groups",
		OIDCAllowedPGRoles:     []string{"pg_analyst"},
	})
	if a == nil {
		t.Fatal("no authenticator")
	}
	if _, err := a.ValidateToken(context.Background(), "not-a-jwt"); err == nil {
		t.Fatal("a malformed token must be rejected")
	}
	out := logs.String()
	if !strings.Contains(out, "JWT authentication enabled") || !strings.Contains(out, "role_claim=groups") {
		t.Errorf("startup log lacks the role settings:\n%s", out)
	}
}

func writeCABundle(t *testing.T, pki testPKI) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pki.caDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestInitBackendTLS_CABundle(t *testing.T) {
	pki := newTestPKI(t)
	cfg := &config.Config{
		BackendCAPath: writeCABundle(t, pki),
		BackendURL:    "postgres://u:p@db.internal:5432/app?sslmode=verify-full",
		ShuntNodeURL:  "postgres://u:p@shunt.internal:5432/app?sslmode=verify-ca",
	}
	backend, shunt := initBackendTLS(cfg, "verify-full", "verify-ca")
	if backend == nil || backend.ServerName != "db.internal" || backend.RootCAs == nil {
		t.Fatalf("backend TLS config = %+v", backend)
	}
	if err := handshake(t, backend, pki.serverCert); err != nil {
		t.Fatalf("backend verify-full against the bundle: %v", err)
	}
	if shunt == nil {
		t.Fatal("no shunt TLS config")
	}
	if err := handshake(t, shunt, pki.serverCert); err != nil {
		t.Fatalf("shunt verify-ca against the bundle: %v", err)
	}
	// A certificate from another CA is refused by both.
	other := newTestPKI(t)
	if handshake(t, backend, other.serverCert) == nil || handshake(t, shunt, other.serverCert) == nil {
		t.Fatal("a certificate from an unknown CA was accepted")
	}

	if _, shunt := initBackendTLS(&config.Config{BackendURL: cfg.BackendURL}, "verify-full", ""); shunt != nil {
		t.Fatal("no SHUNT_NODE_URL must give no shunt TLS config")
	}
}

func TestVerifyCAConfig_RefusesMissingOrUnknownCertificate(t *testing.T) {
	pki := newTestPKI(t)
	cfg := verifyCAConfig(pki.pool)
	if err := cfg.VerifyConnection(tls.ConnectionState{}); err == nil {
		t.Fatal("a backend presenting no certificate must be refused")
	}
	other := newTestPKI(t)
	if err := handshake(t, cfg, other.serverCert); err == nil || !strings.Contains(err.Error(), "verification failed") {
		t.Fatalf("err = %v, want a verification failure", err)
	}
}
