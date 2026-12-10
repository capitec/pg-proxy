package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"
)

type testPKI struct {
	pool       *x509.CertPool
	caDER      []byte
	serverCert tls.Certificate
}

// newTestPKI creates a CA and a server certificate for "db.internal"
// signed by it.
func newTestPKI(t *testing.T) testPKI {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "db.internal"},
		DNSNames:     []string{"db.internal"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}

	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return testPKI{
		pool:       pool,
		caDER:      caDER,
		serverCert: tls.Certificate{Certificate: [][]byte{srvDER}, PrivateKey: srvKey},
	}
}

// handshake runs a TLS handshake between clientCfg and a server presenting
// cert, over loopback TCP (buffered, so a rejected handshake cannot deadlock
// the way it can on a synchronous net.Pipe).
func handshake(t *testing.T, clientCfg *tls.Config, cert tls.Certificate) error {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		s, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer func() { _ = s.Close() }()
		_ = s.SetDeadline(time.Now().Add(5 * time.Second))
		_ = tls.Server(s, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}).HandshakeContext(t.Context())
	}()

	c, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	return tls.Client(c, clientCfg).HandshakeContext(t.Context())
}

func TestBuildBackendTLSConfig_Modes(t *testing.T) {
	pki := newTestPKI(t)

	for _, mode := range []string{"", "disable"} {
		cfg, err := buildBackendTLSConfig(mode, "db.internal", pki.pool)
		if err != nil || cfg != nil {
			t.Errorf("sslmode=%q: got cfg=%v err=%v, want nil/nil", mode, cfg, err)
		}
	}

	if _, err := buildBackendTLSConfig("verify-everything", "db.internal", nil); err == nil {
		t.Error("unknown sslmode should be an error")
	}
	if _, err := buildBackendTLSConfig("verify-full", "", pki.pool); err == nil {
		t.Error("verify-full without a host should be an error")
	}

	cfg, err := buildBackendTLSConfig("verify-full", "db.internal", pki.pool)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ServerName != "db.internal" || cfg.InsecureSkipVerify || cfg.RootCAs != pki.pool {
		t.Errorf("verify-full config wrong: ServerName=%q skip=%v", cfg.ServerName, cfg.InsecureSkipVerify)
	}
}

func TestBuildBackendTLSConfig_Handshakes(t *testing.T) {
	pki := newTestPKI(t)
	other := newTestPKI(t) // unrelated CA

	tests := []struct {
		name   string
		mode   string
		host   string
		roots  *x509.CertPool
		wantOK bool
	}{
		{"verify-full, matching host", "verify-full", "db.internal", pki.pool, true},
		{"verify-full, wrong host", "verify-full", "other.internal", pki.pool, false},
		{"verify-full, untrusted CA", "verify-full", "db.internal", other.pool, false},
		{"verify-ca, wrong host still ok", "verify-ca", "other.internal", pki.pool, true},
		{"verify-ca, untrusted CA", "verify-ca", "db.internal", other.pool, false},
		{"verify-ca, system roots reject private CA", "verify-ca", "db.internal", nil, false},
		{"require without CA bundle encrypts only", "require", "anything", nil, true},
		{"require with CA bundle verifies chain", "require", "anything", other.pool, false},
		{"prefer with CA bundle, trusted", "prefer", "anything", pki.pool, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := buildBackendTLSConfig(tt.mode, tt.host, tt.roots)
			if err != nil {
				t.Fatal(err)
			}
			err = handshake(t, cfg, pki.serverCert)
			if (err == nil) != tt.wantOK {
				t.Fatalf("handshake err = %v, wantOK %v", err, tt.wantOK)
			}
		})
	}
}

func TestBackendHost(t *testing.T) {
	tests := map[string]string{
		"postgres://u:p@db.internal:5432/app?sslmode=verify-full": "db.internal",
		"postgres://u:p@db.internal/app":                          "db.internal",
		"postgres://u:p@[::1]:5432/app":                           "::1",
		"postgres://10.0.0.5:5432/app":                            "10.0.0.5",
		"":                                                        "",
	}
	for in, want := range tests {
		if got := backendHost(in); got != want {
			t.Errorf("backendHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseSSLMode(t *testing.T) {
	tests := []struct {
		url     string
		want    string
		wantErr bool
	}{
		{"", "disable", false},
		{"postgres://u:p@h/db", "disable", false},
		{"postgres://u:p@h/db?sslmode=verify-full", "verify-full", false},
		{"postgres://u:p@h/db?application_name=sslmode=verify-full", "disable", false},
		{"postgres://u:p@h/db?application_name=x&sslmode=require", "require", false},
		{"postgres://u:p@h/db?sslmode=disable&sslmode=verify-full", "", true},
	}
	for _, tt := range tests {
		got, err := parseSSLMode(tt.url)
		if (err != nil) != tt.wantErr || got != tt.want {
			t.Errorf("parseSSLMode(%q) = %q, %v; want %q, wantErr %v", tt.url, got, err, tt.want, tt.wantErr)
		}
	}
}
