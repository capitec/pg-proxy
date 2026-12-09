package cache

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"

	"pgproxy/internal/cache/vstore"
	"pgproxy/internal/config"
)

// selfSignedTLS returns a server TLS config with a fresh self-signed
// certificate for 127.0.0.1.
func selfSignedTLS(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "valkey-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
}

// Standalone rediss:// verifies the server certificate unless
// VALKEY_TLS_SKIP_VERIFY is set.
func TestNewValkeyApprovalCache_StandaloneTLS(t *testing.T) {
	mr, err := miniredis.RunTLS(selfSignedTLS(t))
	if err != nil {
		t.Fatal(err)
	}
	defer mr.Close()
	url := "rediss://" + mr.Addr()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if c, err := NewValkeyApprovalCache(ctx, ValkeyConfig{URL: url}); err == nil {
		_ = c.Close()
		t.Fatal("self-signed certificate accepted without VALKEY_TLS_SKIP_VERIFY")
	}

	c, err := NewValkeyApprovalCache(ctx, ValkeyConfig{URL: url, TLSSkipVerify: true})
	if err != nil {
		t.Fatalf("skip verify: %v", err)
	}
	defer func() { _ = c.Close() }()
	opts := c.client.(*redis.Client).Options()
	if opts.TLSConfig == nil || opts.TLSConfig.MinVersion != tls.VersionTLS12 || !opts.TLSConfig.InsecureSkipVerify {
		t.Errorf("TLS config = %+v", opts.TLSConfig)
	}
}

// An invalid URL in an IAM cluster list is refused without echoing it.
func TestCreateIAMAuthClient_InvalidClusterURL(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(dir, "config"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(dir, "credentials"))
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDTEST")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "secret")
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")

	_, err := createIAMAuthClient(context.Background(), ValkeyConfig{
		URL:         "rediss://h1.example:6379/,rediss://s3cret@bad host:6379",
		ClusterMode: true,
		IAMAuth:     true,
		IAMUsername: "iam-user",
		CacheName:   "my-cache",
		AWSConfig:   &config.Config{ValkeyAWSRegion: "eu-west-1"},
	})
	if err == nil || !strings.Contains(err.Error(), "invalid valkey cluster URL") {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(err.Error(), "s3cret") {
		t.Errorf("error echoes the URL: %v", err)
	}
}

func TestStoreResult_NilIsMiss(t *testing.T) {
	cmd := redis.NewStringCmd(context.Background())
	cmd.SetErr(redis.Nil)
	s := vstore.New(redis.NewClient(&redis.Options{Addr: "127.0.0.1:1"}), vstore.Options{})
	defer func() { _ = s.Client().Close() }()
	v, found, err := s.Result("k", cmd)
	if v != nil || found || err != nil {
		t.Errorf("Result(nil) = %v, %v, %v; want a plain miss", v, found, err)
	}
}
