package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

// verify-ca accepts a server that sends its leaf with an intermediate CA
// when only the root is trusted: the intermediates it presents are used.
func TestVerifyCAConfig_UsesPresentedIntermediates(t *testing.T) {
	newKey := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	issue := func(tmpl, parent *x509.Certificate, pub *ecdsa.PublicKey, signer *ecdsa.PrivateKey) (*x509.Certificate, []byte) {
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := x509.ParseCertificate(der)
		return c, der
	}
	ca := func(serial int64, name string) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		}
	}
	rootKey, interKey, leafKey := newKey(), newKey(), newKey()
	root, _ := issue(ca(1, "root"), ca(1, "root"), &rootKey.PublicKey, rootKey)
	inter, interDER := issue(ca(2, "intermediate"), root, &interKey.PublicKey, rootKey)
	_, leafDER := issue(&x509.Certificate{
		SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "db.internal"},
		DNSNames:  []string{"db.internal"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, inter, &leafKey.PublicKey, interKey)

	pool := x509.NewCertPool()
	pool.AddCert(root)
	withChain := tls.Certificate{Certificate: [][]byte{leafDER, interDER}, PrivateKey: leafKey}
	if err := handshake(t, verifyCAConfig(pool), withChain); err != nil {
		t.Fatalf("leaf + intermediate against the root: %v", err)
	}
	leafOnly := tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}
	if err := handshake(t, verifyCAConfig(pool), leafOnly); err == nil {
		t.Fatal("a leaf without its intermediate must not verify against the root alone")
	}
}
