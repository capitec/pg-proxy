package tds

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"time"
)

// alpnTDS8 is the ALPN protocol id for TDS 8.0 strict encryption.
// Strict-mode clients (SSMS 20+, SqlClient 5+, ODBC 18+, go-mssqldb
// encrypt=strict) require it during the TLS handshake.
const alpnTDS8 = "tds/8.0"

// NewTLSConfig prepares a server TLS config for TDS 8.0 strict
// termination from a certificate.
func NewTLSConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{alpnTDS8},
		MinVersion:   tls.VersionTLS12,
	}
}

// SelfSignedTLSConfig generates an in-memory self-signed certificate
// for development loops (clients connect with trustservercertificate).
// Production supplies a real certificate via TDS_TLS_CERT_PATH.
func SelfSignedTLSConfig(hosts ...string) (*tls.Config, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "pgproxy-tds-guardian"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	return NewTLSConfig(cert), nil
}

// peekedConn replays bytes already buffered by a bufio.Reader before
// reading from the underlying connection.
type peekedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *peekedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// maybeTerminateTLS inspects the first byte of a fresh client
// connection. A TLS ClientHello (0x16) means a TDS 8.0 strict client:
// terminate TLS here and speak plain TDS inside. A TDS packet type
// (e.g. 0x12 Prelogin) means a legacy 7.x client: return the
// connection unwrapped for the passthrough path.
func maybeTerminateTLS(conn net.Conn, cfg *tls.Config) (net.Conn, bool, error) {
	br := bufio.NewReader(conn)
	first, err := br.Peek(1)
	if err != nil {
		return nil, false, err
	}
	pc := &peekedConn{Conn: conn, r: br}
	if first[0] != 0x16 {
		return pc, false, nil
	}
	if cfg == nil {
		return pc, true, errNoTLSConfig
	}
	tconn := tls.Server(pc, cfg)
	if err := tconn.Handshake(); err != nil {
		return nil, true, err
	}
	return tconn, true, nil
}

var errNoTLSConfig = &tlsConfigError{}

type tlsConfigError struct{}

func (*tlsConfigError) Error() string {
	return "tds: client attempted TLS (strict mode) but no server certificate is configured; set TDS_TLS_CERT_PATH/TDS_TLS_KEY_PATH or TDS_TLS_SELF_SIGNED=true"
}
