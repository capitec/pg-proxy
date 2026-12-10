package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
)

// buildBackendTLSConfig returns the TLS configuration for a backend
// connection with the given sslmode, following libpq semantics:
//
//   - disable (or empty): nil, no TLS.
//   - allow, prefer, require: encrypt without verification, unless a CA
//     bundle (rootCAs) is supplied, in which case the chain is verified as in
//     verify-ca (libpq does the same when a root certificate is present).
//   - verify-ca: verify the certificate chain against rootCAs (system roots
//     when nil) but not the hostname.
//   - verify-full: verify the chain and that the certificate matches host.
//
// Go refuses a handshake with neither ServerName nor InsecureSkipVerify set,
// so verify-full needs host; verify-ca uses InsecureSkipVerify with a manual
// chain check in VerifyConnection, as crypto/tls documents.
func buildBackendTLSConfig(sslMode, host string, rootCAs *x509.CertPool) (*tls.Config, error) {
	switch sslMode {
	case "", "disable":
		return nil, nil
	case "allow", "prefer", "require":
		if rootCAs != nil {
			return verifyCAConfig(rootCAs), nil
		}
		return &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true, //nolint:gosec // libpq sslmode=require semantics: encrypt only
		}, nil
	case "verify-ca":
		return verifyCAConfig(rootCAs), nil
	case "verify-full":
		if host == "" {
			return nil, errors.New("sslmode=verify-full requires a host name in the connection URL")
		}
		return &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    rootCAs,
			ServerName: host,
		}, nil
	default:
		return nil, fmt.Errorf("unsupported sslmode %q (use disable, allow, prefer, require, verify-ca or verify-full)", sslMode)
	}
}

// verifyCAConfig verifies the peer's certificate chain against rootCAs
// (system roots when nil) without checking the hostname.
func verifyCAConfig(rootCAs *x509.CertPool) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		// Hostname verification is skipped on purpose; the chain is checked
		// in VerifyConnection below.
		InsecureSkipVerify: true, //nolint:gosec // chain verified in VerifyConnection (sslmode=verify-ca)
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("backend presented no certificate")
			}
			opts := x509.VerifyOptions{
				Roots:         rootCAs,
				Intermediates: x509.NewCertPool(),
			}
			for _, cert := range cs.PeerCertificates[1:] {
				opts.Intermediates.AddCert(cert)
			}
			if _, err := cs.PeerCertificates[0].Verify(opts); err != nil {
				return fmt.Errorf("backend certificate verification failed: %w", err)
			}
			return nil
		},
	}
}

// backendHost returns the host part of a postgres:// URL, without port or
// IPv6 brackets.
func backendHost(pgURL string) string {
	addr := parseBackendAddr(pgURL)
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return addr
}
