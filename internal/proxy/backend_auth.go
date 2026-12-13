package proxy

import (
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net"
	"slices"
)

// answerBackendAuth answers an authentication request (body of an 'R'
// message, not AuthenticationOk) from the backend or shunt node (who) with
// the proxy's stored credentials. tlsCfg is the configuration conn was made
// with, to tell a verified TLS connection from an encrypted-only one.
//
// SCRAM-SHA-256 never reveals the password. A cleartext password is sent
// only over TLS (or with ALLOW_INSECURE_BACKEND_PASSWORD); an MD5 response,
// which can be cracked offline from a salt the requester chose, is sent over
// plaintext only with BACKEND_AUTH_STRICT=false, with a warning. With
// BACKEND_AUTH_STRICT (the default since 1.8.0) both need TLS whose
// certificate is verified, and MD5 needs ALLOW_MD5_AUTH, as in password mode.
func (p *Proxy) answerBackendAuth(conn net.Conn, tlsCfg *tls.Config, user, password string, body []byte, who string) error {
	if len(body) < 4 {
		return fmt.Errorf("malformed authentication message from %s", who)
	}
	switch authType := binary.BigEndian.Uint32(body[:4]); authType {
	case 3: // AuthenticationCleartextPassword
		if err := p.passwordTransportAllowed(conn, tlsCfg, "a cleartext password", who, true); err != nil {
			return err
		}
		if err := p.sendPasswordMessage(conn, password); err != nil {
			return fmt.Errorf("failed to send cleartext password to %s: %w", who, err)
		}
	case 5: // AuthenticationMD5Password
		if len(body) < 8 {
			return fmt.Errorf("%s sent a malformed MD5 authentication request", who)
		}
		if !p.allowMD5Auth {
			if p.backendAuthStrict {
				return fmt.Errorf("%s requested MD5 authentication; refusing (set ALLOW_MD5_AUTH=true, or move the account to SCRAM-SHA-256)", who)
			}
			p.warnOnce("md5:"+who, "SECURITY: "+who+" uses MD5 password authentication although ALLOW_MD5_AUTH is not set; move the account to SCRAM-SHA-256 (allowed only because BACKEND_AUTH_STRICT=false)")
		}
		if err := p.passwordTransportAllowed(conn, tlsCfg, "an MD5 password", who, false); err != nil {
			return err
		}
		if err := p.sendMD5PasswordMessage(conn, user, password, body[4:8]); err != nil {
			return fmt.Errorf("failed to send MD5 password to %s: %w", who, err)
		}
	case 10: // AuthenticationSASL
		if !slices.Contains(parseSASLMechanisms(body[4:]), "SCRAM-SHA-256") {
			return fmt.Errorf("%s doesn't support SCRAM-SHA-256", who)
		}
		if err := p.performSCRAMAuth(conn, user, password); err != nil {
			return fmt.Errorf("SCRAM-SHA-256 authentication with %s failed: %w", who, err)
		}
	default:
		return fmt.Errorf("%s requires unsupported authentication type %d", who, authType)
	}
	return nil
}

// passwordTransportAllowed decides whether a password (what) may be sent to
// who on conn. Over plaintext it is refused when plaintextRefused or in
// strict mode, else allowed with a warning; over TLS that does not verify
// the certificate it is refused in strict mode, else allowed with a warning.
func (p *Proxy) passwordTransportAllowed(conn net.Conn, tlsCfg *tls.Config, what, who string, plaintextRefused bool) error {
	if p.allowInsecureBackendPassword {
		return nil
	}
	if _, isTLS := conn.(*tls.Conn); !isTLS {
		if plaintextRefused || p.backendAuthStrict {
			return fmt.Errorf("%s requested %s over a non-TLS connection; refusing (enable %s TLS, or set ALLOW_INSECURE_BACKEND_PASSWORD=true)", who, what, who)
		}
		p.warnOnce("plain:"+who, "SECURITY: "+who+" requested "+what+" over a non-TLS connection; anyone on the path can read or crack it (allowed only because BACKEND_AUTH_STRICT=false)")
		return nil
	}
	if tlsVerified(tlsCfg) {
		return nil
	}
	if p.backendAuthStrict {
		return fmt.Errorf("%s requested %s over TLS whose certificate is not verified; refusing (use sslmode=verify-full or a CA bundle, or move the account to SCRAM-SHA-256)", who, what)
	}
	p.warnOnce("unverified:"+who, "SECURITY: "+who+" requested "+what+" over TLS whose certificate is not verified; whoever can intercept the connection gets it (use sslmode=verify-full or a CA bundle; allowed only because BACKEND_AUTH_STRICT=false)")
	return nil
}

// tlsVerified reports whether a connection made with cfg verifies the
// peer's certificate chain. A nil cfg is connectBackend's encrypt-only
// default.
func tlsVerified(cfg *tls.Config) bool {
	return cfg != nil && (!cfg.InsecureSkipVerify || cfg.VerifyConnection != nil)
}

// warnOnce logs msg the first time key is seen, so a per-connection
// condition is loud without flooding the log.
func (p *Proxy) warnOnce(key, msg string) {
	if _, seen := p.authWarnings.LoadOrStore(key, true); !seen {
		slog.Warn(msg)
	}
}
