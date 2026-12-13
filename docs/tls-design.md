# TLS Design for pgproxy

## Overview

This document describes how pgproxy uses TLS on each of its connections. It
covers client connections from on-prem into the VPC, and connections from the
proxy to its backends. For setup steps see [tls-setup.md](tls-setup.md).

## Architecture

```
┌─────────┐    TLS     ┌─────┐  TCP (TLS   ┌─────────┐    TLS      ┌──────────┐
│ DBeaver │ ─────────► │ NLB │  passes ──► │ pgproxy │ ──────────► │ Redshift │
│ on-prem │            │(L4) │  through)   │  (K8s)  │ verify-full │ / RDS    │
└─────────┘            └─────┘             └─────────┘             └──────────┘
                                                │
                                           TLS to Keycloak (JWKS)
```

### Why the proxy terminates TLS

- An NLB works at Layer 4 (TCP) and passes the TLS bytes through unchanged.
- An ALB (Layer 7) can't be used because the PostgreSQL wire protocol is not HTTP.
- Traffic crosses an untrusted network (on-prem to VPC), so it must be encrypted.
- In JWT mode the access token is sent as the password, and a bearer token
  must never cross the network in cleartext.

### Client addresses behind an NLB

With an NLB using `target_type=ip`, every connection appears to come from the
NLB. To fix this, enable PROXY protocol v2 on the target group and set
`PROXY_PROTOCOL_TRUSTED_CIDRS` to the NLB subnets. The proxy then uses the real
client address for per-IP rate limiting (`MAX_CONNS_PER_IP_PER_MIN`), logs and
the reporter.

- Peers in those CIDRs must send the header.
- A PROXY header from any other peer is not read.

## TLS connections

| Connection | Behaviour | Settings |
|------------|-----------|----------|
| Client → Proxy | TLS terminated at the proxy, TLS 1.2 minimum | `TLS_ENABLED`, `TLS_CERT_PATH`, `TLS_KEY_PATH`, `REQUIRE_CLIENT_TLS` |
| Proxy → Backend / shunt / reporter | libpq `sslmode` semantics from each URL | `sslmode=` in `PG_BACKEND_URL`, `SHUNT_NODE_URL`, `REPORTER_DB_URL`; `PG_BACKEND_CA_PATH`; `REQUIRE_BACKEND_TLS` |
| Proxy → Keycloak | https only, custom CA allowed | `OIDC_CERT_PATH` |

## Client side: PostgreSQL SSL handshake

```
Client                              Proxy
  │─── SSLRequest (80877103) ─────────►│
  │◄────────── 'S' (accept) ───────────│   TLS_ENABLED=true
  │◄═══════ TLS Handshake ════════════►│
  │─── StartupMessage (encrypted) ────►│
```

Implemented in `handleSSLNegotiation` (`internal/proxy/proxy.go`). The client
certificate is loaded at startup (`cmd/pgproxy/main.go`).

| `TLS_ENABLED` | `REQUIRE_CLIENT_TLS` | Result |
|---------------|----------------------|--------|
| `false` | (must be false) | SSLRequest answered `'N'`; plaintext only |
| `true` | `false` | Client chooses; TLS when it sends SSLRequest |
| `true` | `true` | Connections without an SSLRequest are rejected and logged |

`OIDC_AUTH=true` requires `TLS_ENABLED=true`, and a JWT is never requested over
a plaintext connection. The exception is `ALLOW_JWT_WITHOUT_TLS=true`, for
when something in front of the proxy terminates TLS.

The proxy terminates TLS, so it cannot pass channel binding through. It
removes `SCRAM-SHA-256-PLUS` from the backend's offer, and clients use
plain `SCRAM-SHA-256`.

## Backend side

The proxy follows libpq semantics (`cmd/pgproxy/backend_tls.go`):

| `sslmode` | Encrypted | Certificate verified | Startup log |
|-----------|-----------|----------------------|-------------|
| `disable` / unset | No | — | WARN: unencrypted |
| `allow`, `prefer`, `require` | Yes | No (chain only if `PG_BACKEND_CA_PATH` is set) | WARN for `require`: NOT verified |
| `verify-ca` | Yes | Chain | — |
| `verify-full` | Yes | Chain and hostname | — |

- **Use `sslmode=verify-full`.** Set `PG_BACKEND_CA_PATH` to a PEM bundle
  (for example the AWS RDS CA bundle) when the backend's CA is not in the
  system roots. When it is unset, the system roots are used.
- `REQUIRE_BACKEND_TLS` (on by default since 1.8.0) makes startup fail unless
  every backend URL (`PG_BACKEND_URL`, `SHUNT_NODE_URL`, and `REPORTER_DB_URL`
  if different) uses `verify-ca` or `verify-full`. Set it to `false` only for
  local databases without TLS.
- IAM tokens (RDS, Redshift) are bearer credentials, so with IAM auth the
  proxy upgrades `sslmode` to `verify-full` unless it is already `verify-ca`
  or `verify-full`.
- In JWT mode the service-account password is not sent in cleartext over a
  non-TLS backend link, unless `ALLOW_INSECURE_BACKEND_PASSWORD=true`.

## Kubernetes deployment

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: pgproxy-tls
type: kubernetes.io/tls
data:
  tls.crt: <base64-encoded-cert>
  tls.key: <base64-encoded-key>
---
spec:
  containers:
  - name: pgproxy
    env:
    - name: TLS_ENABLED
      value: "true"
    - name: TLS_CERT_PATH
      value: /etc/pgproxy/tls/tls.crt
    - name: TLS_KEY_PATH
      value: /etc/pgproxy/tls/tls.key
    volumeMounts:
    - name: tls-certs
      mountPath: /etc/pgproxy/tls
      readOnly: true
  volumes:
  - name: tls-certs
    secret:
      secretName: pgproxy-tls
```

## Certificate management

- **Provider**: Certigo; delivered as a Kubernetes Secret managed by the platform.
- **Rotation**: the certificate is read once at startup, so restart the pods
  after the secret changes. There is no hot reload.
- **mTLS**: not supported (client certificates are not requested).

## Client configuration

Clients must verify the proxy's certificate: use `sslmode=verify-full`.
`sslmode=require` encrypts but does not check the certificate. A
man-in-the-middle could then read the password or JWT.

```bash
psql "host=pgproxy.yourdomain.com port=5432 dbname=mydb sslmode=verify-full sslrootcert=/path/to/ca.crt"
```

```
jdbc:postgresql://pgproxy.yourdomain.com:5432/mydb?sslmode=verify-full&sslrootcert=/path/to/ca.crt
```

In DBeaver, set SSL mode to `verify-full` and point the root certificate at the
CA bundle.

## Testing checklist

1. `TLS_ENABLED=false`: plaintext connections work; SSLRequest gets `'N'`.
2. `TLS_ENABLED=true`: `sslmode=verify-full` succeeds.
3. Wrong hostname: a `verify-full` client refuses the certificate. A `require`
   client would accept it, which is why `require` is not recommended.
4. `REQUIRE_CLIENT_TLS=true`: `sslmode=disable` is rejected.
5. JWT over TLS authenticates. JWT over plaintext is refused.

## Security considerations

- The private key file must have restricted permissions (0600).
- The certificate must match the DNS name clients use.
- Monitor certificate expiry.

## Out of scope

- mTLS (client certificates)
- Certificate generation (handled by Certigo/platform)
- Hot reload of certificates

## References

- [PostgreSQL SSL Support](https://www.postgresql.org/docs/current/libpq-ssl.html)
- [Go crypto/tls package](https://pkg.go.dev/crypto/tls)
- PostgreSQL wire protocol SSL request code: `80877103`
