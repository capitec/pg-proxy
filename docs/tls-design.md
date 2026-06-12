# TLS Design for pgproxy

## Overview

This document outlines the TLS implementation plan for pgproxy to secure client connections from on-prem to the VPC.

## Architecture

```
┌─────────┐    TLS     ┌─────┐   TCP    ┌─────────┐   TCP/TLS   ┌──────────┐
│ DBeaver │ ─────────► │ NLB │ ───────► │ pgproxy │ ──────────► │ Redshift │
│ on-prem │            │(L4) │          │  (K8s)  │             │  (VPC)   │
└─────────┘            └─────┘          └─────────┘             └──────────┘
                                             │
                                        TLS to Keycloak
```

### Why Proxy Must Terminate TLS

- NLB operates at Layer 4 (TCP) - it passes packets through without TLS termination
- ALB (Layer 7) can't be used because PostgreSQL wire protocol is not HTTP
- Traffic crosses untrusted network (on-prem → VPC), encryption is required

## TLS Connections

| Connection | Current State | Target State |
|------------|---------------|--------------|
| Client → Proxy | Denied (`'N'` response) | TLS terminated at proxy |
| Proxy → Backend | `sslmode=disable` | Keep as-is (same VPC) |
| Proxy → Keycloak | TLS with custom CA | No change |

## PostgreSQL SSL Handshake

```
Client                              Proxy
  │                                    │
  │─── SSLRequest (80877103) ─────────►│
  │                                    │
  │◄────────── 'S' (accept) ───────────│
  │                                    │
  │◄═══════ TLS Handshake ════════════►│
  │                                    │
  │─── StartupMessage (encrypted) ────►│
  │                                    │
```

Currently the proxy responds with `'N'` to deny SSL. We will change this to `'S'` and upgrade the connection.

## Implementation Plan

### Configuration

New environment variables:

```bash
# Enable TLS for client connections
TLS_ENABLED=true

# Certificate and key paths (mounted from K8s secret)
TLS_CERT_PATH=/etc/pgproxy/tls/tls.crt
TLS_KEY_PATH=/etc/pgproxy/tls/tls.key
```

### Code Changes

1. **config/config.go** - Add TLS config fields
2. **proxy/proxy.go** - Modify SSL request handling:
   - If `TLS_ENABLED=true` and client sends SSLRequest → accept and upgrade
   - If `TLS_ENABLED=false` → deny as before (backward compatible)

### Pseudocode

```go
// In proxyStartupPhase or authenticateClient:
if protocolVersion == sslRequestCode {
    if p.tlsConfig != nil {
        // Accept SSL
        clientConn.Write([]byte{'S'})

        // Upgrade to TLS
        tlsConn := tls.Server(clientConn, p.tlsConfig)
        if err := tlsConn.Handshake(); err != nil {
            return fmt.Errorf("TLS handshake failed: %w", err)
        }
        clientConn = tlsConn  // Replace connection
    } else {
        // Deny SSL (current behavior)
        clientConn.Write([]byte{'N'})
    }

    // Read actual startup message
    ...
}
```

## Kubernetes Deployment

### Secret Structure

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: pgproxy-tls
type: kubernetes.io/tls
data:
  tls.crt: <base64-encoded-cert>
  tls.key: <base64-encoded-key>
```

### Pod Volume Mount

```yaml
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

## Certificate Management

- **Provider**: Certigo
- **Delivery**: Kubernetes Secret (managed by platform)
- **Rotation**: Handled by platform
- **mTLS**: Not required

### Certificate Rotation

The platform handles rotation by updating the Kubernetes secret. Options for the proxy:

1. **Pod restart** - Simplest, platform restarts pods after secret update
2. **File watch** - Proxy watches cert files and reloads (more complex)

Recommendation: Start with pod restart, add hot-reload later if needed.

## Client Configuration

### DBeaver

Connection properties:
- SSL Mode: `require`
- SSL Factory: (default)

### psql

```bash
psql "host=pgproxy.yourdomain.com port=5432 dbname=mydb sslmode=require"
```

### JDBC

```
jdbc:postgresql://pgproxy.yourdomain.com:5432/mydb?sslmode=require
```

## Testing Plan

1. **Without TLS** - Verify backward compatibility when `TLS_ENABLED=false`
2. **With TLS** - Connect with `sslmode=require`, verify handshake succeeds
3. **Invalid cert** - Verify client rejects if cert doesn't match hostname
4. **JWT + TLS** - Verify authentication works over TLS connection

## Security Considerations

- Private key must have restricted permissions (0600)
- Certificate should match the DNS name clients use
- Consider certificate expiry monitoring/alerting

## Out of Scope

- mTLS (mutual TLS / client certificates)
- TLS to backend PostgreSQL (same VPC, trusted network)
- Certificate generation (handled by Certigo/platform)

## References

- [PostgreSQL SSL Support](https://www.postgresql.org/docs/current/libpq-ssl.html)
- [Go crypto/tls package](https://pkg.go.dev/crypto/tls)
- PostgreSQL wire protocol SSL request code: `80877103`
