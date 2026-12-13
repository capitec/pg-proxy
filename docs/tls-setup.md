# TLS/SSL Setup for PGProxy

PGProxy supports TLS/SSL encryption for both incoming client connections and outgoing backend connections. This guide explains how to enable and configure TLS.

## Overview

### Client-Side TLS (Incoming Connections)
When client TLS is enabled:
1. PostgreSQL clients send an SSL request during connection startup
2. PGProxy responds with 'S' (accept) or 'N' (deny)
3. If accepted, the connection is upgraded to TLS before authentication
4. All subsequent communication between client and proxy is encrypted

### Backend TLS (Outgoing Connections)
Backend TLS is configured via the connection string:
1. PGProxy sends an SSL request to the backend PostgreSQL server
2. Backend responds with 'S' (accept) or 'N' (deny)
3. If accepted, PGProxy upgrades the connection to TLS
4. All communication between proxy and backend is encrypted

## Configuration

### Client-Side TLS Configuration

Add these environment variables to your `.env` file:

```bash
# Enable TLS for client connections
TLS_ENABLED=true

# Path to TLS certificate (PEM format)
TLS_CERT_PATH=/path/to/server.crt

# Path to TLS private key (PEM format)
TLS_KEY_PATH=/path/to/server.key
```

### Backend TLS Configuration

Backend SSL is configured in the connection URL using the `sslmode` parameter:

```bash
# Backend PostgreSQL connection with verified TLS
PG_BACKEND_URL=postgres://user:pass@backend.example.com:5432/dbname?sslmode=verify-full

# Shunt node (if using shunt mode)
SHUNT_NODE_URL=postgres://user:pass@shunt.example.com:5432/dbname?sslmode=verify-full

# CA bundle for the backend certificate, if it is not in the system roots
# (for example the AWS RDS CA bundle)
PG_BACKEND_CA_PATH=/etc/pgproxy/rds-ca-bundle.pem

# Refuse to start unless every backend URL uses verify-ca or verify-full
# (the default since 1.8.0; false is only for local databases without TLS)
REQUIRE_BACKEND_TLS=true
```

#### SSL Modes

- **`disable`** (or unset): No SSL. Startup fails unless `REQUIRE_BACKEND_TLS=false`, which logs a warning that the backend connection is unencrypted.
- **`allow`, `prefer`, `require`**: Encrypt, but don't verify the server certificate unless `PG_BACKEND_CA_PATH` is set. Startup fails unless `REQUIRE_BACKEND_TLS=false`, which logs a warning that the certificate is NOT verified. With a CA bundle, write `verify-ca` instead.
- **`verify-ca`**: Encrypt and verify the certificate chain (against `PG_BACKEND_CA_PATH`, or the system roots when that is unset).
- **`verify-full`**: Encrypt, verify the chain, and verify that the hostname matches the certificate.

**Recommendation**: Use `verify-full`, with `PG_BACKEND_CA_PATH` when the CA is private. IAM auth (RDS, Redshift) upgrades `sslmode` to `verify-full` automatically.

## Generating Self-Signed Certificates (Development Only)

For development and testing, you can generate self-signed certificates:

```bash
# Generate a private key
openssl genrsa -out server.key 2048

# Generate a self-signed certificate (valid for 365 days)
openssl req -new -x509 -sha256 -key server.key -out server.crt -days 365

# When prompted, enter your server details:
# - Common Name (CN): Use your hostname or "localhost" for local testing
# - Leave other fields as default or fill as needed
```

## Using Production Certificates

For production, use certificates from a trusted Certificate Authority (CA):

### Option 1: Let's Encrypt (Free)

```bash
# Install certbot
sudo apt-get install certbot  # Ubuntu/Debian
# or
brew install certbot          # macOS

# Generate certificate (HTTP-01 challenge)
sudo certbot certonly --standalone -d your-domain.com

# Certificates will be in:
# /etc/letsencrypt/live/your-domain.com/fullchain.pem  (certificate)
# /etc/letsencrypt/live/your-domain.com/privkey.pem    (private key)

# Update .env:
TLS_CERT_PATH=/etc/letsencrypt/live/your-domain.com/fullchain.pem
TLS_KEY_PATH=/etc/letsencrypt/live/your-domain.com/privkey.pem
```

### Option 2: Commercial CA

Purchase a certificate from a commercial CA (DigiCert, Comodo, etc.) and follow their installation instructions.

## Client Configuration

### Using psql with TLS

```bash
# Verify the proxy's certificate (recommended)
psql "host=your-domain.com port=5432 user=myuser dbname=mydb sslmode=verify-full"

# Self-signed or private-CA certificate: trust that CA explicitly
psql "host=localhost port=5432 user=myuser dbname=mydb sslmode=verify-full sslrootcert=./server.crt"
```

`sslmode=require` encrypts but accepts any certificate. A man-in-the-middle
can then read the password, or the JWT in OIDC mode. Use `verify-full`.

### Connection String Format

```
postgresql://user:password@host:port/database?sslmode=verify-full&sslrootcert=/path/to/ca.crt

# SSL modes:
# - disable: No SSL (the proxy answers 'N' when TLS_ENABLED=false)
# - require: Encrypt but don't verify the certificate (not recommended)
# - verify-ca: Encrypt and verify the CA
# - verify-full: Encrypt and verify the CA and hostname (recommended)
```

## TLS Security Settings

PGProxy uses secure TLS defaults:

- **Minimum Version**: TLS 1.2
- **Cipher Suites**: TLS 1.2 limited to ECDHE + AES-GCM; TLS 1.3 suites are Go's defaults
- **Client certificates**: Not requested (no mTLS)
- **Require TLS**: `REQUIRE_CLIENT_TLS=true` rejects clients that don't send an SSL request
- **Certificate reload**: The certificate is read once at startup. Restart the proxy after renewing it

## Testing TLS Setup

### 1. Start the proxy with TLS enabled

```bash
# Set environment variables
export TLS_ENABLED=true
export TLS_CERT_PATH=./server.crt
export TLS_KEY_PATH=./server.key

# Start proxy
./pgproxy
```

### 2. Verify TLS negotiation

```bash
# Connect with psql, verifying the certificate
psql "host=localhost port=5432 user=testuser dbname=testdb sslmode=verify-full sslrootcert=./server.crt"

# In psql, show the client-to-proxy connection, including the SSL protocol and cipher
\conninfo
```

Don't use `SELECT ssl_is_used()` or `pg_stat_ssl` for this check. They run on
the backend, so they describe the proxy-to-backend connection, not the
client-to-proxy one. You can also run
`openssl s_client -starttls postgres -connect localhost:5432`.

### 3. Check logs

PGProxy logs TLS-related events:

```
INFO: TLS enabled for client connections
DEBUG: SSL request received from client
DEBUG: accepting SSL request, upgrading to TLS
INFO: TLS connection established
```

## Troubleshooting

### Connection fails with SSL error

**Problem**: Client cannot establish SSL connection

**Solutions**:
- Verify certificate and key paths are correct
- Check file permissions (certificates should be readable)
- Ensure certificate is valid and not expired
- Check the proxy has `TLS_ENABLED=true` (otherwise it answers 'N' to the SSL request)

### Certificate verification fails

**Problem**: `sslmode=verify-full` fails with certificate error

**Solutions**:
- Pass the issuing CA (or the self-signed certificate) with `sslrootcert=`
- Ensure the certificate's Subject Alternative Name (or CN) matches the hostname clients use
- Include any intermediate certificates in `TLS_CERT_PATH` (full chain)
- Check certificate is not expired: `openssl x509 -in server.crt -noout -dates`

Do not fall back to `sslmode=require`. It turns verification off, and a
password or JWT sent over that connection can be intercepted. Fix the CA or
the name instead.

### Permission denied reading certificate

**Problem**: `failed to load TLS certificate: permission denied`

**Solutions**:
```bash
# Make certificates readable by the proxy user
chmod 644 server.crt
chmod 600 server.key  # Keep private key secure

# Or run proxy as appropriate user
sudo chown pgproxy-user:pgproxy-group server.key server.crt
```

## Security Best Practices

1. **Use TLS in Production**: Always enable TLS for production deployments
2. **Protect Private Keys**: Keep private keys secure (chmod 600)
3. **Use Valid Certificates**: Avoid self-signed certificates in production
4. **Rotate Certificates**: Renew certificates before expiration
5. **Monitor Expiration**: Set up alerts for certificate expiration
6. **Use Strong Ciphers**: PGProxy defaults are secure (TLS 1.2+)
7. **Verify the Backend**: Use `sslmode=verify-full` in every backend URL (plus `PG_BACKEND_CA_PATH` if needed), and leave `REQUIRE_BACKEND_TLS` at its default (`true`)
8. **Behind an NLB**: Set `PROXY_PROTOCOL_TRUSTED_CIDRS` so rate limiting and audit logs see real client addresses

## Complete Example: End-to-End Encryption

Here's a complete configuration with TLS enabled for both client and backend connections:

```bash
# .env file

# Client-side TLS (incoming connections)
TLS_ENABLED=true
TLS_CERT_PATH=./certs/server.crt
TLS_KEY_PATH=./certs/server.key

# Backend TLS (outgoing connections)
PG_BACKEND_URL=postgres://dbuser:dbpass@production-db.example.com:5432/mydb?sslmode=verify-full

# Shunt node with TLS (if using shunt mode)
SHUNT_NODE_URL=postgres://dbuser:dbpass@shunt-db.example.com:5432/mydb?sslmode=verify-full

# Enforce backend TLS (the default since 1.8.0)
REQUIRE_BACKEND_TLS=true
```

This configuration provides:
- **Client → Proxy**: Encrypted with your certificate
- **Proxy → Backend**: Encrypted with backend's certificate
- **Verified on both legs**: Clients should connect with `sslmode=verify-full` too

## Architecture Notes

- **SSL Negotiation**: Handled before authentication phase for both client and backend
- **Connection Upgrade**: Plain TCP → TLS seamlessly
- **Independent TLS Settings**: Client and backend TLS are configured separately
- **Performance Impact**: The TLS handshake adds latency at connect time; per-query overhead is small
- **Compatibility**: Works with PostgreSQL clients and servers that support SSL. Channel binding (`SCRAM-SHA-256-PLUS`) is removed, because the proxy terminates TLS
- **Certificate Verification**: Backend SSL modes support different verification levels

## Startup Logging

When the proxy starts, you'll see SSL status in the logs:

```
INFO: starting proxy server
  listen_addr=:5432
  backend_addr=production-db.example.com:5432
  backend_sslmode=verify-full
  client_tls=enabled
  mode=blocking
```

## Further Reading

- [PostgreSQL SSL Documentation](https://www.postgresql.org/docs/current/ssl-tcp.html)
- [Let's Encrypt Documentation](https://letsencrypt.org/docs/)
- [OpenSSL Command Reference](https://www.openssl.org/docs/man1.1.1/man1/)
