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
# Backend PostgreSQL connection with SSL
PG_BACKEND_URL=postgres://user:pass@backend.example.com:5432/dbname?sslmode=require

# Shunt node with SSL (if using shunt mode)
SHUNT_NODE_URL=postgres://user:pass@shunt.example.com:5432/dbname?sslmode=require
```

#### SSL Modes

- **`disable`**: No SSL (default if sslmode not specified)
- **`require`**: Require SSL but don't verify server certificate
- **`verify-ca`**: Require SSL and verify server certificate is signed by a trusted CA
- **`verify-full`**: Require SSL and verify hostname matches certificate

**Production Recommendation**: Use `verify-full` for maximum security.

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
# Require SSL connection
psql "host=localhost port=5432 user=myuser dbname=mydb sslmode=require"

# Verify server certificate (recommended for production)
psql "host=your-domain.com port=5432 user=myuser dbname=mydb sslmode=verify-full"

# For self-signed certificates in development
psql "host=localhost port=5432 user=myuser dbname=mydb sslmode=require"
```

### Connection String Format

```
postgresql://user:password@host:port/database?sslmode=require

# SSL modes:
# - disable: No SSL (default if TLS_ENABLED=false)
# - require: Require SSL but don't verify certificate
# - verify-ca: Require SSL and verify CA
# - verify-full: Require SSL and verify hostname
```

## TLS Security Settings

PGProxy uses secure TLS defaults:

- **Minimum Version**: TLS 1.2
- **Cipher Suites**: Modern, secure ciphers only (ECDHE + AES-GCM)
- **Certificate Validation**: Server certificate is presented to clients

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
# Connect with psql requiring SSL
psql "host=localhost port=5432 user=testuser dbname=testdb sslmode=require"

# Check the connection encryption
SELECT ssl_is_used();  -- Should return true
```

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
- Try with `sslmode=require` instead of `verify-full`

### Certificate verification fails

**Problem**: `sslmode=verify-full` fails with certificate error

**Solutions**:
- For self-signed certs, use `sslmode=require` (skips verification)
- Ensure Common Name (CN) matches hostname
- Check certificate is not expired: `openssl x509 -in server.crt -noout -dates`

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
7. **Require SSL on Backend**: Set `sslmode=require` or higher in `PG_BACKEND_URL`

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

# Enforce backend TLS in production
REQUIRE_BACKEND_TLS=true
```

This configuration provides:
- **Client → Proxy**: Encrypted with your certificate
- **Proxy → Backend**: Encrypted with backend's certificate
- **Full chain encryption**: End-to-end security

## Architecture Notes

- **SSL Negotiation**: Handled before authentication phase for both client and backend
- **Connection Upgrade**: Plain TCP → TLS seamlessly
- **Independent TLS Settings**: Client and backend TLS are configured separately
- **Performance Impact**: Minimal overhead with modern hardware (~5-10%)
- **Compatibility**: Works with all PostgreSQL clients and servers that support SSL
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
