# valkey-token

A CLI utility to generate AWS IAM authentication tokens for Valkey/ElastiCache.

## Purpose

This tool generates IAM authentication tokens that can be used as passwords when connecting to AWS ElastiCache for Valkey with IAM authentication enabled. It's useful for:

- Testing IAM authentication configuration
- Debugging connection issues
- Manual connections to ElastiCache
- Verifying AWS credentials and role assumptions work correctly

## Building

```bash
go build -o valkey-token ./cmd/valkey-token/
```

## Usage

### Basic Usage

The tool reads configuration from environment variables (or `.env` file).
It loads the full proxy configuration (`config.LoadFromEnv`), so `PG_BACKEND_URL`
must be set and every other proxy setting in the environment is validated too;
an invalid unrelated setting stops the tool.

```bash
export PG_BACKEND_URL=postgres://user@db.example.com:5432/mydb?sslmode=verify-full  # required by config loading
export VALKEY_URL=redis://your-cache.cache.amazonaws.com:6379
export VALKEY_IAM_AUTH=true
export VALKEY_IAM_USERNAME=your-iam-username
export VALKEY_CACHE_NAME=your-cache-name
export VALKEY_AWS_REGION=us-east-1

./valkey-token
```

The token is printed to stdout:

```
your-cache-name/?Action=connect&User=your-iam-username&X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=...&X-Amz-Signature=...
```

### Debug Mode

Enable debug mode to see token details on stderr:

```bash
DEBUG=true ./valkey-token
```

Output:
```
your-cache-name/?Action=connect&...

=== Token Details ===
Host: your-cache.cache.amazonaws.com
Port: 6379
Username: your-iam-username
Cache Name: your-cache-name
Region: us-east-1
Token Length: 360 bytes
====================
```

### With Role Assumption

For cross-account access:

```bash
export VALKEY_ASSUME_ROLE_ARN=arn:aws:iam::123456789012:role/ValkeyAccessRole
export VALKEY_ASSUME_ROLE_EXTERNAL_ID=your-external-id
export VALKEY_ASSUME_ROLE_SESSION_NAME=valkey-token-test
export VALKEY_ASSUME_ROLE_DURATION=3600

./valkey-token
```

## Required Environment Variables

| Variable | Description | Example |
|----------|-------------|---------|
| `PG_BACKEND_URL` | Required by the shared proxy config loader, though the tool does not connect to it | `postgres://user@db:5432/mydb?sslmode=verify-full` |
| `VALKEY_URL` | Valkey connection URL | `redis://cache.amazonaws.com:6379` |
| `VALKEY_IAM_AUTH` | Must be `true` | `true` |
| `VALKEY_IAM_USERNAME` | IAM username for auth | `pgproxy-cache-user` |
| `VALKEY_CACHE_NAME` | ElastiCache cluster name | `my-cache-cluster` |


## Optional Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `VALKEY_AWS_REGION` | AWS region | `AWS_REGION`, then `eu-west-1` |
| `VALKEY_ASSUME_ROLE_ARN` | IAM role ARN to assume | (none) |
| `VALKEY_ASSUME_ROLE_EXTERNAL_ID` | External ID for role assumption | (none) |
| `VALKEY_ASSUME_ROLE_SESSION_NAME` | Session name for CloudTrail | `pgproxy-valkey-{hostname}-{pid}` |
| `VALKEY_ASSUME_ROLE_DURATION` | Session duration in seconds (900-43200) | `3600` |

## Using the Token

### With redis-cli

```bash
TOKEN=$(./valkey-token)
redis-cli -h your-cache.cache.amazonaws.com -p 6379 --user your-iam-username --pass "$TOKEN" --tls PING
```

### With Go redis client

```go
token, _ := exec.Command("./valkey-token").Output()

client := redis.NewClient(&redis.Options{
    Addr:     "your-cache.cache.amazonaws.com:6379",
    Username: "your-iam-username",
    Password: strings.TrimSpace(string(token)),
    TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12},
})
```

## Token Validity

IAM authentication tokens are valid for **15 minutes** (900 seconds). After expiration, generate a new token.

## AWS Credentials

The tool uses the standard AWS SDK credential chain:

1. Environment variables (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`)
2. Shared credentials file (`~/.aws/credentials`)
3. IAM role for EC2/ECS/Lambda
4. Other AWS credential sources

## Troubleshooting

### "failed to load AWS config"
- Verify AWS credentials are configured
- Check `AWS_PROFILE` if using named profiles
- Ensure IAM permissions include `elasticache:Connect`

### "failed to assume role"
- Verify the role ARN is correct
- Check the trust policy allows your IAM entity to assume the role
- Verify the external ID matches (if configured)

### "invalid VALKEY_URL"
- Ensure URL starts with `redis://`
- Verify the format: `redis://host:port`

## Exit Codes

- `0`: Success - token printed to stdout
- `1`: Error - error message printed to stderr
