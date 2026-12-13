# Authentication

PGProxy authenticates clients in one of two modes, chosen by `OIDC_AUTH`:

| Mode | `OIDC_AUTH` | Who the backend sees |
|------|-------------|----------------------|
| Password (pass-through) | `false` (default) | The client's own PostgreSQL user |
| JWT / OIDC (Keycloak, EntraID) | `true` | The service account in `PG_BACKEND_URL`, optionally `SET ROLE` to a per-user role |

Every client connection gets its own backend connection. There is no connection
pool for client sessions. `PG_BACKEND_URL` is required in both modes. It names
the backend host and gives the credentials for the proxy's own connections
(metadata for analysis, and the reporter when `REPORTER_DB_URL` is unset).

Code: `internal/proxy/proxy.go` (startup phases), `internal/proxy/session_policy.go`,
`internal/auth/keycloak.go`, `internal/config/config.go`.

## Password mode (default)

```
Client ──startup(user, database)──► Proxy ──same startup──► PostgreSQL
Client ◄──auth challenge──────────── Proxy ◄──auth challenge── PostgreSQL
Client ──password / SCRAM reply────► Proxy ──forwarded──────► PostgreSQL
                                     ... until ReadyForQuery
```

- The proxy relays the startup and authentication messages byte for byte until
  `ReadyForQuery`, so PostgreSQL checks the client's credentials and applies
  its own `GRANT`s. The proxy holds no user list.
- Supported backend methods: trust, cleartext password, SCRAM-SHA-256 and MD5.
- **MD5 is refused** unless `ALLOW_MD5_AUTH=true`. The client gets
  "MD5 authentication not permitted".
- When the proxy terminates client TLS, it removes `SCRAM-SHA-256-PLUS` from the
  backend's mechanism list and rewrites the channel-binding flags. Channel
  binding cannot work across a TLS-terminating proxy. Plain `SCRAM-SHA-256` is
  unaffected.
- In shunt mode the connection to the shunt node logs in with the credentials
  in `SHUNT_NODE_URL`, not the client's.

## JWT / OIDC mode

```
Client ──(TLS)──startup(user, database)──► Proxy
Client ◄──AuthenticationCleartextPassword── Proxy
Client ──password = <JWT>─────────────────► Proxy ── verify against cached JWKS
Client ◄──AuthenticationOk──────────────── Proxy
                                           Proxy ──startup(service account, client's database,
                                                    application_name=jwt:<user>)──► PostgreSQL
                                           Proxy ──[SET ROLE <mapped role>]────────► PostgreSQL
```

1. **TLS first.** The token is a bearer credential. The proxy asks for it only
   over a TLS connection. `OIDC_AUTH=true` fails at startup unless
   `TLS_ENABLED=true`. `ALLOW_JWT_WITHOUT_TLS=true` overrides this; use it only
   when TLS is terminated in front of the proxy. A plaintext client is refused
   with "TLS is required for JWT authentication".
2. **Token as password.** The proxy sends `AuthenticationCleartextPassword`, and
   the client sends the access token as its password (for example
   `PGPASSWORD=$TOKEN`).
3. **Local verification.** The proxy does not call the IdP for each token. It
   fetches the discovery document (`OIDC_DISCOVERY_URL`) and the JWKS at
   startup, and verifies the token locally:
   - signature with RS256, RS384 or RS512 only, and a `kid` header is required;
   - `iss` must equal the discovery issuer, or `OIDC_ISSUER_OVERRIDE` if set
     (needed for EntraID, where tokens carry `sts.windows.net`);
   - `exp` is required; `nbf` and `iat` are checked, with a small leeway;
   - `aud` must contain one of `OIDC_AUDIENCE` (required);
   - `typ`, if present, must be `Bearer` (ID and refresh tokens are refused);
     `azp`, if present, must equal `OIDC_CLIENT_ID` when that is set.
   - The discovery and `jwks_uri` URLs must be https.
     `OIDC_ALLOW_HTTP_DISCOVERY=true` allows plain http, for development only.
     Redirects may not change host or drop to http.
   - An unknown `kid` triggers a JWKS refetch, at most once every 30 seconds.
4. **Roles.** `OIDC_ALLOWED_ROLES` and `OIDC_ALLOWED_DATABASES` must both be
   set (`*` allows any) or the proxy refuses to start; since 1.8.0
   `OIDC_REQUIRE_ALLOWLISTS` is `true` by default. With
   `OIDC_REQUIRE_ALLOWLISTS=false` an empty list allows everything, with a
   startup warning. If `OIDC_ALLOWED_ROLES` lists roles, the token must hold at least one
   of these roles. Roles are read from `realm_access.roles`, the top-level
   `roles` claim (EntraID app roles), and
   `resource_access[OIDC_CLIENT_ID].roles`. When `OIDC_CLIENT_ID` is unset, the
   first audience is used instead.
5. **Identity.** The user is the first of: verified `email`, `upn`,
   `preferred_username`, `sub`. An unverified email is skipped. A token with
   none of these is refused.
6. **Backend login.** The client's username is replaced with the service
   account from `PG_BACKEND_URL`, which also supplies the password. **The client's
   database is kept.** It is checked against `OIDC_ALLOWED_DATABASES` unless
   that is `*` (or empty with `OIDC_REQUIRE_ALLOWLISTS=false`, which logs a
   startup warning that JWT users can reach any database the service account
   can). `application_name` is set to `jwt:<user>`
   (truncated to 63 bytes) for `pg_stat_activity` and audit logs. Only ordinary
   session parameters are forwarded (`application_name`, `client_encoding`,
   `DateStyle`, `TimeZone`, `IntervalStyle`, `extra_float_digits`,
   `search_path`). `options`, `replication` and anything else are dropped.
   `search_path` is also dropped when masking is on.
7. **Session cache.** A validated token is cached by its SHA-256 hash until its
   `exp`, capped at 5 minutes, so IdP-side revocation takes effect within
   that window.
8. **Session lifetime.** The session is closed with FATAL `57P01` ("access
   token expired") at the token's `exp`, or sooner after `MAX_SESSION_LIFETIME`
   (0, the default, means at `exp`).

### Per-user roles

By default every JWT user shares the service account's role. In that mode the
proxy refuses server-activity views (`pg_stat_activity`, `pg_stat_statements`)
and the backend signal functions, because these would expose or affect other
users' sessions.

To run each session as its own role:

| Variable | Meaning |
|----------|---------|
| `OIDC_ROLE_CLAIM` | Token claim whose value (string or array) selects the role |
| `OIDC_ROLE_MAP` | Optional `claimvalue=pgrole,...`; an unmapped value is used as the role name |
| `OIDC_ALLOWED_PG_ROLES` | Required allowlist of roles the proxy may `SET ROLE` to |

The first claim value that maps to an allowed role wins. A token with no
allowed role is refused at login. After the backend login the proxy runs
`SET ROLE "<role>"`, and the client may not change the role later. The service
account must be a member of every role in the allowlist.

JWT sessions may not run `DO` blocks, or send `FunctionCall` protocol messages,
because neither can be analysed or masked.

### Configuration

```bash
OIDC_AUTH=true
OIDC_DISCOVERY_URL=https://keycloak.example.com/realms/myrealm/.well-known/openid-configuration
OIDC_AUDIENCE=pgproxy                  # required; comma-separated
OIDC_CLIENT_ID=pgproxy                 # client-role lookup and azp check
OIDC_ALLOWED_ROLES=db_reader,analyst   # required ("*" = any role) unless OIDC_REQUIRE_ALLOWLISTS=false
OIDC_ALLOWED_DATABASES=analytics,civic_qa
# OIDC_ISSUER_OVERRIDE=https://sts.windows.net/<tenant-id>/   # EntraID
# OIDC_CERT_PATH=/etc/pgproxy/idp-ca.pem                       # private IdP CA
# OIDC_ROLE_CLAIM=pg_role
# OIDC_ALLOWED_PG_ROLES=reader,analyst
# MAX_SESSION_LIFETIME=8h

TLS_ENABLED=true
TLS_CERT_PATH=/etc/pgproxy/server.crt
TLS_KEY_PATH=/etc/pgproxy/server.key

# Service account; verify the backend certificate
PG_BACKEND_URL=postgres://pgproxy_service:secret@db.internal:5432/postgres?sslmode=verify-full
```

Client:

```bash
PGPASSWORD="$ACCESS_TOKEN" psql "host=proxy.example.com dbname=analytics user=alice sslmode=verify-full sslrootcert=ca.crt"
```

The `user` the client sends is ignored for authorisation. Only the token's
identity is used.

## Backend credentials for the proxy's own connections

The proxy opens its own service-account connections for metadata and analysis,
for the reporter, and in JWT mode for each client's backend login. Clients in
password mode never use these credentials.

- **Password** in `PG_BACKEND_URL`. In JWT mode, if the backend asks for a
  cleartext password over a non-TLS link, the proxy refuses unless
  `ALLOW_INSECURE_BACKEND_PASSWORD=true`.
- **RDS/Aurora IAM** (`PG_IAM_AUTH=true`, `PG_IAM_USERNAME`, `PG_AWS_REGION`,
  optional `PG_ASSUME_ROLE_*`). This covers the metadata/analysis and reporter
  pools only, with a fresh 15-minute token for each new physical connection.
  The JWT-mode backend login still uses the password in `PG_BACKEND_URL`.
  `sslmode` is upgraded to `verify-full` unless it is already `verify-ca` or
  `verify-full`.
- **Redshift IAM** (`REDSHIFT_IAM_AUTH=true`, `REDSHIFT_IAM_USERNAME`,
  `REDSHIFT_AWS_REGION`, `REDSHIFT_CLUSTER_ID`, optional `REDSHIFT_DB_NAME`,
  `REDSHIFT_ASSUME_ROLE_*`). `REDSHIFT_SSLMODE` defaults to `verify-full`.

See [TLS setup](tls-setup.md) for client and backend certificates.
