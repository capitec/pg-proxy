# Rolling out 1.7.0

How to upgrade a fleet of proxies on Kubernetes (EKS) from 1.6.0 to 1.7.0. Details of every change are in the [CHANGELOG](../CHANGELOG.md#170---2026-12-11).

- No database migrations: the reporter tables are unchanged, so rolling back is an image swap.
- The approval cache keys are unchanged (`v4`): 1.6.0 and 1.7.0 instances can share one Valkey.

## 1. Settings that can break the upgrade

Check these on every deployment before it runs 1.7.0.

| If the deployment… | 1.7.0 does this | Do this first |
|---|---|---|
| relies on `asgard.capi.pem` in the working directory, with `PORTKEY_CA_CERT_PATH` unset | trusts only the system CAs, so analysis calls fail and queries are let through unanalysed (fail-open) | set `PORTKEY_CA_CERT_PATH=asgard.capi.pem` |
| sets `PORTKEY_CA_CERT_PATH` to a file that is missing | refuses to start (1.6.0 only warned) | fix the path or mount the file |
| runs `PROXY_MODE=shunt` with password login | runs each shunted query as the client: the client's database name on the shunt node, then `SET ROLE <client user>` | on the shunt node, grant every client role to the shunt account (`GRANT <client_role> TO <shunt_user>`) and create the same database names; or set `SHUNT_RUN_AS_SERVICE_ACCOUNT=true` to keep 1.6.0 behaviour (it logs a security warning) |
| runs analysis for clients that use the fast-path FunctionCall message (libpq `lo_*` large-object calls, some old JDBC large-object code) | refuses FunctionCall while analysis is on | check whether any client uses large objects through the proxy |
| gives the analysis service account column-level `SELECT` only | EXPLAIN in the analysis tools needs table-level `SELECT`; without it the LLM gets no plan | grant table-level `SELECT` to the service account |
| sets `REPORTER_TABLE_NAME` to a custom name | creates that table, or fails at startup if it cannot | make sure the reporter user may create it |

## 2. Settings that change behaviour without breaking it

- **Shutdown:** SIGTERM now closes the listener, waits up to `SHUTDOWN_DRAIN_TIMEOUT` (default 25s) for sessions to end, then flushes queued reports. The pod's `terminationGracePeriodSeconds` must be longer, or Kubernetes kills the pod mid-drain: 35 or more (the Kubernetes default is 30). Keep the readiness probe on `GET :8080/ready` so the Service stops routing new connections first.
- **Unauthenticated connections:** at most `MAX_PREAUTH_CONNS` at once (default 500, half of the 1000-connection limit), each with 10s to finish logging in. `MAX_CONNS_PER_IP` (default off) caps open connections per client address.
- **More queries analysed:** queries that look like system queries but are expensive (`generate_series`, `pg_sleep`, user functions, recursive CTEs, cross joins, user tables named `pg_*`) now go to the LLM. Expect more analysis calls from monitoring tools and a little more latency on their first run, until the cache is warm.
- **Prepared statement names:** re-using a statement name the client still holds is refused with `42P05`, as Postgres itself does.
- **Audit writes** are queued and batched off the query path. If the reporter database is slow or down, writes are dropped and counted, never waited for.

Optional strict settings (all off by default, each logged as a startup warning when relevant):

- `BACKEND_AUTH_STRICT=true`: the proxy's own backend and shunt logins send passwords only over verified TLS.
- `OIDC_REQUIRE_ALLOWLISTS=true`: startup fails unless `OIDC_ALLOWED_ROLES` and `OIDC_ALLOWED_DATABASES` are set (`*` allows all explicitly).

## 3. Order

1. **Check settings** (section 1) on all deployments. This lists each Deployment's mode and CA path, from the pod spec's `env` (settings that come from a ConfigMap or Secret through `envFrom` need a look at those too):

   ```sh
   kubectl get deploy -A -l app=pgproxy -o json | jq -r '.items[] |
     ([.spec.template.spec.containers[].env[]?] | map({(.name): (.value // "(from ref)")}) | add // {}) as $e |
     [.metadata.namespace, .metadata.name, ($e.PROXY_MODE // "-"), ($e.PORTKEY_CA_CERT_PATH // "UNSET"),
      (.spec.template.spec.terminationGracePeriodSeconds // 30 | tostring)] | @tsv'
   ```

   Change the label selector to the one your Helm release uses. Rows with `UNSET` need `PORTKEY_CA_CERT_PATH` if they use the internal gateway; rows with `shunt` need the grants; a grace period under 35 needs raising.
2. **Canary: 2–3 databases** with real traffic, including one in shunt mode if any are. Leave them 24 hours.
3. **10% of the fleet**, mixed across environments and modes. Leave them 24 hours.
4. **The rest**, in batches small enough that one batch failing is tolerable.

Stop and roll back the batch if any of section 4's checks fails.

## 4. What to check after each step

| Check | Healthy | Unhealthy |
|---|---|---|
| Pods | `kubectl rollout status` completes; `/ready` returns 200 | pods not ready, or restarting (`kubectl get pods` RESTARTS rising) |
| Startup log (`kubectl logs`) | no new `SECURITY:` or `asgard.capi.pem` warnings compared with 1.6.0 | `asgard.capi.pem is no longer used by default`: set `PORTKEY_CA_CERT_PATH` |
| Analysis | analysis calls succeed as before | `failed to create PostgreSQL agent, analysis disabled`, TLS errors to the Portkey gateway, or analysis count drops to zero |
| Shunt | shunted queries succeed | `permission denied to set role`, `must be member of role` or `database ... does not exist` from the shunt node |
| Client errors | `P0001` (blocked) rate as before | new `42P05`, or refused FunctionCall messages |
| Audit | rows still arriving in the reporter table | `audit queue full: report dropped` |
| Shutdown | pods stop within the grace period, without `OOMKilled` or exit 137 | `shutdown drain timed out` on every restart: long-lived sessions; raise the grace period or lower `SHUTDOWN_DRAIN_TIMEOUT` |
| CPU | equal or lower: a query costs about a quarter of the parse CPU it did | higher than 1.6.0 |

## 5. Load test (local, 1.7.0 against 1.6.0)

One laptop (10 cores) running the proxy, Postgres 16, Valkey and the load tool together; blocking mode with analysis on and a stub LLM that approves (so after warm-up every query is an approval-cache hit); a mix of simple-protocol queries with literals and prepared statements; `REPORTER_TYPE=postgres`; 30 s per run.

| Clients | Version | Queries/s | p50 | p99 | Proxy CPU per query |
|---|---|---|---|---|---|
| 50 | 1.6.0 | 2,000–2,930 | 12.9–18.6 ms | 62–105 ms | 260–300 µs |
| 50 | 1.7.0 | 2,520–4,150 | 9.3–13.4 ms | 47–94 ms | 210–240 µs |
| 10 | 1.6.0 | 3,090 | 2.9 ms | 7.8 ms | about 260 µs |
| 10 | 1.7.0 | 3,790 | 2.5 ms | 7.8 ms | about 220 µs |

- Direct to Postgres, 50 clients: 7,440 queries/s, p50 5.2 ms. Ranges are across repeated runs; the machine was saturated at 50 clients, so the single slowest query (0.4–3 s) varied with noise in both versions.
- **Audit:** under 50 clients 1.6.0 failed 47,000 of about 54,000 metrics writes (one reporter connection per write overwhelmed the reporter database, and one client login failed with it). 1.7.0 wrote every row and dropped none.
- **Memory:** 1.7.0 used 54–60 MB resident against 81–87 MB for 1.6.0.
- **Limits** (`MAX_PREAUTH_CONNS=20`, 40 silent connections): 20 held, 20 refused at once, a real client refused while the slots were full, the 20 closed at 10 s, and a real client then connected.
- **Drain** (`SHUTDOWN_DRAIN_TIMEOUT=8s`): new connections refused at once; a 5 s query finished and the proxy exited after it (3.9 s); a 15 s query was cut at 8 s and the proxy exited with code 0.

## 6. Rolling back

Roll the Helm release back (`helm rollback <release> <revision>`), or redeploy the 1.6.0 image with the 1.6.0 values. Nothing in the database or Valkey needs undoing.

- `PORTKEY_CA_CERT_PATH=asgard.capi.pem` is fine on 1.6.0 too: it was its default.
- Remove the 1.7.0-only settings (`SHUNT_RUN_AS_SERVICE_ACCOUNT`, `BACKEND_AUTH_STRICT`, `OIDC_REQUIRE_ALLOWLISTS`, `SHUTDOWN_DRAIN_TIMEOUT`, `MAX_PREAUTH_CONNS`, `MAX_CONNS_PER_IP`). 1.6.0 ignores them, so leaving them does no harm.
