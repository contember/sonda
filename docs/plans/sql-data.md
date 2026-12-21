# Proposal: read-only SQL as a `data` backend

Status: implemented. The design is folded into
`docs/design.md` (sections 1, 2, 6, 9, 10, 12) and this file explains why.

## Why

Agents investigating a bug, or timing a slow query, read a service's PostgreSQL database
directly. Today that runs through a local script, or a one-off container task with the
application's own credentials. The script reads the password of a read-only role from AWS
Secrets Manager, checks the role cannot write, runs one guarded query in a read-only
transaction and appends an audit line to a local file. It needs the VPN, an AWS profile on the
machine, and its audit is not where every other production read is audited.

Goal: the same reads through Sonda. One Sonda token, a grant per database, the database
credential never leaving the database's own AWS account, read-only enforced by the database
role and again in code, limits, and one audit log.

## Targets and constraints

| Target | Engine and class | Its AWS account runs | Cut |
|---|---|---|---|
| A: production database of an e-shop | RDS for PostgreSQL 18, one standalone T-class Multi-AZ instance | ECS, no Kubernetes | first: query timing (`EXPLAIN ANALYZE`) is wanted now |
| B: production database of a platform's control plane | Aurora PostgreSQL 16, one T-class writer | EKS | first: replaces the local script, which already has a read-only role |
| C: test database of a third application | RDS for PostgreSQL 18, T-class instance | ECS | later: another account, same pattern |
| D: tenant databases (one database per tenant on shared clusters, a tenant's own cluster) | Aurora PostgreSQL | EKS, or a tenant's account | later: many databases with personal data; needs the per-database modelling below and a decision on which tenants |

- All are in private subnets, with NAT egress. The production Sonda runs outside AWS.
- The RDS Data API (HTTPS, IAM-authorized, no network path) does not fit: it serves only
  Aurora clusters, not RDS instances (A, C), and not on T instance classes (all of them).
- Sonda already holds an `aws` source per account, assuming a role in it with its own OIDC
  identity (design section 4). That role is the natural way in.
- A's Multi-AZ standby is not readable; every query, `EXPLAIN ANALYZE` included, runs on the
  primary that serves the shop.

## Reversal of design section 1

Design section 1, "Backends in a private network", chose the Kubernetes service proxy and
rejected "a VPN or a relay inside the network", so that nothing new runs in a private
network. This proposal reverses that for SQL: it adds a relay inside each database's VPC.

Why: the service proxy carries HTTP only and exists only where EKS runs (not for A or C);
Postgres speaks its own wire protocol; the Data API does not serve these databases; and a
public database endpoint is worse than a relay. The relay keeps the reasons behind the old
decision as far as it can: it is a Lambda function (no server to run or patch), reached only
through an IAM-authorized `lambda:InvokeFunction` by Sonda's existing role (no listening
port), and it accepts only calls Sonda signed (below). The other backends keep the service
proxy.

## Proposal

```mermaid
flowchart LR
  A[agent: sonda data sql] -->|Sonda token| S[sonda-server<br/>grant, sqlguard, limits, audit]
  S -->|lambda:Invoke with the aws source's role<br/>+ a request token Sonda signed| L[sonda-sql-relay<br/>Lambda in the database's VPC]
  L -->|TLS, read-only role| DB[(PostgreSQL)]
  L -.->|its execution role| SM[Secrets Manager]
  L -.->|Sonda's JWKS, over NAT| S
  L -.->|log lines| CW[CloudWatch Logs]
```

### Components

1. **`cmd/sonda-sql-relay`**, a third small binary of the module, deployed as a Lambda
   function (`provided.al2023`, arm64) in each database's VPC. It serves the databases its
   configuration lists on one instance or cluster. It reads each role's password itself from
   Secrets Manager with its execution role, so Sonda, the agent and the caller's machine never
   see it. Reserved concurrency caps the load on the database whatever the number of agents
   (1 for A). A separate binary keeps the Lambda runtime and Postgres driver out of
   `sonda-server` (design section 1, "Binaries"). It verifies the server against the RDS
   certificate bundle built into it, so v1 serves RDS and Aurora hosts only.
2. **A `data` binding of an `aws` source**: `sql_function` (the function name in the source's
   region) and `database`. No new source type; the source's role gets `lambda:InvokeFunction`
   on that one function and nothing else new. It needs `identity.issuer`, because the relay
   verifies Sonda's signature.
3. **`internal/sqlguard`**: the query-text guard, a port of the script's checker with the
   `EXPLAIN` check below. Sonda runs it before invoking; the relay runs it again, because it
   must not trust its caller.

The relay holds no state between invocations but cached keys: each call connects, runs one
transaction and closes. A cold start and a TLS connection add roughly a second to the first
query; that is outside the measured query time (below).

### Read-only enforcement

Four layers; the first must hold on its own, the rest catch a mistake in it.

1. **Database role**, one per database. A login role with `SELECT` grants only,
   `default_transaction_read_only = on` as a role setting, no ownership, no `CREATE`, no
   `EXECUTE` on `SECURITY DEFINER` functions outside `pg_catalog`, no `SELECT` on
   `pg_authid` or `pg_shadow` or any of their columns, and **no role membership at all**. The monitoring roles are not allowed
   either: `pg_read_all_stats` and `pg_monitor` show the full SQL text of every session in
   `pg_stat_activity` and `pg_stat_statements`, other databases' and users' included, with
   their literal values. Narrowing inside the database (tables, columns, rows) is done here
   with grants, views or row-level security, as a Contember role's ACL does for GraphQL.
2. **Role check in every transaction.** The relay runs the script's role-check query, with
   the membership exception removed, inside the query's own transaction and refuses
   (`forbidden`, nothing run) if it lists any problem.
3. **Transaction.** `BEGIN TRANSACTION READ ONLY`, `SET LOCAL statement_timeout`,
   `lock_timeout = 5s`, `idle_in_transaction_session_timeout = 30s`,
   `standard_conforming_strings = on` (the guard reads string literals that way), the
   connection's `application_name` `sonda-sql-relay`; always `ROLLBACK`. The query text goes
   through the extended protocol (pgx, one prepared statement), so Postgres itself refuses a
   second statement. One protocol message over the byte cap plus 1 MiB fails before it is read
   into memory (`limit_exceeded`).
4. **`sqlguard`.** One statement, `SELECT`, `WITH`, or `EXPLAIN` of one of those; literals,
   quoted identifiers and nested comments blanked before matching; the words `INSERT`,
   `UPDATE`, `DELETE`, `MERGE`, `TRUNCATE`, `INTO` and row locks (`FOR UPDATE/SHARE`)
   refused; functions with effects outside the transaction or that run SQL from a string
   refused (`set_config`, `nextval`, `setval`, `pg_advisory*`, `pg_notify`,
   `pg_terminate_backend`, `pg_cancel_backend`, `pg_reload_conf`, `dblink*`, the large-object functions,
   `query_to_*`, …), also as quoted and `U&"…"` names. It refuses some harmless queries
   (a column named `update` must be quoted). Anything it cannot lex is `invalid_query`.

### `EXPLAIN` and query timing

Allowed, because timing a slow application query is one of the two main uses.

- The guard parses `EXPLAIN` itself: the legacy form (`EXPLAIN [ANALYZE] [VERBOSE]`) or a
  parenthesized option list, each option one of `ANALYZE`, `VERBOSE`, `COSTS`, `SETTINGS`,
  `BUFFERS`, `SERIALIZE`, `WAL`, `TIMING`, `SUMMARY`, `MEMORY`, `FORMAT`, with an optional
  plain value. What follows must be a `SELECT` or `WITH` statement, checked
  by the same rules as a plain query. So `EXPLAIN ANALYZE CREATE TABLE t AS SELECT …`,
  `EXPLAIN ANALYZE EXECUTE p` and `EXPLAIN ANALYZE DECLARE …` are refused before they reach
  the database (which would refuse the first in the read-only transaction anyway).
- `EXPLAIN (GENERIC_PLAN)` is not supported: the relay sends every statement through the
  extended protocol, which binds a value to each `$1`. Parameters are refused; the agent
  writes the values into the query.
- `EXPLAIN ANALYZE` executes the query on the primary, under the same role, transaction and
  timeout as any query, so it can read only what the role can, and it costs at most one
  statement timeout per concurrent slot.
- Every response carries `executionMs`, measured by the relay around the query alone (no
  cold start, connection or role check), so a timed `SELECT` needs no `EXPLAIN`.
- The statement timeout is per database in the relay config: default 15 s, at most 60 s.
  For A it is 15 s with reserved concurrency 1: at most one query at a time, for at most
  15 s, on the shop's primary. Sonda's `query_timeout` must stay above it, and the Lambda
  timeout above both.

### Limits

- Rows: a `SELECT`/`WITH` runs as `DECLARE … NO SCROLL CURSOR FOR <query>` and `FETCH
  limit+1`, so at most `limit` rows leave the database; the response says `truncated`.
  `limit` defaults to 200 and is capped at 500 (`data_max_rows`). `EXPLAIN` output is one
  plan and is not cursor-capped.
- Bytes: the relay stops encoding at `max_response_bytes` (Lambda's synchronous response
  limit is 6 MB, far above it); an oversized answer is `limit_exceeded` naming the limit.
- Query text: `data_max_query_bytes` (16 KB).
- Rate and concurrency: Sonda's per-identity limits; the function's reserved concurrency
  bounds the total per database server. A call over it fails with `rate_limited`.

### Scope and grants

- Capability `data`, dialect `postgres-sql`. The existing rules apply unchanged: a `data`
  grant names one service environment, is never implied by another grant and takes no
  wildcard. Granting it in the admin UI is the approval to read that database.
- **One database per binding.** The binding names exactly one `database`, and the relay
  refuses a database its config does not list. A service environment has one `data` binding,
  so a grant opens exactly one database with one role. Production and stage of the same
  application are two environments, two grants.
- Several databases on one server (D) share one relay but not a binding: each database a
  person may be granted separately is its own service (for example one per tenant). This keeps
  the grant table unchanged; a binding with a list of databases would need a new grant level.
- Endpoint: `POST /v1/services/{s}/data/sql` with `{sql, limit}`. CLI: `sonda data sql
  <service> '<SQL>'` (or `-f -` for stdin). `data/schema` and `data/query` stay GraphQL-only;
  the agent reads `information_schema` with the same grant.
- Results: `columns` (name and type) and `rows` as arrays in column order, every string
  redacted, `meta.untrusted` on the rows and column names. Booleans, int2/int4, finite floats
  and JSON are JSON values; everything else (int8, numeric, timestamps, bytea as `\x` hex,
  non-finite floats) is the text Postgres prints. Arrays keep a repeated column name usable,
  which the script's objects refused.

### Audit and the invoker's identity

The relay's log must name who asked, and a direct invoke by anyone else who can call the
function (an account administrator) must neither run a query unaudited nor appear as
somebody else. Lambda does not tell a function who invoked it, so the identity cannot come
from the invoke itself or from a field the caller fills in.

- **Request token.** For every call Sonda signs a JWT with its issuer key (the key AWS already
  trusts for its role): `iss` the issuer, `sub` `sonda`, `aud` `sonda-sql-relay:<function
  ARN>` (unqualified: account, region and name), a lifetime of 60 seconds, `jti` the request
  ID, and the claims `identity` (the Sonda identity name), `service`, `environment`,
  `database` and `request` (the SHA-256 of the exact request body: database, SQL, limit and
  byte cap). Sonda invokes the function by that ARN.
- **The relay verifies** the signature against the issuer's JWKS (fetched over NAT and
  trusted for 5 minutes, the JWKS `max-age`; a key removed from Sonda stops verifying within
  them, and a JWKS that cannot be fetched then fails closed; an unknown key ID or a failed
  fetch refetches at most every 30 seconds), the issuer, audience (its own ARN from the
  invoke's context), lifetime, and that `database` and `request` match the body it was given.
  Anything else is refused before any connection, and the refusal is logged without an
  identity. The `aud` keeps the token useless at AWS STS (`sts.amazonaws.com`) and an STS
  token useless here, and ties it to one function in one account.
- **One run per token.** A warm instance remembers the `jti` of every token it ran until it
  expires and refuses it again. Another instance of the function does not see that list, so
  a token captured in flight can still run the same query once more on any other instance
  within its minute; a shared store would close that and is not worth a table per account
  at reserved concurrency 1 or 2.
- **What this gives.** Only a request Sonda authorized and audited runs, and the identity
  in the relay's log is the one Sonda verified, not one the caller asserted. A token
  captured in flight runs only the same query, on the same database, within its minute. An
  administrator who changes the function's code or configuration can still bypass it; that
  is visible in CloudTrail and out of scope.
- **Sonda's audit record** of the request: identity, endpoint, service, environment and one
  line `sql <function>/<database> id=<jti> limit=<n> outcome=<ok or error code> rows=<n>
  truncated=<bool> <sql>`, written for guard refusals and relay errors too. Results are never
  stored. The SQL can hold personal data (filter values), like the audited GraphQL. An error
  message from the database can quote a value; Sonda applies its redaction rules to it as to
  rows.
- **The relay's log** (CloudWatch Logs in the database's account): one line before the query
  and one after, with the verified `identity`, `jti`, database, outcome, rows and
  `executionMs`; the SQL in the first line. A database error is logged by its SQLSTATE only,
  since its message can quote row values. It survives a Sonda crash mid-query, and Sonda
  can serve it as a `logs` binding of the same service.

## Mapping from the local script

| Script | Sonda |
|---|---|
| Targets file (host, database, role, secret, CA) | Relay config per function (host, per database: role, secret ARN and key, statement timeout); Sonda config: a `data` binding (`sql_function`, `database`) |
| Password read by the caller's AWS profile | Password read by the relay's execution role in the database's account; no caller holds it |
| `read-only-role` access | The only kind: role check in every transaction |
| `session-read-only` access (a role that can write) | Dropped: the relay refuses such a role |
| Membership in the monitoring roles allowed | Refused (no membership at all) |
| `checkQuery` | `internal/sqlguard`, same rules, test cases ported, `EXPLAIN` parsed |
| Role-check SQL | Same SQL in the relay, without the membership exception |
| Cursor and `FETCH limit+1`, default 200, max 5,000 | Same, default 200, max 500 |
| 15 s statement timeout, 5 s lock timeout | Same; statement timeout per database, at most 60 s |
| JSON lines to a local audit file, with a task ID | Sonda audit log and the relay's log lines with the verified identity; no task ID |
| A person's yes on each use of production access | The `data` grant in the admin UI |

## Alternatives

| Option | Cost | Why not chosen |
|---|---|---|
| **Keep the script and one-off tasks** (cheapest) | 0 h | Needs VPN or app credentials, an AWS profile per machine and a local audit file; the goal is to stop that. Still the fallback. |
| **RDS Data API** | Aurora only, not on T classes | Cannot serve A and C at all; B and D would need larger instances. |
| **Relay pod in Kubernetes**, reached through the API server's service proxy | One Deployment per cluster | Only accounts with EKS have it; A and C do not. A Lambda works the same in every account. |
| **Public endpoint** (NLB, security group allowing Sonda's egress) | An NLB per database, a stable egress address | Puts production database ports on the internet. |
| **IAM database authentication** instead of a password | Enabling it on each instance | Removes the password entirely; kept as an option per database, since B already has its secret and A needs an instance change for it. |
| **Identity as a plain field of the invoke** | none | Any invoker can write any name into it; the audit would record a claim. |
| **Separate `sql` capability** | A new grant column | `data` already has the right grant semantics (per service, no wildcard). |
| **Real Postgres parser** (`libpg_query` via WASM) in `sqlguard` | A large dependency | The role and the read-only transaction are the guard; the lexer is a second one. Revisit if Sonda-side table allow lists are wanted. |

## What could be dropped

- The relay's own `sqlguard` run (keeps Sonda's only). Kept: it is cheap, and the token
  check alone would trust Sonda's guard.
- `EXPLAIN` options other than `ANALYZE` and `BUFFERS`.
- The relay's log lines (Sonda's audit alone; loses the record of a query in flight during a
  Sonda crash).

## Rollout

1. Sonda: `sqlguard`, `cmd/sonda-sql-relay`, request tokens, the binding, endpoint, CLI and
   skill section; tests against a local Postgres with a read-only and a writing role (the
   writing one, and one in `pg_read_all_stats`, must be refused), `EXPLAIN` cases, token
   cases and the ported guard cases.
2. Infrastructure, per account (operator's repos): the read-only role and its secret
   readable by the relay's execution role only, the function in the database's VPC with a
   security-group rule to the database, its reserved concurrency, and
   `lambda:InvokeFunction` on it for Sonda's role. The function's code is built from a pinned
   Sonda commit.
3. Sonda config: the binding on each database's existing service, a grant to the identities
   that may read it.
4. Rollback: an older Sonda fails to load a config with a `sql_function` binding; remove the
   binding before rolling back.

## Decisions

| Question | Decision |
|---|---|
| First cut | A and B; C and D later |
| Network path | A relay Lambda in each database's VPC |
| Row cap | Default 200, at most 500 |
| Monitoring roles | None: the relay refuses a role with any membership |
| Load on A | Statement timeout 15 s, one query at a time |
| Audit identity | From a token Sonda signs per request, verified by the relay |
| `EXPLAIN` | The explained statement is parsed and checked like any query |
