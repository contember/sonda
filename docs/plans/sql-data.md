# Proposal: read-only SQL as a `data` backend

Status: design for review. Nothing is implemented. On approval, the design is folded into
`docs/design.md` (sections 1, 2, 4, 6, 9, 10, 12) and this file explains why.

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

| Target | Engine and class | Its AWS account runs | First cut |
|---|---|---|---|
| A: production database of an ECS application | RDS for PostgreSQL 18, one standalone T-class instance | ECS, no Kubernetes | yes: query timing (`EXPLAIN ANALYZE`) is wanted now |
| B: production database of a platform's control plane | Aurora PostgreSQL 16, one T-class writer | EKS | yes: replaces the local script, which already has a read-only role |
| C: test database of a third application | RDS for PostgreSQL 18, T-class instance | ECS | second cut: another account, same pattern |
| D: tenant databases (one database per tenant on shared clusters, a tenant's own cluster) | Aurora PostgreSQL | EKS, or a tenant's account | later: many databases with personal data; needs the per-database modelling below and a decision on which tenants |

- All are in private subnets. The production Sonda runs outside AWS.
- The RDS Data API (HTTPS, IAM-authorized, no network path) does not fit: it serves only
  Aurora clusters, not RDS instances (A, C), and not on T instance classes (all of them).
- Sonda already holds an `aws` source per account, assuming a role in it with its own OIDC
  identity (design section 4). That role is the natural way in.

## Proposal

```mermaid
flowchart LR
  A[agent: sonda data sql] -->|Sonda token| S[sonda-server<br/>grant, sqlguard, limits, audit]
  S -->|lambda:Invoke with the aws source's role| L[sonda-sql-relay<br/>Lambda in the database's VPC]
  L -->|TLS, read-only role| DB[(PostgreSQL)]
  L -.->|its execution role| SM[Secrets Manager]
  L -.->|log lines| CW[CloudWatch Logs]
```

### Components

1. **`cmd/sonda-sql-relay`**, a third small binary of the module, deployed as a Lambda
   function (`provided.al2023`, arm64) in each database's VPC. It serves the databases its
   configuration lists on one instance or cluster. It reads each role's password itself from
   Secrets Manager with its execution role, so Sonda, the agent and the caller's machine never
   see it. Reserved concurrency 2 caps the load on the database whatever the number of
   agents. A separate binary keeps the Lambda runtime and Postgres driver out of `sonda-server`
   (design section 1, "Binaries").
2. **A `data` binding of an `aws` source**: `sql_function` (the function name in the source's
   region) and `database`. No new source type; the source's role gets `lambda:InvokeFunction`
   on that one function and nothing else new.
3. **`internal/sqlguard`**: the query-text guard, a port of the script's checker (below).
   Sonda runs it before invoking; the relay runs it again, because it must not trust its
   caller.

The relay holds no state between invocations: each one connects, runs one transaction and
closes. A cold start and a TLS connection add roughly a second to the first query; that is
outside the measured query time (below).

### Read-only enforcement

Four layers; the first must hold on its own, the rest catch a mistake in it.

1. **Database role**, one per database. A login role with `SELECT` grants only,
   `default_transaction_read_only = on` as a role setting, no ownership, no `CREATE`, no
   membership but the monitoring roles, no `EXECUTE` on `SECURITY DEFINER` functions outside
   `pg_catalog`, no `SELECT` on `pg_authid`. Narrowing inside the database (tables, columns,
   rows) is done here with grants, views or row-level security, as a Contember role's ACL does
   for GraphQL.
2. **Role check in every transaction.** The relay runs the script's role-check query inside
   the query's own transaction and refuses (`forbidden`, nothing run) if it lists any
   problem. `sonda-server check --online` invokes it too.
3. **Transaction.** `BEGIN TRANSACTION READ ONLY`, `SET LOCAL statement_timeout`,
   `lock_timeout = 5s`, `idle_in_transaction_session_timeout = 30s`,
   `application_name = 'sonda'`; always `ROLLBACK`. The query text goes through the extended
   protocol (pgx, one prepared statement), so Postgres itself refuses a second statement.
4. **`sqlguard`.** One statement starting with `SELECT`, `WITH` or `EXPLAIN`; literals,
   quoted identifiers and nested comments blanked before matching; the words `INSERT`,
   `UPDATE`, `DELETE`, `MERGE`, `TRUNCATE`, `INTO` and row locks (`FOR UPDATE/SHARE`)
   refused; functions with effects outside the transaction or that run SQL from a string
   refused (`set_config`, `nextval`, `setval`, `pg_advisory*`, `pg_notify`,
   `pg_terminate_backend`, `pg_cancel_backend`, `pg_reload_conf`, `dblink*`, `lo_*`,
   `query_to_*`, …), also as quoted and `U&"…"` names. It refuses some harmless queries
   (a column named `update` must be quoted). Anything it cannot lex is `invalid_query`.

### `EXPLAIN` and query timing

Allowed, because timing a slow application query is one of the two main uses.

- `EXPLAIN`, `EXPLAIN (ANALYZE, BUFFERS, TIMING, SETTINGS, WAL, FORMAT JSON)` and
  `EXPLAIN (GENERIC_PLAN)` (PostgreSQL 16+, for an application query with `$1` parameters
  and no values) pass the guard. The guard applies to the explained statement too, so
  `EXPLAIN ANALYZE UPDATE …` is refused before it reaches the database, which would refuse it
  anyway in the read-only transaction.
- `EXPLAIN ANALYZE` executes the query, on the primary (these targets have no replica). It
  runs under the same role, transaction and timeout as any query, so it can read only what
  the role can, and it costs at most one statement timeout per concurrent slot.
- Every response carries `executionMs`, measured by the relay around the query alone (no
  cold start, connection or role check), so a timed `SELECT` needs no `EXPLAIN`.
- The statement timeout is per database in the relay config: default 15 s, at most 60 s, so a
  benchmark binding can allow longer queries without raising it for every database. Sonda's
  `query_timeout` must stay above it, and the Lambda timeout above both.

### Limits

- Rows: a `SELECT`/`WITH` runs as `DECLARE … NO SCROLL CURSOR FOR <query>` and `FETCH
  limit+1`, so at most `limit` rows leave the database; the response says `truncated`.
  `limit` defaults to 200 and is capped by `data_max_rows` (default 500). `EXPLAIN` output is
  not cursor-capped; it is one plan.
- Bytes: the relay stops encoding at `max_response_bytes` (Lambda's synchronous response
  limit is 6 MB, far above it); an oversized answer is `limit_exceeded` naming the limit.
- Query text: `data_max_query_bytes` (16 KB).
- Rate and concurrency: Sonda's per-identity limits; the function's reserved concurrency of 2
  bounds the total per database server.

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
- Endpoint: `POST /v1/services/{s}/data/query` dispatches on the binding's dialect; the body
  carries `sql` and `limit` for `postgres-sql`. CLI: `sonda data sql <service> '<SQL>'` (or
  `-` for stdin). `data/schema` is not served for SQL: the agent reads `information_schema`
  with the same grant.
- Results: rows as JSON objects with every string redacted, `meta.untrusted` on the rows, the
  script's cell rules (bytea as `\x` hex, `int8` and `numeric` as strings, non-finite floats
  as strings). A repeated column name is `invalid_query`.

### Audit

- Sonda's audit record of the request: identity, endpoint, service, environment, the exact
  SQL sent, duration, rows, truncated, outcome, including guard refusals. Results are never
  stored. The SQL can hold personal data (filter values), like the audited GraphQL.
- The relay logs one line before it runs a query and one after (request ID, the identity
  name Sonda passes, database, outcome, rows, `executionMs`; the SQL in the first line) to
  CloudWatch Logs in the database's account. This second record survives a Sonda crash
  mid-query, and Sonda can serve it as a `logs` binding of the same service.

## Mapping from the local script

| Script | Sonda |
|---|---|
| Targets file (host, database, role, secret, CA) | Relay config per function (host, CA, per database: role, secret ARN and key, statement timeout); Sonda config: a `data` binding (`sql_function`, `database`) |
| Password read by the caller's AWS profile | Password read by the relay's execution role in the database's account; no caller holds it |
| `read-only-role` access | The only kind: role check in every transaction |
| `session-read-only` access (a role that can write) | Dropped: the relay refuses such a role |
| `checkQuery` | `internal/sqlguard`, same rules, test cases ported, `EXPLAIN` options listed above |
| Role-check SQL | Same SQL in the relay |
| Cursor and `FETCH limit+1`, default 200, max 5,000 | Same, default 200, max `data_max_rows` (500) |
| 15 s statement timeout, 5 s lock timeout | Same; statement timeout per database, at most 60 s |
| JSON lines to a local audit file, with a task ID | Sonda audit log and the relay's log lines; no task ID |
| A person's yes on each use of production access | The `data` grant in the admin UI |

## Alternatives

| Option | Cost | Why not chosen |
|---|---|---|
| **Keep the script and one-off tasks** (cheapest) | 0 h | Needs VPN or app credentials, an AWS profile per machine and a local audit file; the goal is to stop that. Still the fallback. |
| **RDS Data API** | Aurora only, not on T classes | Cannot serve A and C at all; B and D would need larger instances. |
| **Relay pod in Kubernetes**, reached through the API server's service proxy | One Deployment per cluster | Only accounts with EKS have it; A and C do not. A Lambda works the same in every account. |
| **Public endpoint** (NLB, security group allowing Sonda's egress) | An NLB per database, a stable egress address | Puts production database ports on the internet. |
| **IAM database authentication** instead of a password | Enabling it on each instance | Removes the password entirely; kept as an option per database, since B already has its secret and A needs an instance change for it. |
| **Separate `sql` capability** | A new grant column | `data` already has the right grant semantics (per service, no wildcard). |
| **Real Postgres parser** (`libpg_query` via WASM) in `sqlguard` | A large dependency | The role and the read-only transaction are the guard; the lexer is a second one. Revisit if Sonda-side table allow lists are wanted. |

## What could be dropped

- The relay's own `sqlguard` run (keeps Sonda's only). Invocation is IAM-gated, so only
  Sonda and the account's administrators can call it; kept by default because it is cheap.
- `EXPLAIN` other than `ANALYZE` and `GENERIC_PLAN`, or `executionMs`; both are small.
- The relay's log lines (Sonda's audit alone; loses the record of a query in flight during a
  Sonda crash).
- Second-cut and later targets (C, D) until someone needs them; each is one more function,
  role and binding.

## Rollout

1. Sonda: `sqlguard`, `cmd/sonda-sql-relay`, the binding, endpoint, CLI and skill section;
   tests against a local Postgres with a read-only and a writing role (the writing one must
   be refused), `EXPLAIN` cases, and the ported guard cases.
2. Infrastructure, per account (operator's repos): the read-only role and its secret
   readable by the relay's execution role only, the function in the database's VPC with a
   security-group rule to the database and a path to Secrets Manager and CloudWatch Logs (NAT
   or VPC endpoints), and `lambda:InvokeFunction` on it for Sonda's role.
3. Sonda config: the binding on each database's existing service, a grant to the identities
   that may read it.
4. Rollback: an older Sonda fails to load a config with a `sql_function` binding; remove the
   binding before rolling back.

## Open questions

- Is the relay as a Lambda per database server acceptable, with its code built from a pinned
  Sonda commit by the infrastructure repo (Sonda has no release artifacts)?
- Default row limit 200 and `data_max_rows` 500 (the script allowed up to 5,000).
- Do the target VPCs reach Secrets Manager and CloudWatch Logs from private subnets (NAT or
  endpoints)? Not verified; the infrastructure step checks it per account.

```form
- id: first-cut
  type: multichoice
  label: Which targets go into the first cut?
  options:
    - value: A
      label: A, production database of the ECS application (recommended)
    - value: B
      label: B, the control-plane Aurora database (recommended)
    - value: C
      label: C, the test database in the third account
    - value: D
      label: D, tenant databases
- id: network
  type: choice
  label: How should Sonda reach the private databases?
  required: true
  options:
    - value: lambda
      label: Relay Lambda in each database's VPC (recommended)
      description: Works in every account; invoked with Sonda's existing per-account role.
    - value: keep-script
      label: Keep the local script and one-off tasks
      description: No work; reads stay on machines with the VPN and an AWS profile.
- id: row-limit
  type: choice
  label: Row cap per query
  options:
    - value: "500"
      label: Default 200, at most 500 (recommended)
    - value: "5000"
      label: Default 200, at most 5,000, as the script allows
```
