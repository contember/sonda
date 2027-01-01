# Sonda — Technical Design (v1)

Status: implemented (v1). Deviations found during implementation are folded into this text.

Sonda is a self-hostable, read-only gateway that gives AI agents one credential and one
service-centric interface to production telemetry in Sentry, Better Stack error tracking,
Loki, Prometheus, Cloudflare Workers Observability, log objects in Cloudflare R2, AWS CloudWatch
and Grafana Tempo, to the instances of Cloudflare Workflows, to what runs in Kubernetes and ECS
the scans of its images in ECR and the versions, maintenance and expiry of its managed AWS
resources, to application data in Contember projects and PostgreSQL databases, to the TLS and SSH handshakes and
public JSON Web Key Sets of public hosts, and to the panels and queries of Grafana dashboards.
It stores no telemetry and no data. It queries sources on demand, enforces per-service
authorization, and returns compact, evidence-carrying responses.

## 1. Decisions

| Topic | Decision | Rejected alternative | Reason |
|---|---|---|---|
| Interface | HTTP API + `sonda` CLI | MCP server | No context cost until used. One contract (HTTP) for agents, bots and CI. MCP can be a thin adapter later. |
| Language | Go | TypeScript/Bun | The Prometheus PromQL parser and the AWS SDK are Go. Single static binary. |
| Binaries | `sonda-server` and `sonda` (CLI), one Go module | One binary with subcommands | The CLI imports only the `api` package, so it does not link the parsers, connectors or database drivers. |
| Native queries | Allowed, in each backend's own dialect, scoped to one service by `policy` | Plain passthrough; string concatenation | Passthrough leaks other services. String concatenation protects only one selector. |
| Query languages | Native dialect per backend (LogQL, PromQL, TraceQL, Logs Insights, Cloudflare query JSON, Vercel KQL, structured metric JSON) plus backend-neutral `logs search` and `traces search` | One Sonda query language translated to every backend | Agents already know the native dialects. A translated language covers only the common subset; the neutral search covers the common case. `describe` reports the dialect per capability. |
| TraceQL scoping | Own lexer `internal/traceql` | Tempo's parser | Tempo is AGPL-licensed, like Loki. Sonda is MIT. Same approach as `internal/logql`. |
| Load balancer access logs | A `logs` backend of the aws source that reads an Application Load Balancer's log files from S3 itself, with a JSON query of three fixed views (requests, minutes, connections) | Athena over the bucket; a capability of its own | Athena needs a table, a results bucket and per-query billing, and its SQL can name any table. The files are small and named by load balancer and interval, so the scope is a key prefix. The data is log lines like the other `logs` backends, so the `logs` grant fits. |
| R2 object logs | A `logs` backend of the cloudflare source that lists and reads the objects under one bound key prefix through R2's S3-compatible API (`ListObjectsV2`, `GetObject`), with an `r2` block of S3 credentials on the source and a JSON query of `{key}` or `{prefix}` | A source type of its own; a capability of its own; Logpush into Workers Observability | A service that writes one log object per run (a build, a deploy) is read like the other `logs` backends, and its grant fits. The account and the bucket's Worker bindings belong to the cloudflare source, so the credentials do too; R2 needs S3 keys besides the API token. The scope is a key prefix, like load balancer access logs. |
| R2 objects larger than the cap | Read the last 8 MiB (or what is left of a search's byte budget) through a `Range` request, drop the partial first line, and say so (`cut` label, `truncated`) | Refuse the object; read its start | A failed run explains itself at its end. Refusing would hide exactly the long runs that failed. |
| Logs Insights scoping | Own lexer `internal/insights` and an allowlist of commands | Rely on the `logGroupIdentifiers` API parameter alone | The query text can read other log groups itself (`SOURCE`, `join`, `appendcols`). AWS does not document which wins. |
| CloudWatch metrics | Only `MetricStat`, from JSON `{metric, stat, dimensions}` | `Expression`, `SEARCH`, Metrics Insights | They cannot be scoped (section 6). |
| Several values of a CloudWatch dimension | A binding dimension may list values; a query reads one `MetricStat` per combination, at most 20 | A service per instance; binding a cluster and resolving its instances | Aurora publishes some metrics (`DBLoad`) only per instance, and an instance-level view is the point. A list stays an exact allow list, like log groups; resolving members at query time would widen the scope when the cluster gains an instance. |
| RDS Performance Insights | `db.*` and `os.*` metrics without a stat of a binding of namespace `AWS/RDS` with only `DBInstanceIdentifier` go to `GetResourceMetrics`, optionally grouped by top SQL, waits or database; `db.sql_tokenized.stats.*` (statistics per statement) go to `DescribeDimensionKeys` as additional metrics of the top SQL by load | A capability of its own; any dimension group | The question is the same as for the instance's CloudWatch metrics, and the instances are already bound there, so such a binding opens Performance Insights without another setting; IAM (`pi:GetResourceMetrics` per instance, `pi:DescribeDimensionKeys` for statistics per statement, and `pi:Dimensions` per group where the grant limits it) is the second gate. Statistics per statement are averages over the range: `GetResourceMetrics` serves them as time series only with Database Insights' advanced mode, which `DescribeDimensionKeys` does not need. `db.sql` carries statements with their literal values and `db.host` the clients' addresses, so they are not offered; `db.sql_tokenized` has placeholders instead of values. The group `db` (dimension `db.name`) tells which database of a shared cluster drives the load; user and application names are left out until something needs them. |
| Cloudflare queries | A JSON subset of the Workers Observability query, AND-wrapped with the script filter | Passthrough of the full request body | `queryId` runs a saved query and `datasets` changes what is read; both could bypass the filters. |
| Vercel logs | The Observability events API that the Vercel CLI's `logs` command uses | The documented per-deployment runtime logs stream | The stream covers one deployment and has no filter or range. The events API is not in Vercel's public OpenAPI spec, so it may change without notice. |
| Cloudflare metrics | Fixed catalog over GraphQL Analytics datasets of Workers, Durable Objects, D1, Queues and R2, query built by the server | Agent-written GraphQL | GraphQL can name any script, resource or account. The server sets `accountTag`, the bound script or resource IDs and the range as variables. |
| Data queries | Agent-written GraphQL for the Contember Content API, checked by `internal/gqlguard` against the API key's own schema | A fixed catalog of queries; plain passthrough | Questions about data are open-ended. Unlike Cloudflare GraphQL, the scope is not in the query: the server sets the project and stage in the URL, and the key's role decides what exists. The guard adds limits and field rules on top. |
| Data grant scope | Per service environment, stored in `identity_service_grants` | Per project environment, like the other capabilities | Data is the most sensitive capability; a project can hold services whose data an agent must not read. A separate table needs no migration, and an older Sonda ignores it. |
| Wildcard grants | `*` as a whole project, environment or capability of a project grant, matched on each request; never for `data`; stored in `identity_wildcard_grants` | Patterns like `eng*`; expanding `*` into exact grants when saved; `*` for data | Granting a whole project or one capability everywhere should not take a click per cell, and it should keep working as projects are added. Whole-position matching keeps each grant's reach readable. Data stays named per service. A separate table needs no migration, and an older Sonda ignores it instead of failing on the `*` capability. |
| Write protection for data | A read-only Contember role, plus Sonda refusing any key whose schema can write | Trust the configuration | Two independent layers. A key with write rights would make every guard bug a write bug. |
| SQL data | Agent-written PostgreSQL (`postgres-sql`) under the `data` capability: one `SELECT`, `WITH` or `EXPLAIN` of one, checked by `internal/sqlguard`, run by `sonda-sql-relay` as a read-only role it checks in every transaction | A capability of its own; a fixed catalog of queries; a connection from Sonda | The `data` grant already has the right scope (one service environment, no wildcard). Questions about data and query plans are open-ended. The role check makes a read-only credential verifiable, which section 1 once said a raw connection could not offer. |
| SQL audit identity | A JWT Sonda signs per request (identity, service, environment, database, SHA-256 of the request; audience the function's ARN; 60 s; one run per warm instance), verified by the relay against Sonda's JWKS | The identity as a plain field of the invoke | Lambda does not tell a function who invoked it, and any principal allowed to invoke could write any name into a field. A signed request makes an unaudited or spoofed call fail. |
| Code structure | Small backend interfaces per capability in `query` (`errorBackend`, `logBackend`, `metricBackend`, `traceBackend`) | Use cases calling concrete clients directly | Each capability has several backends. The use cases stay shared; each backend binds its typed scope and client. |
| Sentry traces | The spans dataset of the organization events endpoint, with the project and environment as parameters and a post-check of every span | Project-scoped endpoints | Sentry has no project-scoped span search. The parameters are ANDed with the query text, and the post-check catches a filter that Sentry did not apply. |
| Better Stack errors | Own connector over its Errors and Telemetry APIs | Sentry connector pointed at Better Stack | No Sentry-compatible read API: Better Stack ingests events from Sentry SDKs, but `/api/0/...` answers 404. |
| Better Stack scope | `application` + `environment`, no `query` | Better Stack's `query` as a binding filter, like Sentry's | It matches a substring of the type or message, which cannot isolate a service. Services that share an application see the same errors. |
| Better Stack events | A fixed Telemetry SQL reads the 100 newest exceptions of the application since 24 hours before the error's last occurrence; Sonda keeps those of the binding's environment and matches them strictly to the error, or returns none | Filtering by error group or environment in the SQL; a loose match on type and message or any frame | No request text enters the SQL. The columns for the group and the environment are not documented; the event JSON has the environment. Events carry no group ID, so a loose match could show another error's stack; no event is better than a wrong one. |
| Trace visibility | Spans of services without a `traces` grant become stubs | Reject traces that cross services; return them in full | A trace is useful only as a whole. Stubs show where time went without revealing names, attributes or events. |
| Configuration | Sources, services and limits in one YAML file, loaded at startup | Everything in a database | Reviewable in git. These change rarely and define the security boundary (bindings). |
| Identities | In the identity store, managed at runtime in the admin UI | In the YAML file | Tokens are created, rotated and revoked often; a restart for each change is impractical. |
| Browser sign-in of the CLI | The CLI makes the token, puts its SHA-256 in a link, and a signed-in person approves the hash after typing the code the terminal shows; the CLI polls with the token | A redirect to a port on localhost; a device code issued by Sonda (RFC 8628) | A localhost redirect fails over SSH and in containers, where agents run. Issuing device codes needs an open endpoint that writes rows. Here the server keeps nothing until a person approves, and the token never reaches a browser. The remaining risk is that of any device flow (section 11). |
| Identity store | `identities.Store` interface, implemented by `store` for SQLite and Postgres | SQLite only | Another database can be added without touching `authz` or the UI. |
| Admin UI | Server-rendered `html/template` + htmx, embedded in `sonda-server` | React SPA | No JS toolchain, one binary. The UI is a few forms and tables. |
| Provider secrets | Environment variable references in YAML (`${NAME}`, or a file named by `NAME_FILE`); the AWS default credential chain | Encrypted in the database | No key management in v1. An encryption key would sit next to the database anyway. A credential written into the file is accepted but warned about by `check` and `serve`. |
| Cloud credentials | Sonda is an OIDC issuer of its own identity (`identity.issuer`); an aws source with `credentials: identity` assumes its role with `AssumeRoleWithWebIdentity` | The workload identity of the hosting platform (IRSA, a platform OIDC token); a long-lived IAM access key | Works on any platform, needs no secret at deploy time, and AWS issues only short-lived sessions. The signing key and the issuer URL become the trust anchor (section 12). |
| Backends in a private network | Loki, Prometheus or Tempo in a Kubernetes cluster through the API server's service proxy, with `auth: eks`; PostgreSQL through a `sonda-sql-relay` Lambda function in the database's VPC | A VPN or a relay inside the network | Nothing new runs in the private network; access is an IAM role, an EKS access entry and a Role on `services/proxy`. SQL is the exception: the service proxy carries HTTP only and exists only where EKS runs, and the RDS Data API serves neither RDS instances nor T instance classes, so a relay is the only path that does not expose the database. It is a function, not a server, invoked only through IAM, and it runs only requests Sonda signed (section 6, "PostgreSQL"). |
| Internal storage | SQLite (`modernc.org/sqlite`, pure Go) by default; Postgres (`pgx`) when `server.database` is a `postgres://` URL | SQLite only | SQLite needs no extra service. Postgres suits deployments without a persistent volume. Both hold identities, the audit log and result handles in the same tables and run the same queries; only the schema types and the unique-violation check differ. Metadata caches live in memory. |
| Loki/Prometheus/Tempo access | Direct connection to the native HTTP API | Through Grafana (`/api/ds/query` or the datasource proxy) | No dependency on Grafana, full API (e.g. `detected_fields`), clearer upstream errors. The Grafana datasource proxy still works as a plain `url` when Grafana is the only reachable endpoint. |
| Range limit | Reject ranges over `max_range` with `limit_exceeded` | Silently shorten the range | A shortened range would make counts look complete when they are not. |
| Log read limits | A Loki query is bounded by the time of logs it reads: per stream selector the time range, widened to whole steps in a metric query, plus the `[..]` window, `max_range` of the binding (default 3h). Above `heavy_range` (default 2h) it is heavy, and an identity runs one heavy query at a time; a second one is refused with `rate_limited` | A limit on the time range alone; bytes from `/loki/api/v1/index/stats` before each query; limits sent in a Loki header; queueing the second query | A `[24h]` window or a step of a day reads a day at any range. The statistics cost one more upstream request per query, ignore line filters, and a proxy in front of Loki may not pass them. Loki obeys a limits header only when its configuration enables it. A queued request holds one of the identity's `concurrent_queries`, so it would keep light queries out. |
| Points per series | `max_metric_points` (default 60, at most 11,000) bounds the step of metric and LogQL range queries per identity; a finer step is refused with `limit_exceeded` naming the finest step allowed. Without a step, Sonda still picks about 60 points | A fixed 60 points with the step raised silently | A fixed bound made a day at 1-minute steps impossible, and a raised step hid the resolution the agent asked for. Prometheus and Loki refuse more than 11,000 points per series. A default that followed the limit would fill responses with points nobody asked for. |
| New limit overrides | A table `identity_limit_overrides` (one row per identity, one column per override, `ON DELETE CASCADE`) | A column on `identities`; a key-value table of overrides | The store has no migrations, so a column would not exist in an existing database. A key-value table would also fit later limits, but no second limit needs it yet. An older Sonda ignores the table. |
| Native query capability | Same capability as the structured tools (`logs`, `metrics`, `traces`) | Separate `logs:native` / `metrics:native` | Native queries are scoped the same way; cost is bounded by limits. |
| Kubernetes access | Plain HTTP against the API server: pods and ReplicaSets by namespace and label selector, events of the namespace filtered by object | `client-go`; Kubernetes events through Loki | Three list calls need no client library. Events are not in the log pipelines we run, and the API keeps them for about an hour. |
| Kubernetes scope | A namespace and exact labels (`key: value`) | A free label selector | Exact labels are both the upstream selector and an exact post-check, and cannot express "everything except". |
| Workloads capability | A new capability `workloads` | Serve pods under `logs` or `metrics` | Pod state, rollouts and events are a separate kind of data; a grant should name it. |
| ECS workloads | The running tasks of one ECS service under `workloads`, in the same response shape: tasks as pods, deployments as rollouts, service events as events; recently stopped tasks in a list of their own | A capability of its own; a binding of a whole cluster | The question is the same (what runs now, did a rollout fail), so a grant should not depend on the platform. A service is the unit ECS deploys, and naming it keeps the scope as narrow as Kubernetes labels. |
| Kubernetes objects | `GET …/workloads/objects` under `workloads`: namespace lists related to the service. Controllers whose pod template carries every scope label, and the Services, Ingress rules, Traefik IngressRoutes and Middlewares, NetworkPolicies, PodDisruptionBudgets and autoscalers that select those pods or route to or scale them, ConfigMap keys they reference, and the Argo CD Applications that manage the controllers | Lists by the scope's label selector only; a capability per kind | Services, policies and budgets select pods without carrying their labels, and charts label each kind differently. "What runs this service and how is it configured" is one question, so one grant. |
| Variable and ConfigMap values | Never returned. Kubernetes env values, exec probe commands, ConfigMap data, Traefik IngressRoute match rules and Middleware settings, and Argo CD Helm values and parameters (all of `spec.source` but the repository, path, chart, target revision and ref) are not decoded at all; ECS task definitions are cut to names in the connector | Redaction | RBAC and IAM cannot exclude them from the objects Sonda reads, and redaction is not complete. |
| Cluster nodes | A service bound with `nodes: true` stands for a cluster's nodes; `workloads` returns the nodes, their usage and their events | Nodes in every service's workloads | Nodes are shared by all services; a service of its own lets a grant name them per project. |
| Images capability | A new capability `images`: the images of the service's ECR repositories with the registry's own scan, read with `DescribeImages` and `DescribeImageScanFindings`, and the manifest of an index with `BatchGetImage` | Pulling and scanning images in Sonda; listing every repository of an account | Sonda stays read-only and stateless and never downloads a layer. Repositories are bound per service like log groups, so a grant cannot reach an image the service does not own. |
| Resources capability | A new capability `resources`: the configuration state of the managed resources a service names (RDS and Aurora, ElastiCache, ACM certificates, Lambda functions, EKS clusters) from describe calls: versions, upgrades, support dates, pending maintenance, backups, expiry | A capability per resource kind; listing every resource of an account; reading it from Terraform state | One question (what needs upgrading, renewing or attention) across kinds, so one grant. Resources are bound per service by exact identifier like log groups, so a grant cannot reach a database the service does not own. Terraform state holds secrets and lags reality. |
| Alerts source | The Prometheus-compatible alerts API of Prometheus/Mimir (`/api/v1/alerts`) or of Grafana-managed alerting (a `grafana` source) | Alertmanager; Grafana's own alerting API | One response shape for both. Alertmanager holds only firing alerts, after grouping and silencing. |
| Alerts scope | A Prometheus `selector` over the alert labels, applied by Sonda | Upstream filtering | The alerts API has no label filter; it returns every alert the token can read, and Sonda drops those that do not match. |
| Resource configuration | Under `resources`, a binding list per kind (load balancers, parameter groups, EKS access entries, secrets, security groups, VPCs, ECR repositories, alarms, Auto Scaling groups, log groups, S3 buckets, backup vaults), read only when listed; a VPC binding covers its NAT gateways, endpoints and Resolver settings; `kinds` selects lists | A capability per kind; reading them for every bound database or cluster; binding each VPC endpoint or NAT gateway | Same question as the other resources (how is it configured, what changed), so one grant. Reading a kind only when listed keeps a role without its describe actions working. Endpoints and NAT gateways are replaced without notice, while the VPC is the stable unit an operator names. A large binding exceeds the response limit, so a read can name the lists it needs. |
| Audit capability | A capability `audit` on a service that stands for an AWS account: GuardDuty findings, CloudTrail events and trails; the `*` capability does not open it | Serving them under `resources` or `logs`; scoping events to a service's resources | Findings and events are account-wide; IAM cannot narrow `LookupEvents` or GuardDuty to a service. Events carry people's principals and addresses, so existing wildcard grants must not gain them. |
| Costs capability | A capability `costs` on a service that stands for an AWS account: Cost Explorer by day or month and service or usage type, with a forced LINKED_ACCOUNT filter, a one-hour cache and a daily request cap; budgets | CloudWatch `AWS/Billing` `EstimatedCharges`; a grant through `metrics` | The billing metric lives in `us-east-1` only, needs the billing alerts preference, has no usage type and an exact service list hides a new service. Cost Explorer bills each request, so repeats are cached and requests capped. |
| Alerts capability | A new capability `alerts` | Serve alerts under `metrics` | Alerts may come from another source than metrics (Grafana), and a grant should name it. |
| Alerting and recording rules | `GET …/rules` under `alerts`, from the same rulers' Prometheus-compatible rules API (`/api/v1/rules`), with the same binding and selector | A capability of its own; under `metrics`; rules unscoped | The rules are the definitions behind the alerts a grant already shows; a second grant would not protect anything more. Every ruler returns the rules of all services, so the selector scopes them as it scopes alerts. |
| Rule scope | A rule belongs to the service when its own labels match the selector (a missing label as the empty value), or, for an alerting rule, when one of its active alert instances matches. State and active count cover only those instances | Rule labels only; the ruler's state of the whole rule | Rules usually carry only static labels (`severity`), so the series labels of their instances often decide. A rule shared by services (`up == 0`) would otherwise show as firing for a service whose instances are fine. |
| Loki ruler | Optional `loki_source` on the alerts binding: the alerts and rules of that Loki ruler are read too, with the same selector, and merged after the alerts source's | A second alerts binding per environment; a loki source as the alerts `source` | A service often has metric alerts in Prometheus or Grafana and log alerts in Loki; one binding per capability keeps one selector and one grant. A ruler that fails fails the request, so a partial answer does not pass for all of the service's alerts. |
| Rules command | `sonda rules <svc>`, a command of its own | `sonda alerts <svc> --rules` | The answer has another shape (rule definitions, not instances), and a flag that changes the response type would make `alerts` output ambiguous to parse. |
| Workflows capability | A new capability `workflows`: the Cloudflare Workflows of the service's Worker script, their instances and one instance with its steps | Serve instances under `logs` or `traces` | An instance is a run with a status, steps and application values (params, outputs), not log lines or spans, and its outputs can be more sensitive than logs; a grant should name it. |
| Workflows scope | The binding names a Worker script; the service's workflows are the account's Workflows whose `script_name` is that script, checked against the list read anew for every request | A binding per workflow name; a cached list | One script usually owns several Workflows, and a new one should not need a config change. Cloudflare's instance endpoints take any workflow name of the account, so the check against the list is the scope; a cached list would let a workflow moved to another script stay readable until it expires. |
| Access unit | A project owns services; grants are `(project, environment, capability)` | Grants per service; named sets of service grants; a project with several bindings per capability instead of services | A product spans several platforms, and its agents need all of them. Grants per service must be repeated for every new service. A project with several bindings per capability would lose the one dialect per capability that native queries and signals rely on. |
| Handshake reads | `GET /v1/handshake/tls` and `/ssh`: Sonda itself connects to a public host and reports its certificate chain and key exchange, or its host keys | A capability of a service bound to a source; a separate prober service | A health checker that runs in a Cloudflare Worker cannot read a handshake, and Go reports the negotiated group (`ConnectionState.CurveID`, `X25519MLKEM768`) and SSH host keys. This is Sonda's first active read and its first not bound to a configured service; both are deliberate. The host is a request parameter, so the safety lies in what may be reached: public addresses only, never a source's own name or the address of a source configured as an IP address, the resolved address dialed directly. |
| Handshake grant | A server-wide capability `handshake`, granted by name only and stored in `identity_server_grants` | A project grant; covered by `*` | It belongs to no project. An existing identity, wildcards included, must not start probing hosts after an upgrade. A separate table needs no migration, and an older Sonda ignores it. |
| JWKS reads | `GET /v1/jwks` under the `handshake` grant: one credential-free GET of a public key set, answered with each key's public description and a `privateMembers` flag | A new capability; returning the body; following redirects | An identity that cannot reach a server itself needs to see which keys it publishes. It reaches the same public addresses as a handshake, so the same grant fits. The body may hold private members, so it never leaves Sonda. A redirect would need every hop re-vetted; refusing it keeps one vetted address per request, and a key set is served at its URL. |
| Dashboard reads | `GET /v1/dashboards/{uid}` through the existing `grafana` source with a Viewer token: variables, panels and the query text of each target, never data | Running the panel queries through Grafana (`/api/ds/query`); a new source type | The agent reproduces a dashboard by running its queries itself through a service it is granted, so data stays scoped per service. Running them through Grafana would read data with a token that sees the whole organization. The alerts source already holds the right token. |
| Dashboards grant | A server-wide capability `dashboards`, granted by name only, stored in `identity_dashboard_grants`; it opens every configured `grafana` source | A per-project capability; a per-service binding of dashboard UIDs; a grant per `grafana` source; storing it with `handshake` in `identity_server_grants` | The token sees every dashboard of the organization, and their queries name metrics, logs and labels of every project, so a grant cannot be narrower than all of them. Binding dashboard UIDs per service would need a config change for every new dashboard and still expose the other projects' queries on a shared dashboard. A Sonda that reads `identity_server_grants` fails on a capability it does not know, so an older Sonda would reject the whole identity; a table of its own is ignored by it. A grant per source would make the grant name a source; a deployment that needs the split configures only the Grafana organizations every granted identity may see. |
| Workspaces | One server = one workspace | Multi-workspace in v1 | No current need. Nothing in the model prevents adding it later. |

## 2. Domain model

```text
Source ──< Binding >── Environment ──< Service >── Project
                                                     │
Identity ──< Grant (projects × environments × capabilities)
```

- **Source**: a connection to a backend. Types:

  | Type | Backend | Capabilities | Connection |
  |---|---|---|---|
  | `sentry` | Sentry | errors, traces | `url`, `org`, auth |
  | `loki` | Loki | logs; alerts and rules of its ruler, through `loki_source` | `url`, auth, headers |
  | `prometheus` | Prometheus, Mimir, Thanos, VictoriaMetrics, Grafana Cloud | metrics, alerts | `url`, auth, headers |
  | `cloudflare` | Workers Observability, GraphQL Analytics, R2 objects, Workflows | logs, metrics, traces, workflows | `account_id`, bearer token; `url` defaults to `https://api.cloudflare.com/client/v4`; optional `r2` with `access_key_id` and `secret_access_key` (an R2 API token) for R2 logs |
  | `aws` | PostgreSQL through a `sonda-sql-relay` function (data), CloudWatch Logs Insights, Application Load Balancer access logs in S3, CloudWatch metrics and alarms, ECS, ECR, RDS, ElastiCache, ACM, Lambda, EKS, ELB, Secrets Manager (metadata), EC2 and Route 53 Resolver network settings, Auto Scaling, CloudWatch Logs log groups (metadata), S3 bucket versioning and lifecycle, AWS Backup vaults | logs, metrics, workloads, images, resources | `region`, `credentials` (`default` or `identity`), `role_arn` (optional with `default`) + `external_id`, `max_scan_bytes` (default 10 GB) |
  | `tempo` | Grafana Tempo | traces | `url`, auth, headers |
  | `kubernetes` | Kubernetes API server | workloads | `url`, bearer token; without `url`, the pod's service account (in-cluster); optional `argocd_namespace` where Argo CD Applications live |
  | `grafana` | Grafana-managed alerting, dashboards | alerts, dashboards (server-wide) | `url`, auth, headers |
  | `vercel` | Vercel Observability events | logs | `team_id` (`team_…`, not the slug), bearer token; `url` defaults to `https://api.vercel.com` |
  | `contember` | Contember Content API | data | `url` (engine base URL), bearer API key, headers |
  | `fly` | Fly.io Machines API | workloads | bearer token (a read-only organization token); `url` defaults to `https://api.machines.dev` |
  | `betterstack` | Better Stack error tracking (Errors and Telemetry APIs) | errors | bearer token, optional `team_id` (`t123`); `url` defaults to `https://errors.betterstack.com`, `telemetry_url` to `https://telemetry.betterstack.com` |

  Auth is `none`, `bearer`, `basic` or `eks` (`cluster` and `aws_source`: an EKS token signed
  with the credentials of that aws source). Extra headers carry e.g. `X-Scope-OrgID` for
  multi-tenant Loki, Mimir or Tempo. `ca_file` (any source with a `url`) names PEM certificates
  the server certificate must chain to, instead of the system roots. AWS has no URL, auth or
  headers: with `credentials: default`, credentials come from the default credential chain
  (IRSA, environment, profile), or from assuming `role_arn` with it; with
  `credentials: identity`, Sonda assumes `role_arn` with a token of its own identity.
- **Sonda's identity** (optional `identity` section): `issuer`, the public https URL of this
  Sonda. Sonda then serves an OIDC discovery document and signs tokens of its own workload
  identity (section 4).
- **Grafana** (optional): base URL and a datasource UID per source. Used only to build Explore
  links in responses. Sonda queries Grafana only through a `grafana` source, for alerts and
  dashboards.
- **Project**: a product whose services may run on several platforms. Has a description and
  services. Identities are granted access per project.
- **Service**: a logical application in one project. Has a description, an optional repository,
  environments and signals. Service names are unique across projects, so queries, audit records
  and result handles address a service by name alone.
- **Environment**: per service, maps each capability to a source and a binding. The binding is
  the scope. Its fields depend on the source type; fields of another type are rejected.

  | Capability | Source type | Binding |
  |---|---|---|
  | `errors` | `sentry` | `project` + Sentry `environment`, optional `query` |
  | `errors` | `betterstack` | `application` (numeric ID) + the `environment` the SDK reports; no `query` |
  | `logs` | `loki` | `selector`, e.g. `{app="engine", namespace="prod"}`; optional `max_range` and `heavy_range`, which replace `log_max_range` and `log_heavy_range` of `limits` (section 5) |
  | `logs` | `cloudflare` | `script` (Worker script name); or R2 objects: `bucket` + `prefix` (required, no leading `/`, ends with `/`, no `.` or `..` segment, no `*`), which need the source's `r2` block |
  | `logs` | `aws` | `log_groups`: 1 to 50 unique, exact names (not ARNs), no `*`, and optional `aggregate_fields` (section 6, Logs Insights); or the access logs of one Application Load Balancer: `bucket`, optional `prefix` and `load_balancer` (its ARN, in the source's region) |
  | `logs` | `vercel` | `project` (the ID `prj_…`; Vercel returns nothing for a name) + Vercel `environment`, e.g. `production`, `preview` |
  | `metrics` | `prometheus` | `selector`, e.g. `{job="engine", namespace="prod"}` |
  | `metrics` | `cloudflare` | `script`; optional `durable_object_namespaces`, `d1_databases`, `queues`, `r2_buckets` (resource name → ID) |
  | `metrics` | `aws` | `namespace` + `dimensions` (1 to 10; a value or a list of values, at most 20 combinations); a namespace the application publishes may omit `dimensions`, which binds the whole namespace |
  | `traces` | `tempo` | `service` (`resource.service.name`) |
  | `traces` | `cloudflare` | `script` |
  | `traces` | `sentry` | `project` + Sentry `environment` |
  | `workloads` | `kubernetes` | `namespace` + `labels` (1 or more exact `key: value` pairs, values not empty); or `nodes: true` alone, for a service that stands for the cluster's nodes |
  | `workloads` | `aws` | ECS `cluster` + `service`: names, not ARNs |
  | `workloads` | `fly` | `app`: the Fly.io app name |
  | `images` | `aws` | `repositories`: 1 to 20 unique ECR repository names in the source's region, not ARNs or URIs |
  | `resources` | `aws` | any of `rds_clusters`, `rds_instances` (standalone instances), `elasticache` (replication group IDs), `certificates` (ACM certificate ARNs in the source's region), `lambdas` (function names), `eks_clusters`, `load_balancers` (ARNs of Application or Network Load Balancers in the source's region), `rds_cluster_parameter_groups`, `rds_parameter_groups`, `eks_access_entries` (cluster names), `secrets` (names), `security_groups` (`sg-…`), `vpcs` (`vpc-…`), `ecr_repositories`, `alarms` (CloudWatch alarm names), `autoscaling_groups`, `log_groups` (CloudWatch Logs log group names), `s3_buckets` (S3 bucket names in the source's region), `backup_vaults` (AWS Backup vault names in the source's account and region): at least one entry, each list unique and at most 20 long (certificates and alarms 50), exact identifiers (RDS and ElastiCache lowercase, as AWS stores them), no ARNs except certificates and load balancers |
  | `workflows` | `cloudflare` | `script`: the Worker script whose Workflows the service sees |
  | `alerts` | `prometheus`, `grafana` | `selector` over the alert and rule labels, e.g. `{service="engine"}`; optional `loki_source`, a loki source whose ruler is read too |
  | `data` | `contember` | `project` + `stage` (default `live`), optional `entities` allow list, `allow_fields` (entity → its readable fields) and `deny_fields` (`Entity.field` or `*.field`) |
  | `data` | `aws` | `sql_function` (a `sonda-sql-relay` Lambda function name in the source's region) + `database`; needs the `identity` section |
  | `audit` | `aws` | `source` only: the whole account of the source's credentials, in its region |
  | `costs` | `aws` | `source` only: the costs and budgets of the account of the source's credentials |

- **Dialect**: each binding has the query dialect of its native query endpoint: `logql`,
  `promql`, `traceql`, `cloudflare-query`, `cloudflare-metric`, `r2-object`, `logs-insights`,
  `alb-access-log`, `cloudwatch-metric`, `sentry-search`, `betterstack-search`, `vercel-kql`,
  `contember-graphql`, `postgres-sql`. `describe` returns it per capability with the source type. For errors it
  is the syntax of the search query: `sentry-search` or `betterstack-search`.
- **Signal**: a named metrics query stored without scope, in the native dialect of the
  service's metrics backend. For Prometheus it is a PromQL string, e.g. `error_rate`; Sonda
  injects the environment selector the same way as for native queries. For Cloudflare and
  CloudWatch it is a mapping (`{metric: errors, by: [status]}`,
  `{metric: CPUUtilization, stat: Average}`). All metrics environments of a service with
  signals must use the same source type.
- **Identity**: an agent service account. Authenticated by its own bearer token or by one of those
  its linked person approved for the CLI; all open the same grants. The identity store
  keeps only the SHA-256 of a token. Managed in the admin UI (section 11), not in the config.
- **Grant**: one `(project, environment, capability)`. It covers every service of the project
  that configures the capability in that environment, including services added to the project
  later. It never covers another environment or capability. Capabilities: `errors`, `logs`,
  `metrics`, `traces`, `workloads`, `images`, `resources`, `alerts`, `workflows`, `data`,
  `audit`, `costs`, and the server-wide `handshake` and `dashboards`, which name no project,
  service or environment and are each opened only by a grant of exactly that capability. `data`
  is never implied by another
  grant, and it is granted per service instead of per project: a `data` grant names one
  service environment and opens only its data binding. A native query requires the same capability as the structured tool for
  that signal type. A `traces` grant also makes the project's spans visible in full inside
  traces fetched through other services (section 8). A grant for a project or capability that
  is no longer configured has no effect.
- **Wildcard grant**: `*` as the project, environment or capability of a project grant matches
  every value in that position, matched on each request, so it also covers projects,
  environments and capabilities configured later. Positions match independently: a wildcard
  never widens another position. It never covers `data`, `handshake` or `dashboards`, the `*`
  capability never covers `audit` or `costs` (a grant must name them, also with `*` as project
  or environment), and a `data` grant takes no wildcard. `*` is reserved as a project and
  environment name.
- **Limits**: server defaults from the config plus per-identity overrides from the store. The
  overrides of the first limits are columns of `identities`; `max_metric_points`, added later,
  is in `identity_limit_overrides`, because the store has no migrations. An older Sonda ignores
  that table: it applies the server default, keeps the row when it saves the identity, and
  deleting the identity deletes the row (foreign key cascade). The data limits
  (`data_max_rows`, `data_max_depth`, `data_max_fields`, `data_max_query_bytes`) have no
  overrides yet. `log_max_range` and `log_heavy_range` are the defaults of the Loki bindings and
  have no per-identity overrides either.

### Example configuration

```yaml
admin:
  token: "${SONDA_ADMIN_TOKEN}"

sources:
  sentry:
    type: sentry
    url: https://sentry.io
    org: acme
    auth: { type: bearer, token: "${SENTRY_TOKEN}" }
  loki-prod:
    type: loki
    url: http://loki-gateway.monitoring.svc:3100
    auth: { type: none }
    headers: { X-Scope-OrgID: prod }
    grafana_datasource_uid: loki-prod
  prom-prod:
    type: prometheus
    url: https://prometheus-prod-01-eu-west-0.grafana.net/api/prom
    auth: { type: basic, username: "123456", password: "${GRAFANA_CLOUD_METRICS_TOKEN}" }
    grafana_datasource_uid: prom-prod
  tempo-prod:
    type: tempo
    url: http://tempo.monitoring.svc:3200
    headers: { X-Scope-OrgID: prod }
    grafana_datasource_uid: tempo-prod
  cloudflare:
    type: cloudflare
    account_id: "${CF_ACCOUNT_ID}"
    auth: { type: bearer, token: "${CF_API_TOKEN}" }
  aws-prod:
    type: aws
    region: eu-west-1
    role_arn: "${SONDA_AWS_ROLE_ARN}"
    max_scan_bytes: 10GB

grafana:
  url: https://grafana.example.com

projects:
  engine:
    description: Content engine
    services:
      engine-api:
        description: GraphQL API of the content engine
        repository: github.com/acme/engine
        environments:
          production:
            errors:  { source: sentry, project: engine, environment: production }
            logs:    { source: loki-prod, selector: '{app="engine", namespace="prod"}' }
            metrics: { source: prom-prod, selector: '{job="engine", namespace="prod"}' }
            traces:  { source: tempo-prod, service: engine-api }
        signals:
          error_rate: sum(rate(http_requests_total{code=~"5.."}[5m])) / sum(rate(http_requests_total[5m]))
          p95_latency: histogram_quantile(0.95, sum by (le) (rate(http_request_duration_seconds_bucket[5m])))
      web-worker:
        environments:
          production:
            logs:    { source: cloudflare, script: web-worker }
            metrics: { source: cloudflare, script: web-worker }
            traces:  { source: cloudflare, script: web-worker }
        signals:
          errors: { metric: errors, by: [status] }
      engine-db:
        environments:
          production:
            logs:    { source: aws-prod, log_groups: [/aws/rds/cluster/engine/postgresql] }
            metrics: { source: aws-prod, namespace: AWS/RDS, dimensions: { DBClusterIdentifier: engine } }
        signals:
          cpu: { metric: CPUUtilization, stat: Average }

limits:
  max_range: 7d
  max_log_lines: 500
  max_response_bytes: 65536
  query_timeout: 30s
  concurrent_queries: 4
  requests_per_minute: 60
  max_metric_points: 60
  log_max_range: 3h
  log_heavy_range: 2h
```

Config validation at startup fails on: unknown fields, unknown source references, a project
without services, a service name used in two projects, environment variables that are unset
(an empty or unset `NAME` falls back to the file named by `NAME_FILE`; an unreadable file
fails), source URLs with a fragment or with `@` after the authority (an unencoded password), a
`grafana.url` with credentials or a query, a service `repository` with a password, an http(s)
username, a query or a fragment, a source type not allowed for the capability, binding fields of another
source type, unparsable selectors or signals, selectors without an `=` or `=~` matcher that
rejects the empty value (e.g. `{job!=""}` selects nearly everything), log group lists that are
empty, longer than 50, duplicated, or contain `*` or ARNs, CloudWatch bindings with an empty
or longer than 10 dimension map, or without dimensions on a namespace AWS publishes (`AWS/…`,
`ECS/ContainerInsights`, `CWAgent`, …),
an `r2` block without both keys or on a source whose `account_id` is not 32 hex characters, an
R2 logs binding with `script` too, without the `r2` block or with an invalid bucket or prefix,
signals whose form does not match the metrics backend, an alerts `loki_source` that is not a
loki source, data bindings without a valid project
slug, with `deny_fields` not in `Entity.field` or `*.field` form, or with `allow_fields` that are
empty or name an entity missing in `entities`, a Contember source without
a bearer key, a Better Stack source without a bearer token or with a `team_id` not like `t123`,
Better Stack errors bindings without a numeric `application` or with `project` or `query`, a
`max_metric_points` that is not positive or above 11,000, and an admin token shorter than 32
characters. Credentials written into the file
instead of referenced (tokens, passwords, the admin token, credential headers, URL passwords, a
password in `server.database`) only warn: `check` prints the warnings and `serve` logs them.
The full example is `sonda.example.yaml`.

## 3. Components

```text
cmd/sonda-server   main: load config, open the database, start HTTP server and admin UI
cmd/sonda          CLI: thin HTTP client over the api package

api/               request/response types shared by server and CLI (public package)
internal/client    HTTP client used by the CLI
internal/config    YAML loading, env expansion, validation → typed Config
internal/identities  identity and grant types, Store interface
internal/token     bearer tokens and the CLI's request to approve one; shared by server and CLI
internal/authz     token → Identity; (Identity, service, env, capability) → Scope or error; trace visibility
internal/policy    query scoping per dialect; backend-neutral filters; time range and step
internal/logql     LogQL lexer that finds and rewrites stream selectors
internal/traceql   TraceQL lexer that finds and rewrites spanset filters
internal/insights  Logs Insights lexer that splits a query into stages and their field references
internal/gqlguard  GraphQL checker for the Contember Content API: normalizes and validates a query against the role's schema
internal/telemetry backend-neutral records: log streams, spans, trace summaries, structured metric queries
internal/issuer    OIDC issuer of Sonda's own identity: signing keys, discovery, JWKS, tokens
internal/handshake TLS and SSH handshake and JWKS reader for public hosts: host, port and URL parsing, the public address check, timeouts
internal/connector
  upstream/        HTTP client per source: auth, headers, error mapping
  awsauth/         AWS configuration per aws source (default chain or Sonda's identity), EKS tokens
  sentry/          Sentry REST client: issues, events, releases, spans
  loki/            Loki HTTP API client
  prometheus/      Prometheus HTTP API client (prometheus/client_golang)
  cloudflare/      Workers Observability, GraphQL Analytics, Workflows and R2 (S3 API, aws-sdk-go-v2) client
  aws/             CloudWatch Logs, CloudWatch, ECS, ECR, RDS, ElastiCache, ACM, Lambda and EKS client (aws-sdk-go-v2)
  tempo/           Tempo HTTP API client
  kubernetes/      Kubernetes API client: pods, controllers and the objects that select them, events, Argo CD Applications, nodes, metrics API
  alerting/        Prometheus-compatible alerts and rules API client (Prometheus, Mimir, Grafana, the Loki ruler)
  grafana/         Grafana dashboard client: dashboard, library panel and datasource name, never data
  vercel/          Vercel Observability events client: runtime logs
  fly/             Fly.io Machines API client: the Machines of one app
  betterstack/     Better Stack Errors and Telemetry API client: errors, releases, events
  contember/       Contember Content API client (introspection and checked queries)
internal/query     use cases: overview, errors, logs, metrics, traces, workloads, objects, images, resources, alerts, rules, workflows, data, dashboards, results; one backend per source type
internal/shape     grouping (Drain), redaction, truncation, series summaries, trace trees, source links
internal/audit     per-request record of service, environment and upstream queries
internal/store     SQLite or Postgres: identities (implements identities.Store), audit log, result handles, signing keys
internal/httpapi   routing, authentication, rate and concurrency limits, audit, JSON encoding
internal/admin     admin UI: sign-in, identity management, audit log viewer, signing keys
internal/signin    OAuth 2.1 client for people signing in to the admin UI: PKCE, token verification
```

Boundaries:

- `httpapi` parses requests into `api` types and calls `query`. Nothing reaches a connector
  without a scope from `authz`.
- `authz` is the only way to get a scope: `ErrorScope` (`SentryErrorScope`,
  `BetterStackErrorScope`), `LogScope`, `MetricScope`,
  `TraceScope`, `WorkloadScope`, `ImageScope`, `ResourceScope`, `AlertScope` (a `SelectorScope` with the rulers it applies to), `WorkflowScope` (a `CloudflareScope`), `DataScope` and `DashboardScope` (a `grafana` source), which resolve to one typed variant per source type (`SelectorScope`,
  `CloudflareScope`, `R2LogScope`, `LogGroupScope`, `CloudWatchMetricScope`, `TempoScope`, `VercelScope`, `KubernetesScope`, `ECSScope`, `FlyScope`, `ContemberScope`). Connector methods
  take a scope or a `policy` value, never a service name from the request. A usable scope
  cannot be built outside `authz` (fields are unexported; accessors return copies).
- `policy` is the only code that turns agent text into upstream query text.
- Connectors know nothing about identities or services. They execute scoped queries and return
  typed results, using `telemetry` types where several backends share a shape.
- `shape` turns connector results into compact responses. It has no I/O.
- `admin` writes identities only through `identities.Store` and accepts only grants for
  capabilities configured in the YAML file.

## 4. Connector contracts

Connectors are concrete clients, one per source type. The use cases in `query` reach them
through small backend interfaces, one per capability:

```go
type errorBackend interface {
	issues(ctx, r api.TimeRange, query string, limit int) (issueList, error)
	issue(ctx, id string) (issueFetch, error)
	releases(ctx, r api.TimeRange) ([]api.Release, error)
}
type logBackend interface {
	dialect() api.Dialect
	search(ctx, r api.TimeRange, f policy.LogFilter, limit int) (logSearch, error)
	query(ctx, r api.TimeRange, text string, limit int, step string) (logQuery, error)
	fields(ctx, r api.TimeRange) (api.LogFields, error)
}
type metricBackend interface {
	dialect() api.Dialect
	names(ctx, r api.TimeRange) ([]api.MetricInfo, error)
	query(ctx, r api.TimeRange, text string, step time.Duration) (metricQuery, error)
}
type traceBackend interface {
	dialect() api.Dialect
	search(ctx, r api.TimeRange, f policy.TraceFilter, limit int) (traceSearch, error)
	query(ctx, r api.TimeRange, text string, limit int) (traceSearch, error)
	trace(ctx, r api.TimeRange, id string) (traceFetch, error)
}
type workloadBackend interface {
	workloads(ctx, r api.TimeRange) (workloadState, error)
	objects(ctx) (objectState, error)
}
type dataBackend interface {
	dialect() api.Dialect
	schema(ctx) (*gqlguard.Schema, gqlguard.Rules, error)
	query(ctx, text string, variables json.RawMessage) (dataQuery, error)
}
```

An implementation lives in `query/<capability>_<backend>.go`. It binds the typed scope and the
client, calls `policy` to scope agent text, records each upstream query for the audit log, and
returns the source link. The shared parts stay in the use cases: range, limits, `where`
parsing, redaction, Drain grouping, result handles, truncation and `meta`.

```go
// sentry.Client
ListIssues(ctx, scope authz.SentryErrorScope, r api.TimeRange, query, sort string, limit int) ([]Issue, error)
GetIssue(ctx, scope authz.SentryErrorScope, id string) (Issue, error)
LatestEvent(ctx, scope authz.SentryErrorScope, id string) (Event, error)
Releases(ctx, scope authz.SentryErrorScope, limit int) ([]Release, error)

// loki.Client
Lines(ctx, q policy.LogQL, r api.TimeRange, limit int) ([]telemetry.LogStream, error)
Matrix(ctx, q policy.LogQL, r api.TimeRange, step time.Duration) (model.Matrix, error)
Instant(ctx, q policy.LogQL, at time.Time) (model.Vector, error)
Series(ctx, scope authz.SelectorScope, r api.TimeRange) ([]map[string]string, error)
DetectedFields(ctx, scope authz.SelectorScope, r api.TimeRange) ([]Field, error)

// prometheus.Client
QueryRange(ctx, q policy.PromQL, r api.TimeRange, step time.Duration) (model.Matrix, error)
MetricNames(ctx, scope authz.SelectorScope, r api.TimeRange) ([]string, error)
Metadata(ctx) (map[string][]v1.Metadata, error)
```

| Client | Upstream calls | Input |
|---|---|---|
| `cloudflare` | `POST /accounts/{account}/workers/observability/telemetry/query` (events, calculations, invocations, traces), `…/telemetry/keys`, `POST /graphql`; `GET /accounts/{account}/workflows`, `…/workflows/{name}/instances`, `…/instances/{id}`; R2 S3 API `ListObjectsV2`, `GetObject` | `policy` Cloudflare query, `CloudflareScope`, `telemetry.CloudflareMetricQuery`, `policy.WorkflowName`, `policy.WorkflowInstanceID`, `R2LogScope` with a `policy` R2 key or prefix |
| `aws` | Logs: `StartQuery`, `GetQueryResults`, `StopQuery`, `ListLogGroupsForQuery`, `GetLogGroupFields`. Load balancer access logs: S3 `ListObjectsV2`, `GetObject`. Metrics: `GetMetricData`, `ListMetrics`. ECS: `DescribeServices`, `ListTasks`, `DescribeTasks`, `DescribeTaskDefinition`. ECR: `DescribeImages`, `DescribeImageScanFindings`, `BatchGetImage` (manifests, never layers). RDS: `DescribeDBClusters`, `DescribeDBInstances`, `DescribeDBEngineVersions`, `DescribeDBMajorEngineVersions`, `DescribePendingMaintenanceActions`, `DescribeDBClusterSnapshots`, `DescribeDBSnapshots`, `DescribeEvents`. ElastiCache: `DescribeReplicationGroups`, `DescribeCacheClusters`, `DescribeCacheEngineVersions`, `DescribeUpdateActions`. ACM: `DescribeCertificate`. Lambda: `GetFunctionConfiguration`. EKS: `DescribeCluster`, `ListAddons`, `DescribeAddon`, `DescribeAddonVersions`, `DescribeClusterVersions`. STS: `GetCallerIdentity` | `policy` Insights query, access log query and CloudWatch metric, `LogGroupScope`, `ALBLogScope`, `CloudWatchMetricScope`, `ECSScope`, `ImageScope`, `ResourceScope` |
| `tempo` | `GET /api/search`, `GET /api/v2/traces/{id}` | `policy` TraceQL, trace ID |
| `vercel` | `POST /v1/observability/events` (event `vercel.log`) | `policy` Vercel query, `VercelScope` |
| `fly` | `GET /v1/apps/{app}/machines` | `FlyScope` |
| `contember` | `POST /content/{project}/{stage}`: introspection, and queries without variables | `ContemberScope`, `policy.ContemberGraphQL` |
| `grafana` | `GET /api/dashboards/uid/{uid}`, `/api/library-elements/{uid}`, `/api/datasources/uid/{uid}` | `DashboardScope`, a UID checked against Grafana's charset |
| `betterstack` | Errors API: `GET /api/v6/applications/{application}/errors`, `…/errors/{id}`, `GET /api/v2/releases`. Telemetry API: `POST /api/v3/query` with a fixed SQL | `BetterStackErrorScope`, the agent's search text as a parameter |

- `policy` values (`policy.LogQL`, `policy.PromQL`, `policy.TraceQL`, the Cloudflare query,
  the Insights query, the CloudWatch metric, the Vercel query, `policy.ContemberGraphQL`) can only be constructed by `policy`. A connector
  cannot receive raw agent text.
- Metadata calls are scoped. Loki and Prometheus pass the scope selector as `match[]` /
  `query`; without it, an agent would see names of other services. Loki labels come from the
  `series` endpoint, which is scoped by design; the `labels` endpoint is not used. Prometheus
  `metadata` is not scoped, so it is only used to look up names returned by the scoped
  `label/__name__/values` call. Cloudflare `keys` carries the script filter. CloudWatch
  `GetLogGroupFields` is called per scoped log group, `ListMetrics` with the scope's namespace
  and dimensions. Cloudflare metric names are a fixed catalog. Vercel log fields are a fixed
  list, because Vercel has no endpoint for the fields seen in a range.
- Lookups by ID are fetched unscoped and checked before anything is returned: a Sentry issue
  must be of the scope's project, a Better Stack error of the scope's application and seen in
  its environment, a trace must contain a span of the service (section 8).
- One shared HTTP client per source (`upstream`) applies auth and extra headers, for Cloudflare
  too, and only to requests to the source's own origins (the URL, and for Better Stack also the
  Telemetry URL), so a redirect never carries them to another host. Connectors do not know
  how a source authenticates. The AWS connector uses the SDK with the configuration from `awsauth`, one per aws source, which EKS tokens share.
- A new backend adds a client, a `policy` scoping function and backend implementations in
  `query`. No generic plugin system.

### Loki, Prometheus and Tempo specifics

- Endpoints used: Prometheus `query_range`, `label/__name__/values`, `metadata`; Loki
  `query_range`, `query`, `series`, `detected_fields` (skipped on Loki versions without it),
  and the ruler's alerts and rules for a `loki_source` (Alerts specifics);
  Tempo `api/search` (always with `start` and `end`; without them Tempo searches only recent
  data) and `api/v2/traces/{id}`.
- Read-only credentials: Grafana Cloud access policy tokens with `logs:read` / `metrics:read` /
  `traces:read`. Self-hosted backends without auth must be reachable only from Sonda's network.

### Sentry specifics

- Issues are listed by the organization endpoint (`/api/0/organizations/{org}/issues/`) with the
  numeric project ID as the `project` parameter, resolved once from the slug. The project
  endpoint (`/api/0/projects/{org}/{project}/issues/`) ignores `start` and `end`: it returned
  issues last seen outside the range, with counts not limited to it. A `project:` term in the
  query text cannot widen the parameter; Sentry rejects a project that is not selected.
- Lookups by ID (`GetIssue`) fetch first, then check that the issue's project equals the scope's
  project. Otherwise return `not_found`, not `forbidden`. IDs must be numeric.
- The environment grant also holds for single issues: the latest event is fetched with the
  scope's environment, and an issue without events there is `not_found`.
- List results are filtered by project slug again, as defense in depth.
- An errors binding may add `query`, Sentry search terms for services that share a project.
  They go before the agent's query in every issue search and in the event search of a single
  issue. Issue search has no `OR` (Sentry rejects it), so all terms are ANDed and the agent can
  only narrow them; an unbalanced quote is rejected by Sentry, and the scope's terms come first
  so they cannot end up inside one. An issue without matching events is `not_found`. List
  counts cover the matching events in the range; the totals of a single issue and the releases
  are project-wide.
- Verified against sentry.io: a `project:` or `environment:` term in the agent's query combines
  with the endpoint's project and the `environment` parameter by AND; it cannot widen them.
- Required token scopes: `org:read`, `project:read`, `event:read`, `project:releases`.
- Spans: `GET /api/0/organizations/{org}/events/?dataset=spans` with `projectSlug` and
  `environment`, which Sentry ANDs with the query text (the project goes into the request
  meta, the environment into the filter). Every returned span must have the scope's project
  and environment; one outside them fails the request with `internal`. A search reads the 500
  newest matching spans, groups them into traces (at most 3 matched spans each), and names each
  trace by its root transaction from a second query `is_transaction:true trace:[…]` across all
  projects (`project=-1`). Trace by ID is `trace:<id>` across all projects, at most 2000
  spans; the trace must contain a span of the scope's project in the scope's environment.

### Better Stack specifics

- Better Stack ingests events from Sentry SDKs but has no Sentry-compatible read API. Sonda
  reads its own: the Errors API (`url`) and the Telemetry query API (`telemetry_url`).
  `team_id`, when set, goes to every call that takes it (not to releases, which have none).
- List: `GET /api/v6/applications/{application}/errors` with `state=unresolved`, `from`, `to`,
  `environment`, `order_by=exceptions_count` and the agent's `query`. Sonda asks for page
  numbers until the limit or a null `pagination.next`, at most 5 pages; it never follows the
  link itself. Counts and users cover the range. An error without the binding's application,
  or without its environment in `environments`, is dropped.
- Lookup by ID (letters and digits): an error of another application, or never seen in the
  binding's environment, is `not_found`, the same as a missing one.
- Latest event: there is no events endpoint per error. Sonda sends `POST /api/v3/query` with
  `source_id` = the application, `source_type` = `exceptions`, the fixed query
  `SELECT dt, raw FROM {{source}} WHERE dt >= {{start_time}} AND dt < {{end_time}} ORDER BY dt DESC`,
  `start_time` 24 hours before the error's last occurrence, limit 100. Sonda sends no
  `end_time`, as in a request verified against the API, so `{{end_time}}` is now. `dt` is
  `YYYY-MM-DD HH:MM:SS.mmm` in UTC, `raw` the Sentry protocol event as JSON text (an object is
  read too). Sonda skips rows it cannot read,
  keeps events whose `environment` equals the binding's, and returns the newest that matches
  the error strictly, because events carry no group ID: the outermost exception has the error's
  type and exactly its message, and, when the error has a call site, the raise frame (the newest
  in-app frame, else the newest frame) has the call site's function and file (relative or
  absolute path), comparing only those the error has. An event without an exception never
  matches. So the latest event can be missing: when no row matches (also for exception groups,
  if Better Stack titles them by a child exception), or when other errors or environments
  occurred often enough since that the error's events are not among the 100 newest rows of the
  application.
  A failing Telemetry query fails `sonda error` as a whole, like a failing Errors API call.
- Mapping: the title is `type: message`, the culprit `file in function`; there is no short ID
  or level. The API returns counts for lists only, so `count` and `users` of a single error are
  0. Event tags get the event's `environment`, `level` and `server_name`, as Sentry shows them,
  unless the SDK sent a tag of that name.
- Releases: `GET /api/v2/releases` with `application_id`, `environment[]`, and the range, which
  Better Stack applies to `first_seen_at`. Each release must have the application and the
  environment. Better Stack records no deploy time.
- `--query` (`betterstack-search`) is Better Stack's case-insensitive substring match on the
  type or message, sent as a parameter. It is not a binding field: it cannot isolate a service,
  so services bound to the same application and environment see the same errors.

### Kubernetes specifics

- Endpoints used: `GET /api/v1/namespaces/{ns}/pods` and
  `/apis/apps/v1/namespaces/{ns}/replicasets` with `labelSelector` built from the binding's
  labels, and `/api/v1/namespaces/{ns}/events` without one, each paged with `limit` and
  `continue`. Lists stop at 500 pods, 500 ReplicaSets and 2000 events and mark the response
  `truncated`.
- Every returned pod and ReplicaSet is checked against the namespace and every label; one
  outside them fails the request with `internal`. Events carry no labels, so `query` keeps only
  events of the scope's pods and ReplicaSets, the Deployments that own those ReplicaSets, and
  pods named `<ReplicaSet>-<5 characters>`. The last rule keeps events of crashed pods that no
  longer exist; the fixed suffix length keeps out pods of a longer ReplicaSet name.
- Pods and rollouts are the current state, whatever the range; events are those overlapping
  the range. Kubernetes keeps events for about an hour by default (`--event-ttl`).
- Each container reports `digest`, the manifest digest of the image it runs, taken from
  `status.containerStatuses[].imageID` (`<repository>@sha256:…`, with or without the
  `docker-pullable://` prefix). It is the image the node actually pulled, so pods of one tag can
  report different digests. An `imageID` without a repository is the ID of the image
  configuration, which no registry knows, and yields no digest.
- Usage: `GET /apis/metrics.k8s.io/v1beta1/namespaces/{ns}/pods` with the scope's label
  selector, joined to the scope's pods by name (pod metrics need not carry labels; metrics of
  other pods are never used). A cluster without the metrics API, or a 403 or 503 from it,
  leaves `usage` out instead of failing the request.
- Objects (`GET …/workloads/objects`): Deployments, StatefulSets, DaemonSets, Jobs, CronJobs,
  HorizontalPodAutoscalers (`autoscaling/v2`), PodDisruptionBudgets, Services, EndpointSlices,
  Ingresses, NetworkPolicies and, when present, Traefik IngressRoutes and Middlewares of the
  namespace, each listed without a selector (at most 500 per kind, then `truncated`) and checked
  against the namespace. Sonda keeps:
  - controllers whose pod template carries every scope label (Jobs: the 20 newest);
  - Services with a non-empty selector that matches one of those templates or a scoped pod,
    with ready and not-ready endpoints counted from their EndpointSlices;
  - of each Ingress, only the rules whose backend is one of those Services, and only the TLS
    hosts of those rules;
  - when the cluster has Traefik's CRDs (`traefik.io/v1alpha1`), of each IngressRoute only the
    routes with a backend of kind `Service` (or no kind) in the namespace that is one of those
    Services, and of each route only those backends: its index in `spec.routes`, priority,
    middleware references, the IngressRoute's entry points and the names of its TLS secret and
    certificate resolver. Match rules are not decoded or returned: header and query matchers
    can compare requests with shared secrets, and no redaction of the rule language is
    complete. The Middlewares of the namespace that those routes, or the kept Ingresses through the
    `traefik.ingress.kubernetes.io/router.middlewares` annotation, reference are listed with
    their types only (the keys of `spec`, e.g. `headers`, `ipAllowList`); their settings and
    annotations, which can hold header values, IP ranges and Secret references, are not
    decoded. References resolve as in Traefik: `<namespace>-<name>@kubernetescrd` names a CRD
    Middleware and is matched by the bound namespace's prefix (a hyphenated namespace makes it
    ambiguous, as in Traefik), other providers are left out, and a route's unqualified
    reference is in its `namespace` or the route's. A `chain` Middleware is listed, the
    Middlewares it chains are not followed. Each of the two lists is optional on its own: a
    404, 403 or 503 leaves it empty instead of failing the request;
  - NetworkPolicies and PodDisruptionBudgets whose selector matches those pods (an empty pod
    selector matches all pods, so a namespace-wide policy is shown);
  - autoscalers whose target is one of the controllers;
  - the ConfigMaps the templates mount or read variables from, fetched by name (at most 20),
    keys only; a missing one is reported as `missing`;
  - with `argocd_namespace`, the Applications whose `status.resources` hold one of the
    controllers in the namespace: sync and health, revision, last operation and conditions, and
    of the resources only the service's own objects. An Application that also manages objects
    of other services or namespaces is `shared`: its sync and health are computed from the
    service's own resources, and its health message, operation message and conditions, which
    may name other services, are left out. Of `spec.sources`, or `spec.source` when it is
    empty (as Argo CD reads them), only the repository URL, path, chart, target revision and
    ref are decoded, and the URL loses its user info, query and fragment without being parsed;
    Helm values and parameters, kustomize and plugin settings are not.
  Containers are described with image, requests and limits, ports, probes (an exec probe's
  command is left out), and variable names: plain ones in `env`, those from a Secret in
  `secretEnv`, and `envFrom` sources by name. `envRefs` maps a variable taken from a key to
  `Secret/<name>:<key>` or `ConfigMap/<name>:<key>`. Env values are not decoded.
- Nodes (`nodes: true`): `GET /api/v1/nodes`, node usage from the metrics API (optional as for
  pods) and node events from `GET /api/v1/namespaces/default/events` with
  `fieldSelector=involvedObject.kind=Node`, checked again. A node reports readiness, the
  conditions not in their healthy state, instance type, zone, node group, capacity type,
  versions, allocatable CPU, memory and pods, and taints. Such a service has no objects.
- In-cluster: without `url`, the source connects to `KUBERNETES_SERVICE_HOST`/`PORT`, trusts the
  mounted `ca.crt` and reads the mounted service account token on every request, because the
  kubelet rotates it. With `url`, a bearer token is required (a service account token secret
  works for EKS) and `ca_file` names the cluster CA.

### ECS specifics

- A `workloads` binding on an `aws` source names an ECS `cluster` and `service`. Sonda calls
  `DescribeServices` for the service, and `ListTasks` with `serviceName` and
  `desiredStatus: RUNNING` (100 per page, at most 500 tasks, then `truncated`), then
  `DescribeTasks` in chunks of 100. Every task must belong to the scope's cluster and have the
  group `service:<service>`, and the described service must be the scope's; anything else
  fails the request with `internal`.
- The response has the shape of Kubernetes workloads:
  - a running task is a pod: its ID, `lastStatus` as the phase, ready when running and not
    `UNHEALTHY`, the deployment that started it as its owner, and its containers with image,
    `imageDigest` (`digest`), state and reason;
  - a deployment of the service is a rollout: its ID, the task definition `family:revision` as
    the revision, desired and running counts and the rollout state. The images of a rollout
    are in the task definition, which Sonda does not read, so `images` is empty;
  - a service event is an event of `Service/<service>` in the range. ECS keeps the last 100
    events and gives them no severity, so all are `Normal` and do not count as warnings.
- A container that is still starting (`PENDING`, `PROVISIONING`, `ACTIVATING`) is `waiting`
  without a reason, like Kubernetes' `ContainerCreating`, so a normal deploy is not reported
  as a problem.
- Recently stopped tasks are in `stoppedTasks`, apart from the pods: without them a task killed
  for lack of memory could not be told from any other stop, because the service events do not
  say why a container exited. Sonda lists them like the running ones, with `desiredStatus:
  STOPPED`, the same bound and the same checks, and returns the newest 50 of those it read
  (more is `truncated`; ECS lists in no stated order, so above 500 newer ones can be missing),
  tasks still stopping first: ID, `lastStatus`,
  deployment, task definition revision, start and stop time, `stopCode`, `stoppedReason`, and
  per container `exitCode` and `reason`, both reasons redacted. A container out of memory has
  exit code 137 and the reason `OutOfMemoryError: …`.
  - ECS keeps stopped tasks for about an hour, so the list does not depend on the range and an
    empty one says nothing about earlier stops.
  - A listed task that ECS no longer describes sets `truncated`, as for running tasks.
  - They are not pods and do not count in the overview: a deploy or a scale-in stops tasks of a
    healthy service. They are read after the running ones, so a task that stops meanwhile is
    not lost, and it is only in `stoppedTasks`.
- Objects: the service (desired and running count, launch type or capacity providers, deployment
  settings, load balancers, network settings, whether execute command is enabled) and the task
  definitions of its deployments (`DescribeTaskDefinition` with the ARN the service names; the
  answer must be that ARN). The connector keeps only family, revision, status, CPU and memory,
  network mode, compatibilities, role names and per container the image, CPU and memory, port
  mappings, the awslogs log group and the names of plain and secret variables. Values,
  `valueFrom` references, commands, Docker labels, other log options and repository
  credentials are dropped before anything else sees them.
- Verified with services on the ECS deployment controller. Services on the `CODE_DEPLOY` or
  `EXTERNAL` controllers were not tested; if their tasks carry another group, the post-check
  fails the request with `internal` rather than returning them.
- The source link opens the service's tasks in the ECS console.

### Fly.io specifics

- A `workloads` binding on a `fly` source names one `app`. Sonda calls only
  `GET /v1/apps/{app}/machines` on the Machines API, which returns the app's Machines without
  destroyed ones, in one page; Sonda shapes at most 500, then `truncated`. An unknown app is
  `not_found`.
- The response names no app, so the request path is the scope. Every Machine ID must have the
  Machine ID form, or the request fails with `upstream_error`. The token reads every app of the
  organization, so redirects are not followed (a 3xx is `upstream_error`), the source `url`
  may not have a query, and an error answer is reported by its status only: its body could
  echo the request or a Machine's config.
- The connector decodes only ID, name, state, region, the image reference (registry,
  repository, tag, digest), timestamps, the process group from the config metadata, health
  check name, status and output, and per event its type, status, source, time and exit code,
  OOM kill, requested stop and error texts (from `request.MonitorEvent.exit_event`, else
  `request.exit_event`, as Fly's own client reads them). The rest of the config (environment variables, files, mounts,
  services), image labels and the requests of launch and update events, which carry the whole
  config, are never decoded.
- The response has the shape of Kubernetes workloads:
  - a Machine is a pod with one container: its name, its state as the phase, the region as the
    node, `ProcessGroup/<group>` as the owner. It is ready when `started` and every health
    check passes; the failing checks are its reason and their output, redacted and then cut to
    300 bytes, the container's message. The latest `exit` or `crash` event is the container's
    last termination: `OOMKilled`, `Completed` for an `exit` Fly asked for or with exit code 0,
    `Error` otherwise. A `crash` is never `Completed`: Fly reports a start it refused (its host
    is out of memory) as a crash with exit code 0. The reason of a refused start is only in the
    free text of the exit, so that text is shown, redacted and then cut to 300 bytes, as the
    termination's message and in the event;
  - the Machines that run one image digest are a rollout, newest first. Fly has no deployment
    object; a rollout's time is the earliest last update of its Machines, an approximation of
    when the image was deployed;
  - a Machine event in the range is an event of `Machine/<id>`; a crash is a `Warning`, and so
    is an exit with a non-zero code or an OOM kill that Fly did not ask for. The Machine list
    carries only the last few events of each Machine (5 observed), so an older one is missing
    even when it is in the range.
- A stopped or suspended Machine is not ready. When its last exit, if any, was one Fly asked
  for, a clean one, or a crash before the range that it has started again after, it is at rest
  (autostop, a standby, likewise a `created` one) and the overview does not list it as a
  problem; one left stopped by a crash stays a problem while Fly still returns its exit or crash
  event (it keeps only recent events per Machine).
- Objects are not supported: a Machine's config holds its environment, which Sonda does not
  read.
- Logs are not read. The source link opens the app's Machines in the Fly.io dashboard.
- The Machine list and the `start`, `suspension` and `crash` events were checked against the
  live API; an OOM kill and `MonitorEvent` follow Fly's Machines API reference and client.

### ECR images specifics

- An `images` binding names ECR repositories in the account and region of its `aws` source.
  A request may name one of them (`repository`); without it, all of them are read.
- `GET …/images` lists images, newest push first, at most `limit` (default 20, maximum 100):
  - with `digest` (repeatable, `sha256:` + 64 hex characters, duplicates dropped),
    `DescribeImages` with the digest in each repository, at most 50 lookups per request. A
    digest a repository does not hold is left out, so the answer to "which running digests are
    in our registry" is the list itself;
  - without `digest`, `DescribeImages` pages through each repository. ECR returns images in no
    order, so Sonda reads up to 5000 per repository and sorts them; a longer repository makes
    the response `truncated`, and the newest image may be missing from it.
- `GET …/images/{digest}` finds the image in the repositories and adds the findings of its
  latest scan (`DescribeImageScanFindings`, up to 5000), most severe first, at most `limit`
  (default 100, maximum 1000). Basic scanning reports a finding per vulnerability with the
  package name and version; enhanced scanning (Amazon Inspector) one per vulnerable package,
  with the fixed version; an enhanced finding that is not about a package keeps its title as
  the ID, so the list matches the counts. An image that was never scanned has no `scan` and
  no findings; a scan that found nothing has `counts: {}`, and one without a result (in
  progress, failed) has no `counts`.
- **An index is not scanned.** An image pushed for several platforms, or by buildx with
  attestations (provenance, SBOM), is an OCI index or a Docker manifest list; ECR scans the
  image manifests it lists and answers `ScanNotFoundException` for the index. For an index
  (`imageManifestMediaType`), Sonda reads its manifest with `BatchGetImage`, leaves out
  attestation manifests (`vnd.docker.reference.type: attestation-manifest`) and nested indexes,
  and returns up to 16 image manifests as `platforms`, each with its digest, `os/arch[/variant]`
  (empty unless every part is a plain lowercase name) and scan; more make the response
  `truncated`. An index that lists no image manifest has `platforms: []`. The image detail of an index merges the
  findings of its platforms, each marked with its platform. The platform manifests and
  attestation manifests also appear in the list as untagged images of their own.
- **The image detail shows manifest annotations.** A version the build records, e.g.
  `buildx --annotation manifest:org.nodejs.version=…`, answers "which runtime does this image
  carry" without running it or reading its layers. The detail reads the manifest at the
  digest, and for an index each listed image manifest, with `BatchGetImage` and returns their
  `annotations` (sorted by key, marked untrusted; each value redacted by name and value, so
  a key such as `api-token` hides it whole): up to 32 per manifest, keys of the OCI shape
  (`[A-Za-z0-9._/-]`, up to 128 bytes), string values up to 256 bytes without control or
  format characters. Other entries are left out and make the response `truncated`, as does a
  manifest the registry will not hand out (e.g. an archived image) or that is not JSON: the
  annotations are an extra and never fail the detail. The image config (environment, labels)
  stays out: it is a blob, readable only with `GetDownloadUrlForLayer`.
- **Manifests that are not images are labelled.** buildx pushes attestation manifests next to
  an image and can export its build cache to the same repository; ECR fails their scans as
  unsupported, which would read as broken scanning. By `artifactMediaType`
  (`application/vnd.docker.attestation.manifest.v1+json`,
  `application/vnd.buildkit.cacheconfig.v0`) Sonda marks them `artifact: attestation` or
  `artifact: build-cache`, without a scan, and does not read their scans. They stay in the
  list.
- A bound repository that does not exist fails the request with `upstream_error`, also when
  another repository would answer: it is a configuration error, and a silent gap would read
  as "not in the registry".
- Each image carries its tags, push time, size, last recorded pull and the scan summary: status,
  completion time, the update time of the vulnerability database and counts per severity.
  Under registry-level scanning `DescribeImages` leaves the scan status out, so the summary of
  each listed image is read with `DescribeImageScanFindings` (one finding per page, the counts
  come with it), at most 8 images at once. A list of `limit` images thus makes up to `limit`
  such calls, plus one `BatchGetImage` and a call per platform for each index; any failed call
  fails the request.
  **A basic scan runs once, at push** (unless the repository rescans), so its findings are as
  old as `sourceUpdatedAt` and newer vulnerabilities do not appear. Matching image contents
  against current advisories is outside Sonda.
- **Scan summaries of listed images are cached.** ECR throttled `DescribeImageScanFindings`
  when listings of 100 images ran back to back, so each aws source keeps the summaries it read in
  memory, per repository and digest (a source reads one registry): a state that stays until a
  push or a rescan (`COMPLETE`, `ACTIVE`, `UNSUPPORTED_IMAGE`, `SCAN_ELIGIBILITY_EXPIRED`,
  `IMAGE_ARCHIVED`, `IMAGE_SIZE_EXCEEDED`) for 10 minutes, any other state (in progress,
  pending, failed, …) and an image never scanned for 30 seconds, at most 4096
  per source, the oldest stored dropped first. Concurrent reads of one digest share a call, so
  a platform manifest listed on its own and under its index is read once. Under
  repository-level scanning `DescribeImages` states the scan status and completion time; for an
  image the listing read, one that differs from the cached summary means a new scan and
  refreshes it (a platform manifest the listing did not read relies on the TTL). Under
  registry-level scanning it states neither, so a rescan shows in the list within 10 minutes. Failed calls are
  not cached, and the image detail always reads ECR. Each replica keeps its own cache; a
  restart empties it.
- Every returned image and scan must belong to the requested repository and digest; anything
  else fails the request with `internal`. Tags, scan descriptions and platforms (from the
  index manifest the pusher wrote) are marked untrusted; a listed digest that is not
  `sha256:` + 64 hex characters fails the request with `upstream_error`.
- The source link opens the repository in the ECR console.

### Resources specifics

- A `resources` binding names managed resources in the account and region of its `aws` source
  by exact identifier: DB clusters, standalone DB instances, ElastiCache replication groups,
  ACM certificates (by ARN, the only way ACM addresses them), Lambda functions and EKS clusters.
  Sonda never lists the resources of an account.
- `GET …/resources` reads every bound resource (at most 8 at once) and returns their current
  state; the range (default 24 hours) selects only the database events. Calls that name a
  resource carry its identifier, and every returned item must match it: a cluster, instance,
  replication group, certificate, function, add-on, snapshot, event or maintenance action of
  another resource fails the request with `internal`. A cluster member must report the bound
  cluster as its own, a cache member the bound replication group. A bound resource that does
  not exist fails the request with `upstream_error`, as a missing ECR repository does.
- Catalog calls name no resource of the account: `DescribeDBEngineVersions` (the current
  version's status and `ValidUpgradeTarget`, split into minor and major upgrades),
  `DescribeDBMajorEngineVersions` (standard and extended support dates of the major version;
  called only for the engines it accepts, so DocumentDB and Neptune clusters have no support
  periods),
  `DescribeCacheEngineVersions`, `DescribeAddonVersions` (with the cluster's Kubernetes version)
  and `DescribeClusterVersions` (end of standard and extended support).
- Databases: engine and version, upgrades, support periods, the resource's own lifecycle
  setting, status, backup retention and window, latest and earliest restorable time,
  maintenance window, deletion protection, automatic minor upgrades, pending maintenance
  (`DescribePendingMaintenanceActions` by the resource's ARN, also per cluster member), a few
  pending modifications (never the master password), the newest 5 snapshots of up to 500 read,
  and per instance its class, status, parameter group apply status and the expiry of its server
  certificate's CA. Events (`DescribeEvents`) cover the cluster, its members and standalone
  instances; RDS keeps them for 14 days. At most 50, newest first, then `truncated`.
- ElastiCache: the replication group carries no engine version or maintenance window, so Sonda
  describes its first member cluster. Newer versions are the exact versions of the catalog
  above the current one (placeholders such as `6.x` are skipped). Pending updates are the
  service update actions that are not complete and whose service update is still `available`
  (an expired or cancelled one stays `not-applied` but cannot be applied), each with the date
  it became available to the group. `pendingModified` names the configuration changes in
  progress (`authTokenStatus` SETTING or ROTATING, transit encryption, failover, cluster mode,
  primary, resharding progress, user groups, log delivery), next to `authTokenLastModified`;
  the API never returns the token.
- Certificates: `DescribeCertificate` only, never `GetCertificate` or `ExportCertificate`.
  `daysLeft` counts whole days to `notAfter` from the server's clock.
- Lambda: `GetFunctionConfiguration`, never `GetFunction`, whose response holds a presigned
  URL to the code. The configuration includes the values of the environment variables, and
  IAM cannot exclude them, so the connector keeps only the variable names and whether Lambda
  reported an environment error; the values and the error message never leave it.
- EKS: version, platform version, support type, health issues, endpoint access, and per add-on
  its version, status, health issues, the newer versions compatible with the cluster's
  Kubernetes version and the default one. Add-on configuration values are not returned.
- Configuration kinds are read only when the binding names them, so a role without their
  describe actions keeps serving the other kinds; `kinds` selects binding lists, as a large
  binding can exceed the response limit. A list cut at its cap marks the response truncated.
  - Load balancers: `DescribeLoadBalancers` by ARN, `DescribeListeners` (at most 50), per TLS
    listener `DescribeListenerCertificates` (the default first), and `DescribeSSLPolicies` for
    the policies in use (protocols and ciphers by priority, from the ELB catalog). Default
    actions are summarized (`redirect HTTPS:443 HTTP_301`, `forward <target group>`); bodies of
    fixed responses and authentication settings are not returned.
  - Parameter groups: `DescribeDBClusterParameters` or `DescribeDBParameters`, every parameter
    with a value (also engine defaults, which hold formulas such as `max_connections`), with its
    source (`user` is modified), apply type and method. The response does not name the group, so
    the check is on the request. Values are redacted and marked untrusted.
  - EKS access entries: `ListAccessEntries` (at most 100), `DescribeAccessEntry` and
    `ListAssociatedAccessPolicies` per principal; each must name the bound cluster and principal.
  - Secrets: `DescribeSecret` only; the connector's Secrets Manager interface has no call that
    returns a value. The secret's description and tags are dropped. The returned name must equal
    the bound name, because a name that ends like an ARN suffix can resolve to another secret.
  - Security groups: rules per direction with protocol, ports and peers (CIDR, prefix list,
    security group, `account/sg-…` when foreign); rule descriptions are dropped, the group's own
    description is redacted and untrusted.
  - VPCs: `DescribeVpcs`, NAT gateways and VPC endpoints filtered by the VPC (at most 100 each,
    endpoint policies not returned), the DNS Firewall configuration and rule group associations,
    and Resolver query logging with each configuration's destination. Every item must name the
    VPC.
  - ECR repositories: `DescribeRepositories`: tag mutability, scan on push, encryption.
  - Alarms: `DescribeAlarms` (metric and composite) with a condition summary, and
    `DescribeAlarmHistory` state updates in the range, at most 20, newest first.
  - Auto Scaling groups: sizes, instances in service, launch template, mixed instances policy,
    suspended processes, and `DescribeScalingActivities` that started in the range, at most 50,
    newest first (spot interruptions and rebalancing show as terminations with their cause).
  - Log groups: one `DescribeLogGroups` call with the bound names as `logGroupIdentifiers`:
    creation time, retention in days (null: events never expire), stored bytes, KMS key ARN,
    log group class, data protection status and deletion protection. Only a group whose name
    equals a bound name counts; a bound name AWS does not return fails the read as not found.
    No log events are read.
  - S3 buckets: `GetBucketVersioning` (status, MFA delete) and `GetBucketLifecycleConfiguration`
    (per rule: ID, status, prefix, tags and size filter, expiration, noncurrent version
    expiration, transitions, incomplete multipart upload abort; the bucket's default minimum
    object size for transitions). A bucket without a lifecycle configuration has an empty rule
    list. A bucket outside the source's region fails the read with a region error. No object is
    listed or read; size and object counts come from the `AWS/S3` metrics `BucketSizeBytes` and
    `NumberOfObjects` of a `metrics` binding.
  - Backup vaults: `DescribeBackupVault` (type, state, Vault Lock with its lock date and retention
    bounds, recovery point count), the newest 10 recovery points of up to 10,000 read (AWS
    documents no order; `recoveryPointCount` counts them all, so listing the newest alone does not
    mark the response truncated), and the backup and copy jobs created in the range, at most 50 of
    each, newest first. AWS lists the backup jobs of the last 30 days only. When the resources do
    not fit three quarters of `max_response_bytes`, the lists of every vault are halved down to the
    newest entry of each and the response is marked truncated. A copy job shows on a bound vault in both directions, with the ARNs of both
    vaults. AWS can filter copy jobs by the destination vault only, so copies out of the vault are
    picked from all copy jobs of the account in the range (at most 10,000 read), listed once for
    all bound vaults. AWS answers a missing vault like a missing permission, so the error names
    both. IAM cannot limit
    the job lists to a vault, so Sonda sends the vault filter where there is one and compares the
    vault ARN of every returned job and recovery point with the bound vault: a job of another
    vault in a filtered list fails the read, in the unfiltered one it is dropped.
  - A vault in another account needs its own source and role there. The source account sees the
    copy job with its state and the ARN of the destination recovery point, not the point itself.
    AWS documents that an account can view the points of a logically air-gapped vault shared with
    it through AWS RAM; Sonda does not read such a vault (it sends no `BackupVaultAccountId`), and
    whether the calls work from the source account is not verified.
  - ElastiCache also reports `transitEncryptionMode` (`preferred` still accepts plain connections).
- Event messages, maintenance descriptions, health issue messages, Lambda state reasons,
  parameter values, security group descriptions, alarm reasons and history, scaling activity
  texts, NAT gateway failures, lifecycle rule IDs, prefixes and tag values, and the status
  messages of recovery points, backup jobs and copy jobs are redacted and marked untrusted. The
  source link opens the first database in the RDS console, or else the first bound resource in
  its console.

### Sonda's identity and EKS

- With `identity.issuer`, Sonda serves `<issuer>/.well-known/openid-configuration` and
  `<issuer>/.well-known/jwks.json`. A relying party fetches both from the issuer URL, so it
  must be Sonda's public https address.
- Tokens are RS256 JWTs with `iss` the issuer, `sub` `sonda`, `aud` the relying party
  (`sts.amazonaws.com` for AWS) and a lifetime of 5 minutes. They never leave Sonda except to
  the relying party.
- The signing key is a 2048-bit RSA key in the `signing_keys` table, created on the first
  start; its ID is the RFC 7638 thumbprint. Sonda signs with the key that was newest when it
  started, and the JWKS lists all keys, so replicas that started with different keys still
  verify.
- Rotation is manual, on the admin page Signing keys: add a key (published at once), wait 5
  minutes (the JWKS `max-age`, so cached copies include it), restart every replica so it signs
  with it, then remove the old key. Sonda refuses to remove the newest
  key and the key the serving process signs with; it cannot see what other replicas sign with.
- In AWS: an IAM OIDC identity provider for the issuer URL with audience `sts.amazonaws.com`,
  and a role whose trust policy allows `sts:AssumeRoleWithWebIdentity` for that provider with
  conditions on `<issuer host and path>:aud` = `sts.amazonaws.com` and `:sub` = `sonda`. Each
  AWS account can trust the issuer directly, so no role chaining is needed.
- `auth: eks` sends `k8s-aws-v1.` + a presigned STS `GetCallerIdentity` URL with the signed
  header `x-k8s-aws-id: <cluster>`, as `aws eks get-token` does. EKS accepts it for 15 minutes
  after signing, while the credentials that signed it are valid. Sonda reuses it for 10 minutes,
  never past a minute before those credentials expire. Every aws source refreshes its cached
  credentials 15 minutes before they expire, so credentials that last 15 minutes or less (a
  `credential_process` or `duration_seconds` that short) are fetched again for every request,
  and a refresh that fails in that window fails the request.
- A Loki, Prometheus or Tempo inside the cluster is reached through the API server's service
  proxy: `url` is `https://<endpoint>/api/v1/namespaces/<ns>/services/<scheme>:<service>:<port>/proxy`
  and `ca_file` is the cluster CA. The cluster needs an access entry for the role, mapped to a
  Kubernetes group, and a Role that allows `get` on `services/proxy` with `resourceNames` set to
  `<scheme>:<service>:<port>` (for Prometheus too: its client retries a POST refused with 403 as
  GET). The same role and `auth: eks` serve a `kubernetes` source. The EKS control plane reaches
  pods only on the ports the security groups on the nodes open to it (the recommended node rules
  of the `terraform-aws-eks` module open 443, 10250 and the webhook ports 4443, 6443, 8443, 9443,
  10251); a backend on another port times out.

### R2 object logs specifics

- The client signs with the source's `r2` keys, against
  `https://<account_id>.r2.cloudflarestorage.com`, region `auto`, path-style. Checksums are
  only sent and checked where R2 requires them.
- Every key Sonda lists or reads starts with the binding's prefix: a listing that returns a key
  outside the requested prefix fails with `internal`, and keys with a `.` or `..` segment are
  skipped. A listing holds at most 10,000 objects and reads at most 20 pages, whatever keys they
  hold (`limit_exceeded`).
- An object of more than 8 MiB is read from its end (`Range: bytes=<size−8MiB>-`); the partial
  first line is dropped and every line of the object carries `cut: read the last 8 MiB`. An
  object that grew past the cap after it was listed (its `Content-Length` exceeds what was
  read) is cut at the cap: the partial last line is dropped and the label says the object grew.
- A line is NDJSON `{"ts": <unix ms>, "stream": "<name>", "text": "…"}` or plain text. A
  plain line takes the object's `LastModified` as its time. Lines carry the label `key`
  (relative to the prefix) and, for NDJSON, `stream`.
- `logs search` reads the objects modified in the range, newest first, until it has the line
  limit, 50 objects or 64 MiB received, and keeps lines in the range. The last object read gets
  only what is left of the 64 MiB, from its end. An object deleted or shrunk since the listing
  (`NoSuchKey`, `InvalidRange`) is skipped. `contains` matches the line; `where` takes `key`
  and `stream`; `pipeline` is refused. The total counts the matches in the objects read: a lower
  bound when the search stopped early, cut an object or skipped one.
- `logs query` (dialect `r2-object`) takes `{"key": "<relative key>"}` (one object,
  regardless of the range, the newest lines up to the limit) or `{"prefix": "<relative
  prefix>"}` (the objects under it modified in the range, newest first, as JSON lines with key,
  size and `lastModified`). Unknown fields, absolute keys, `..`, `.` or empty segments, `\`,
  `*` and control characters are `invalid_query`. `logs fields` returns `key` and `stream`.
- Lines are redacted like other logs, and the line, response and timeout limits apply.

### Cloudflare Workflows specifics

- Endpoints used: `GET /accounts/{account}/workflows` (pages of 100, at most 10 pages),
  `…/workflows/{name}/instances` (`status`, `date_start`, `date_end`, `direction=desc`,
  `per_page`; cursor-paged, at most 5 pages) and `…/workflows/{name}/instances/{id}`
  (`simple=true` for the errors of a listing).
- The workflow name is checked for its form (letters, digits, `_` and `-`, at most 64) and
  must be a workflow of the bound script by the account's list, read anew for every request;
  otherwise `not_found`, before any instance call. The connector's instance calls take only a
  workflow that passed this check (`cloudflare.OwnedWorkflow`). A page shorter than 100 ends the
  list; `total_pages` ends it only when Cloudflare sends it. The instance ID must be printable
  ASCII without `/`, `\`, `?`, `#`, `%` or space and is path-escaped.
- A listing (default the last 24 hours, 20 instances, at most 100, optional `status`) is sorted
  newest first and reads the error of up to 20 errored instances, 4 at a time, because the
  listing does not carry it. A failed error read leaves that error out; only a cancelled or
  timed-out request fails the listing. `truncated` says more instances matched, or an errored
  instance's error was left out (past the 20 reads, or its read failed).
- An instance returns its status, trigger, version, times, error, params, output and up to
  200 steps with name, type, a derived status, start, end, duration, attempts and the error
  of the last failed attempt. Params and outputs are application data: rendered as text,
  redacted, cut to 2 KiB each (halved down to 128 bytes while the instance exceeds the
  response budget) with `paramsCut`, `outputCut` and `truncated`, and marked untrusted with
  instance IDs, step names and errors. If the instance still exceeds the budget, outputs are
  left out (empty with `outputCut`), then steps from the end; `stepCount` keeps the full count.
  Step names are redacted and cut to 200 bytes (`truncated`), errors to 500 bytes.
- An unknown workflow or instance is `not_found`; other upstream failures map as for the
  other Cloudflare calls.

### Audit specifics

- An `audit` binding names only an `aws` source: the account of its credentials, in its
  region. A service that carries it stands for the account, e.g. `aws-account` in a platform
  project. Every query is recorded in the audit log like other reads.
- Findings: `ListDetectors` (the region's detector), `ListFindings` with the criteria
  `accountId` = the account of Sonda's credentials (an administrator detector also sees its
  members' findings), `service.archived` = false, `updatedAt` in the range and an optional
  minimum severity, newest first, then `GetFindings` in batches of 50. A finding of another
  account or region fails the request with `internal`. Findings are grouped by type, the most
  severe group first. Titles, descriptions and resource names are redacted and untrusted.
- Events: `LookupEvents` accepts one lookup attribute, so the most selective filter (event
  name, then user, then resource) goes to AWS and the others are applied by Sonda; without a
  filter, `ReadOnly=false` excludes read-only events at the source. Sonda reads at most 500
  events (LookupEvents allows two calls per second), counts them per event name and returns the
  newest up to `limit`. Request parameters and response elements are never decoded or returned,
  as they can hold values a caller sent; an event addressed to another account fails the
  request. Event history covers management events of the last 90 days in the source's region;
  global services (IAM, STS sign-in) are recorded in `us-east-1`.
- Trails: `DescribeTrails` with shadow trails, and `GetTrailStatus` for the trails the account
  owns; an organization trail of another account has no status.

### Costs specifics

- A `costs` binding names only an `aws` source. Cost Explorer and Budgets are served from
  `us-east-1` whatever the source's region.
- `GetCostAndUsage` with the metric `UnblendedCost`, the requested granularity and groups, and
  always the filter LINKED_ACCOUNT = the account of Sonda's credentials, so a management
  account never returns its members' costs. A daily range is at most 92 days, a monthly one
  366; a query of more than 5 pages fails with `limit_exceeded`.
- Each request is billed (0.01 USD). Sonda keeps a result for an hour (`cached` in the
  response), also the `limit_exceeded` of a query over 5 pages, and an identical query that
  arrives while one is read waits for it. Each aws source may make 100 requests per UTC day
  and process; past that a request fails with `rate_limited`. Replicas count separately.
- Amounts are rounded to cents; an amount that is not a number fails the request with
  `upstream_error`. Budgets come from `DescribeBudgets` of the account; an account without
  budgets has none. In an organization's management account a budget without a filter tracks
  every member account, so there Sonda returns only budgets whose filter requires
  LINKED_ACCOUNT = this account alone and counts the rest in `budgetsWithheld`.
  `DescribeOrganization` tells a management account apart; when it is denied, Sonda treats the
  account as one. At most 100 budgets are read (`truncated`).
- Rollback: an older Sonda does not know the `audit` and `costs` capabilities and fails to load
  an identity that holds such a grant. Delete those grants before rolling back past them.

### Alerts specifics

- Endpoints used: Prometheus `GET /api/v1/alerts` and `/api/v1/rules` (for Mimir, the source
  `url` includes its `/prometheus` prefix), Grafana `GET /api/prometheus/grafana/api/v1/alerts`
  and `…/rules`, which return the alert instances and rules of Grafana-managed rules in the
  token's organization, and for a `loki_source` the Loki ruler's `GET /prometheus/api/v1/alerts`
  and `/prometheus/api/v1/rules`, in the same shape.
- The API cannot filter by labels. Sonda reads all alerts and keeps those whose labels match
  every matcher of the binding's selector; a missing label matches as the empty value. The
  selector must contain an `=` or `=~` matcher that rejects the empty value, as for metrics.
- With `loki_source`, the alerts source's ruler is read first, then the Loki ruler, and their
  alerts are merged. A failing ruler fails the request.
- States: Prometheus reports `firing` and `pending`; Grafana reports `Alerting`, `Pending`,
  `Recovering`, `NoData`, `Error` and `Normal`, optionally followed by a reason, e.g.
  `Alerting (Error)`. Sonda returns `firing` (for `Alerting`), `pending`, `recovering`, `nodata`
  and `error`, with the reason in `stateReason`, and drops `Normal` and `inactive`.
- Alerts are the current state; there is no range. Firing alerts sort first, then by `activeAt`,
  newest first. Responses hold at most 100 alerts and mark more as `truncated`.
- Annotations whose names start with `__` (Grafana's dashboard and panel references) are
  dropped. Annotation values are redacted; labels, annotations and values are marked untrusted.
- Rules (`GET …/rules`): a rule belongs to the service when its own labels match every matcher
  of the selector (a missing label as the empty value), or, for an alerting rule, when one of
  its active alert instances (states as above) matches. Rules usually carry only static labels
  such as `severity`, so a rule without the service's labels comes in through its instances.
  A group keeps only the service's rules; a group without one is dropped. Groups keep the
  rulers' order, the alerts source's first, each with `source` (`prometheus`, `grafana`,
  `loki`), `name`, `file`, `interval`, `evaluationTime` and `lastEvaluation` (left out when the
  ruler reports the zero time of a group not evaluated yet).
- A rule has `type` (`alerting` or `recording`; the connector refuses any other with an
  `upstream_error` that names no rule or group, because the rule may be another service's),
  `name`, `query` (PromQL, LogQL, or Grafana's JSON of its queries), `for` and `keepFiringFor` as
  Prometheus durations, labels, annotations as for alerts, `health` (`ok`, `err`, `unknown`; Grafana: `ok`, `error`, `nodata`;
  any other value reads as `unknown`) and `lastError` (redacted). Health and last error are of
  the whole rule, so only a rule whose own labels match the selector reports them; a rule that
  came in through an instance leaves them empty. An alerting rule also has `state`, the most
  urgent state of the service's active instances (`firing`, `error`, `nodata`, `pending`,
  `recovering`) or `inactive`, and `activeAlerts`, their number. Instances of other services
  neither show nor count.
- Responses hold at most 200 rules, and stop earlier at 3/4 of `max_response_bytes` as log
  lines do; either marks them `truncated`. Group and rule names, files, queries, labels,
  annotations, health and last errors are marked untrusted.

### Grafana dashboards specifics

- `GET /v1/dashboards/{uid}` needs the `dashboards` grant (`not_found` without it, as for an
  unknown service). The grant opens every configured `grafana` source; there is no grant per
  source. `source` names a `grafana` source; it may be left out when exactly one is
  configured, is `invalid_request` listing the names when several are, and `not_found` when it
  names no `grafana` source or none is configured. The UID must be 1 to 40 letters, digits,
  `-` or `_` (Grafana's charset), else `invalid_request` before any upstream call; it is
  path-escaped anyway.
- Upstream calls: `GET /api/dashboards/uid/{uid}` (404 is `not_found`, 403 for a folder the
  token may not see is `upstream_error`), `GET /api/library-elements/{uid}` once per library
  panel UID (at most 50), and `GET /api/datasources/uid/{uid}` once per distinct datasource UID
  for its name, for the first 20 distinct UIDs in dashboard order (collection stops there); only
  `uid`, `name` and `type` are decoded. A Viewer usually gets 403 there: the datasource keeps
  type and UID without a name. A library panel that is not resolved (403 or 404, an invalid
  UID, which is then reported empty, or past the cap) is marked `unresolved` and keeps the
  dashboard's copy. Other failures fail the request, and a cancelled or timed-out request stops
  the lookups. Sonda never
  calls `/api/ds/query` or any endpoint that returns data, and never looks up UIDs of Grafana's
  built-in datasources (type `datasource`) or variable references.
- Panels are flattened in dashboard order. A row is not a panel: the panels after an expanded
  row, and those a collapsed row holds, carry its title in `row`. Rows of the old schema
  (`dashboard.rows`) are read the same way. A library panel's model replaces the dashboard's
  copy, keeping the panel ID.
- A datasource is reported as written: `{type, uid}` with the looked-up name, a plain name, or
  a variable reference (`$var`, `${var}`, `[[var]]`) in `variable`.
- A target reports `refId`, `datasource`, `hide`, and the text of the first non-empty string
  among `expr`, `query`, `rawSql`, `expression`, `logql`, `queryText`, `rawQuery`, `sql` and
  `target`, naming the field. Without one, the target reports only the sorted names of its
  fields (`fields`, without `refId`, `datasource`, `hide`, `key`, `editorMode` and
  `datasourceId`) and its `queryType` when that is a string, never a value: such a target can
  hold data itself, e.g. the frames of a `snapshot` query of Grafana's built-in datasource, or
  TestData's `csvContent` and `rawFrameContent`. A denylist of such fields would stay
  incomplete.
- Variables report name, type, label, datasource and query (the text of a query object, or its
  `definition`). `current` is reported only for `custom`, `constant`, `interval`, `textbox` and
  `datasource` variables: a person wrote it or it names a datasource. A query variable's value
  was read from a datasource, so it is data and left out. Constant, textbox and custom
  values are redacted.
- Query text is not redacted: it is what the agent asks for. Descriptions are. Everything but
  numeric IDs and flags is written by people or plugins and listed in `meta.untrusted`, panel
  and variable types and library panel UIDs included.
- Variables, then panels, are kept in order while they fit into 3/4 of `max_response_bytes`;
  the rest is left out and the response marked `truncated`.
- The link is the source URL without credentials or query, plus `/d/{uid}`.
- Audit: the record has no service; each upstream call is a query line
  `grafana <source> GET <path>`.

## 5. Authorization

Request flow:

1. Authenticate: bearer token → SHA-256 → identity store lookup → Identity with effective
   limits. Changes in the admin UI apply to the next request. A constant-time compare is not
   needed: timing can reveal at most the hash, not the token.
2. Authorize: `(identity, project of the service, environment, capability)` against the grants
   → `Scope`.
3. Limit: reject ranges over `max_range` and steps that give more than `max_metric_points`
   points per series, cap lines at `max_log_lines`, apply `query_timeout`, rate and concurrency
   limits, and bound what a Loki query reads.
4. For native queries and signals: scope the query text (section 6).
5. Execute through the connector with the scope.
6. Post-check: results fetched by ID (Sentry issues, Better Stack errors, traces), Better Stack
   error lists, releases and events, Cloudflare events, Vercel logs
   and the log groups a Logs Insights query scanned.
7. Write the audit record: identity, endpoint, service, environment, final upstream query,
   duration, result size, outcome. The same fields go to the server log as a `request` line.

Rules:

- Deny by default. An unknown service and a forbidden service return the same error.
- Discovery (`services`, `describe`) lists only services the identity has a grant for.
- The exception is `/v1/access` for an identity with the requester role (section 11): it names
  every project, environment, service and capability, without descriptions, sources or scopes.
  The role is not a grant and is not part of the identity the authorization check gets, so no
  other endpoint knows it: a service without a grant still answers `not_found` there. Without the
  role, a request for access answers the same whether or not what it names exists.
- Timed grants (`identity_timed_grants`) are read together with the others at authentication, only
  while they last, so every request after their end is refused. A result stored before stays
  readable by its ID until it expires (30 minutes), as after any removed grant.
- Result handles belong to the identity that created them. Another identity gets `not_found`.
- Rate limit (token bucket, burst of ten seconds' worth) and concurrency limit are per identity,
  in memory. Requests over either limit fail with `rate_limited` instead of queueing. A limiter
  is recreated with a full budget when the identity's limits change.
- Log read limits protect a shared Loki, which scans every line in the range of the selected
  streams. A query reads, for each stream selector, the time range plus its `[..]` window; Loki
  widens the range of a metric query at both ends to whole multiples of the step. A search counts
  its range once, although it reads it for the count and again for the lines, one after the other. Loki may split the
  range into pieces and read the window again for each, which Sonda cannot see and does not count. Over
  the binding's `max_range` it fails with `limit_exceeded` before any upstream call. Over
  `heavy_range` it takes the identity's only heavy place, one for all services and sources,
  until the request ends (also by timeout or disconnect); without the place it fails with
  `rate_limited`. The place belongs to the identity on the server, so more client processes do
  not get more of them. It is in memory, so replicas count separately. Other queries never wait
  for it; an identity with one concurrent query runs no heavy query, as that would keep its light
  ones out. `logs fields` is not limited: it reads stream labels from the index and lets Loki
  detect fields in a small sample of lines. The other log backends have bounds of their own
  (`max_scan_bytes` for Logs Insights, files and bytes for load balancer logs and R2) or are
  managed services with their own quotas.

## 6. Native query enforcement

Every native query is scoped by `policy`, in the way that the dialect allows:

| Dialect | Scoping | Verification |
|---|---|---|
| PromQL | Scope matchers injected into every selector of the AST | Re-parse, every selector carries the matchers |
| LogQL | Scope matchers injected into every stream selector by `internal/logql` | Re-lex, every selector carries the matchers; Loki oracle tests |
| TraceQL | Scope condition added to every spanset filter by `internal/traceql` | Re-lex, every filter ends with the condition; Tempo oracle tests |
| Cloudflare query | Agent filters wrapped in a group, AND-combined with the script filter | Post-check of every event, aggregate and trace |
| Vercel KQL | Agent filter in parentheses, AND-combined with the environment; the project in the request scope | Post-check of every log's project and environment |
| Logs Insights | Allowlist of commands, `SOURCE` and other cross-group words rejected; log groups set by the API parameter; an aggregate-only binding also requires `stats` and allowlists the referenced fields | Post-check with `ListLogGroupsForQuery` |
| Cloudflare metric | No agent query text: the server builds GraphQL from a catalog | Post-check of every row's script or resource ID |
| CloudWatch metric | No agent query text: `MetricStat` with the scope's namespace and dimensions | — |
| Contember GraphQL | Project and stage in the URL, set by the server; the key's read-only role; `internal/gqlguard` rules | The normalized query is parsed and validated again, and the rules run on that text |
| PostgreSQL | The database in the signed request, set by the server; the database role's grants; `internal/sqlguard` rules | The relay verifies the token, runs the guard again and checks the role in the query's transaction |

Anything a scoping lexer or decoder does not understand is rejected with `invalid_query`, so
scoping fails closed.

One native query is scoped to exactly one service and environment. Services may use different
label sets, so a union cannot be expressed as one injected scope.

The binding is a security setting. If a service's logs or metrics lack the selector label, or a
log group or script is shared with another service, the scope cannot protect them. Config review
must check this.

### PromQL and LogQL

Sonda finds every selector of the query, appends the scope matchers to it (skipping matchers
the selector already has), and serializes the query back. It then re-parses the result and
checks that every selector carries all scope matchers, so a serialization bug cannot silently
drop the scope. Matchers combine with AND, so:

- `app=~".*"` from the agent is narrowed by the injected `app="engine"`.
- `app="other"` from the agent yields an empty result. No data leaks.
- Queries with several selectors (`or`, binary operations, subqueries) are covered, because every
  selector node gets the matchers.

- **PromQL** is parsed with the Prometheus parser (Apache-2.0). Selectors are rewritten in the
  AST, which is serialized back. The parser API changes between Prometheus versions
  (`parser.ParseExpr` → `parser.NewParser(opts).ParseExpr`), so the version is pinned.
- **LogQL** is not parsed with Loki's parser: it is AGPL-licensed and pulls hundreds of
  packages. `internal/logql` only lexes the query. Outside strings, comments and ranges, a brace
  always opens a stream selector, so the lexer finds every selector without parsing the rest of
  the language. It mirrors the lexical rules of Loki's lexer: `"…"` strings with Go escapes,
  raw strings, `#`, `//` and `/* */` comments, and `[…]` read verbatim up to `]`. It rejects
  what it does not understand (single-quoted literals, unbalanced parentheses, invalid UTF-8),
  so it fails closed. Each selector is replaced by its serialized matchers and each comment by
  a space; the rest of the query is kept byte for byte. Loki validates the rest when it runs
  the query and reports errors as `invalid_query`.
- The lexer's security property: every selector Loki executes carries the scope matchers.
  `internal/logql` tests check it against a running Loki, so no Loki code is linked:
  `/loki/api/v1/format_query` prints a query from Loki's AST without comments, which shows the
  selectors as Loki parses them. A corpus of queries and a fuzz target
  (`go test ./internal/logql -fuzz FuzzScope`) use it. A second test stores lines of another
  service and checks that scoped queries do not return them, which does not depend on the
  formatter. The tests run when `SONDA_TEST_LOKI_URL` is set; CI runs them against a Loki
  service container.

### TraceQL

- TraceQL is not parsed with Tempo's parser, for the same reason as LogQL: Tempo is
  AGPL-licensed. `internal/traceql` only lexes the query, in the style of `internal/logql`.
  Outside strings, a `{` always opens a spanset filter.
- A pipeline must start with a filter. The query start, and every `(` that is not a call
  (`by(…)`, `select(…)`, `count()`, …), must lead to a `{`, because a pipeline without a filter
  reads spans of all services.
- `rootName` and `parent` are rejected anywhere outside strings: they read the root span or the
  parent span, which may belong to another service.
- Lexical rules: `"…"` strings with Go escapes, and backquoted raw strings only after
  whitespace or an operator. Rejected: comments (`//`, `/* */`, `#`), single-quoted literals,
  unbalanced braces, parentheses or quotes, a `{` inside a filter, invalid UTF-8 and NUL.
- Rewrite: each filter `{X}` becomes `{ (X) && resource.service.name = "<service>" }`, and an
  empty `{}` becomes `{ resource.service.name = "<service>" }`. Everything outside the filters
  is kept byte for byte. The result is re-lexed, and every filter must end with the scope
  condition at top level.
- Structural operators (`>>`, `<`, `~`, …) relate filters, and each filter is scoped. A TraceQL
  query therefore sees only spans of the service; other services' spans are reached through
  `trace <id>` (section 8).
- Tempo validates the rest when it runs the query; its 400 errors become `invalid_query`.
  TraceQL metrics (`| rate()`, …) are not supported by the search endpoint and fail the same way.
- The lexer's security property: every spanset filter Tempo evaluates carries the scope
  condition. Tempo has no formatter endpoint, so the oracle in `internal/traceql` checks
  results: it runs against Tempo with traces of two services from `dev/seed-traces.sh`, some
  crossing both. A corpus of tricky queries (structural operators, pipelines, `select`/`by`,
  strings with braces, raw strings, empty filters, nested parentheses) must match only spans of
  the scoped service, and traces of the other service alone must never appear. The tests run
  when `SONDA_TEST_TEMPO_URL` is set; CI runs them against Tempo 2.10.8. A fuzz target
  (`go test ./internal/traceql -fuzz FuzzScope`) checks that every output re-lexes and carries
  the condition.

### Cloudflare Workers Observability

- The agent writes a JSON subset of the query body: `view`, `filters`, `filterCombination`,
  `needle`, `calculations`, `groupBys`, `havings`, `orderBy`, `limit` (at most 2000). It is
  decoded into typed structs with unknown fields disallowed, so `queryId`, `datasets`,
  `timeframe`, `parameters`, `offset` and any other key are `invalid_query`. Exactly one JSON
  value is accepted.
- `view` defaults to `events` for logs and `traces` for traces. Logs accept `events`,
  `calculations` and `invocations`; traces accept `traces`.
- Filter leaves take an operation from an allowlist and a `type` of `string`, `number` or
  `boolean`. Groups (`kind: group`) nest at most 3 levels, because Cloudflare allows 4 and the
  wrapper adds one.
- The server sends:

  ```json
  {"filterCombination": "and", "filters": [
    {"key": "$metadata.service", "operation": "eq", "type": "string", "value": "<script>"},
    {"kind": "group", "filterCombination": "<agent's, default and>", "filters": ["<agent's filters>"]}
  ]}
  ```

  The group is omitted when the agent gave no filters. With `view: traces` the server also
  adds `{"key": "$metadata.spanName", "operation": "exists", "type": "string"}` after the
  script filter: a script's invocation log event carries the trace ID, but Cloudflare lists
  only services with spans in a trace, so a trace matched through a log event alone would fail
  the post-check. A traces query therefore matches only span events. `needle`, calculations, group-bys,
  havings and the order pass through. `parameters` is always sent, `queryId` is a random
  `sonda-…` ID, `datasets` is never sent, and the timeframe comes from the range. Every query
  is sent with `dry: true`, so it is not saved in the account's query history.
- Post-check (defense in depth). A violation drops the whole response with an `internal`
  error, which the audit record holds:
  - An event's `$metadata.service` must equal the script. An event without it is accepted
    only when `$workers.scriptName` equals the script. When `$workers` is present, its
    `scriptName` must equal the script in every case.
  - Calculations (also the count of `logs search`) get a hidden group-by on
    `$metadata.service`. Every aggregate must be of the script; the group is removed from the
    result. A zero aggregate without the group is how Cloudflare reports no matches, so it is
    accepted and dropped.
  - Every trace summary must list the script among its services.
- The keys call (`logs fields`) carries the same script filter.
- Calculations return series; events and invocations return lines.

### CloudWatch Logs Insights

- `queryLanguage` is always `CWLI`. OpenSearch PPL and SQL can name log groups in the query
  text, so they are not accepted. Queries are limited to 10,000 characters.
- `internal/insights` splits the query into stages and collects its bare words. AWS publishes
  no grammar, so the lexer accepts only input on which every plausible reading of the
  delimiters agrees. It understands `"…"` and `'…'` strings, backquoted field names, regex
  literals `/…/`, `#` comments and `|` stages, also nested in parentheses. It rejects:
  - `/` as division, and any `/` it cannot read as a regex;
  - escaped closing delimiters in strings, names and regexes;
  - `/` or `[` inside a regex character class, and POSIX classes;
  - non-ASCII characters outside literals, unbalanced quotes or parentheses, invalid UTF-8, NUL.
- Every stage command, nested stages included, must be in an allowlist: `anomaly`, `dedup`,
  `diff`, `display`, `fields`, `filter`, `filterindex`, `limit`, `parse`, `pattern`, `sort`,
  `stats`, `unnest`, `where`. The bare words `source`, `join`, `appendcols` (read other log
  groups), `lookup`, `cidrlookup` (read account-wide tables) and `unmask` (reveals masked
  data) are rejected anywhere; a field of that name is written in backticks.
- Known gap: the first stage of a subquery directly follows `(` and cannot be told from an
  expression, so an unknown future command there is not caught by the allowlist. The
  post-check below covers it.
- The server sets `logGroupIdentifiers` to the binding's log groups.
- Post-check: after the query completes, `ListLogGroupsForQuery` must return only the scope's
  log groups. An ARN must also name the source's region and the account of Sonda's
  credentials (from STS `GetCallerIdentity`). Otherwise no row is returned and the request
  fails with `internal`.
- Scan limit: Logs Insights is billed by scanned bytes. While polling, a query that has scanned
  more than the source's `max_scan_bytes` is stopped (`StopQuery`) and the request fails with
  `limit_exceeded`. The check runs on each poll, so a query can scan a little more than the
  limit. A query is also stopped when the request ends (timeout or disconnect).
- A query with a `stats` stage returns series (by its `bin()` column, or one point at the
  range end): a column whose every value is a number is a series, the others are labels. A
  `stats` result without such a column (`stats latest(x) by y`) returns its rows as
  `field=value` lines, as other queries that do not return events do.
- Aggregate-only binding: `aggregate_fields` (1 to 100 unique field names, never `@message`,
  `@logStream`, `@log`, `@ptr` or a keyword; a `*` segment stands for one array index, as in
  `labels.*.name`) is for log groups whose events hold end users' personal data, such as web
  firewall or load balancer logs with client IPs and request headers. A query must have a
  top-level `stats` stage, use only `filter`, `stats`, `sort`, `limit` and `display`, and have
  no subquery. Every field it references, filters included (else a filter is a yes/no oracle
  on any value), must match the allowlist exactly, case included, or be `@timestamp` or an
  alias that `as` declares in an earlier `stats` stage. The lexer reports each stage's field
  references: bare words that are not keywords in their position, function names (a plain
  identifier before `(`), numbers or durations, and backtick-quoted names. Functions must be
  documented ones that read only their arguments (stats, string, number, date and IP
  functions); `*` only `count(*)` or a multiplication, as elsewhere it may mean every
  field. `and`, `or`, `like`, `in` are keywords only after an operand, `by`/`as` only at the top level of
  `stats`, `asc`/`desc` only at the top level of `sort`; elsewhere they count as fields and
  are refused. `logs search` is refused, `logs fields` lists only allowed fields, and
  `describe` reports the allowlist as `aggregateFields`. Header projections are not supported.
- The IAM restriction of `logs:StartQuery` to the configured log groups adds an independent
  layer (section 12).

### Load balancer access logs

- The binding names the bucket, the prefix the load balancer writes to and its ARN. The account,
  region and the load balancer's file name part (`app.<name>.<id>`) come from the ARN, so every
  key Sonda lists or reads starts with
  `<prefix>/AWSLogs/<account>/elasticloadbalancing/<region>/<yyyy>/<mm>/<dd>/<account>_elasticloadbalancing_<region>_app.<name>.<id>_`.
  The query text cannot change any part of it.
- The query is JSON in the `alb-access-log` dialect: a `view` and filters (`host`, `client` as
  ip or ip:port, `path` prefix, `method`, `elb_status`, `target_status`, `contains`,
  `min_delay`), decoded strictly. `logs search` takes the same fields in `where`. `contains`
  matches the returned line, never the raw entry, so a count cannot reveal the dropped parts.
  - `requests`: one JSON line per request, newest first: request creation time, request,
    target and response processing time, the delivery delay (time − request creation time −
    the three processing times), both status codes, bytes, client and target ip:port,
    connection type, method, host and path. The query string and the user agent are dropped. For `ws` and `wss`
    the load balancer logs the whole connection as one entry, so the delay is its lifetime.
  - `minutes`: series per step (default 1 minute): p50, p90 and p99 of a `measure` (`delay`,
    `total`, `request`, `target`, `response`) in milliseconds, requests and 460s.
  - `connections`: one line per client ip:port, which the load balancer keeps for a
    connection: first request, last response, requests and the most requests open at once.
    Two connections from the same client port within the range count as one.
- A file is named by the end of its 5-minute interval and holds the entries whose response
  time falls in it, a few hundred milliseconds late at most. Sonda lists the files whose
  interval, widened by a minute, overlaps the range and keeps entries whose time is in it.
- Limits: a range of at most 6 hours, at most 256 MiB of compressed files per query (checked
  from the listing before any download, `limit_exceeded`), at most 2 million requests kept
  for the minutes view and 100,000 connections for the connections view. Files are read 8 at
  a time and parsed as a gzip stream; the requests view keeps only the newest lines it
  returns. The source's `max_scan_bytes` applies to Logs Insights only. `query_timeout` bounds
  the read: a query that hits it fails with `timeout`, naming how many files it read.
- One entry that does not parse fails the query with `upstream_error` naming the file, not the
  line: AWS writes the format, so such an entry means a format change, and partial counts
  would mislead.
- Entries carry the IP addresses of the load balancer's clients, which are end users unless a
  proxy sits in front; the `logs` grant on the service opens them, like other request logs.
- An IAM policy that allows `s3:GetObject` only under the key prefix above, and
  `s3:ListBucket` only with that `s3:prefix`, adds an independent layer (section 12).

### Vercel runtime logs

- A request names the team as `ownerId` and the binding's project as the only entry of
  `projectIds`. Vercel enforces it: a filter that names another project returns nothing.
- The filter is `environment:"<env>" AND (<agent KQL>)`. The agent KQL must have balanced
  parentheses outside double-quoted strings, closed strings and no trailing escape, read as
  Vercel reads them: `\` escapes the next character inside and outside strings, and only `"`
  delimits a string. Otherwise the group could be closed from inside and the environment
  bypassed.
- Post-check: every returned log must have the binding's project and environment, otherwise
  the request fails with `internal`.
- A query returns lines only. Vercel's aggregations (`/v2/observability/query`) need the
  Observability Plus add-on.
- How far back logs are kept depends on the Vercel plan (a day on Pro). Vercel rejects an older
  range with HTTP 400, which Sonda returns as `invalid_query` with Vercel's message. A slow
  query fails with HTTP 504 after about 12 seconds, returned as `upstream_error`.

### Cloudflare and CloudWatch metrics

Neither accepts query text from the agent:

- Cloudflare: `{metric, by}`. Each catalog metric reads one GraphQL dataset and allows its own
  `by` dimensions:

  | Metrics | Dataset | Scope | `by` |
  |---|---|---|---|
  | `requests`, `errors`, `subrequests`, `cpu_time_p50`, `cpu_time_p99` (µs), `duration_p50`, `duration_p99` (ms) | `workersInvocationsAdaptive` | `script` | `status`, `scriptVersion` |
  | `do_requests`, `do_errors`, `do_wall_time_p50`, `do_wall_time_p99` (ms) | `durableObjectsInvocationsAdaptiveGroups` | `durable_object_namespaces` | `status` |
  | `do_cpu_time` (µs), `do_exceeded_cpu_errors`, `do_exceeded_memory_errors`, `do_fatal_internal_errors`, `do_sql_rows_read`, `do_sql_rows_written` | `durableObjectsPeriodicGroups` | `durable_object_namespaces` | |
  | `do_sql_stored_bytes` | `durableObjectsSqlStorageGroups` | `durable_object_namespaces` | |
  | `d1_read_queries`, `d1_write_queries`, `d1_rows_read`, `d1_rows_written`, `d1_query_time_p50`, `d1_query_time_p99` (ms) | `d1AnalyticsAdaptiveGroups` | `d1_databases` | `databaseRole` |
  | `queue_backlog_messages`, `queue_backlog_bytes` | `queueBacklogAdaptiveGroups` | `queues` | |
  | `queue_consumer_concurrency` | `queueConsumerMetricsAdaptiveGroups` | `queues` | |
  | `queue_operations`, `queue_lag_time` (ms), `queue_retries` | `queueMessageOperationsAdaptiveGroups` | `queues` | `actionType`, `outcome`, `consumerType` |
  | `r2_requests` | `r2OperationsAdaptiveGroups` | `r2_buckets` | `actionType`, `actionStatus` |
  | `r2_stored_bytes`, `r2_objects` | `r2StorageAdaptiveGroups` | `r2_buckets` | `storageClass` |

  The server builds the GraphQL query with `accountTag`, the range and the scope as variables:
  the script, or the IDs of the bound resources of the metric's kind (`<field>_in`). It checks
  the script or resource ID of every returned row. A metric of a kind the binding does not
  bind is `invalid_query`; `metrics list` shows only the bound kinds. Resource metrics have one
  series per resource, labeled `namespace`, `database`, `queue` or `bucket` with the resource
  name from the binding. The account-wide `durableObjectsStorageGroups` has no namespace
  dimension, so it is not in the catalog. The time bucket is the finest of minute, 15 minutes,
  hour or day that is at least the step; the response reports it as the step. More than 10,000
  rows (buckets × resources × dimension values) is `limit_exceeded`.
- CloudWatch: `{metric, stat, dimensions}`. `stat` is `SampleCount`, `Average`, `Sum`,
  `Minimum`, `Maximum` or a percentile (`p99`, `p99.9`). The namespace and the scope dimensions
  come from the binding. An agent dimension with a scope key and a different value is
  `invalid_query`; others are added, up to 30 in all. Sonda sends one `MetricStat` per
  combination of the binding's dimension values (an agent dimension with a listed key narrows
  it to that value, which must be listed), each a series labeled with its dimensions. A
  binding without dimensions reads one series with only the agent's dimensions, none for a
  metric published without them. Its period is the step rounded up to whole minutes and
  capped at the range; the response reports it as the step. `Expression` is never sent: metric math, `SEARCH` and Metrics Insights select
  metrics across namespaces and dimensions, and no dimension can be added to them to restrict
  the result.
- Performance Insights: a metric named `db.*` or `os.*` without a `stat` (`{metric, by, limit,
  dimensions}`) is read with `GetResourceMetrics` for each bound DB instance, resolved to its
  `DbiResourceId` with `DescribeDBInstances`. A CloudWatch metric always has a `stat`, so a
  custom metric named `db.*` stays a CloudWatch metric; on `AWS/RDS`, which has no such names,
  `db.*` with a `stat` is refused as a mistaken Performance Insights query. It needs a binding
  of namespace `AWS/RDS` whose only dimension is `DBInstanceIdentifier`, because Performance
  Insights cannot be narrowed by other dimensions; config load checks signals against every
  environment. `by` groups `db.load.*` by `db.sql_tokenized`, `db.wait_event`,
  `db.wait_event_type` or `db` (database name), top `limit` (default 10, at most 25), with the group's fixed
  dimensions, and reads one instance, so its groups and total fit the series cap. A key split
  across pages is merged. The period is the smallest of 1 minute, 5 minutes, 1 hour or 1 day
  that is at least the step.

### Contember GraphQL

The `data` capability reads a Contember project through the Content API. The scope has two
layers, each of which must hold on its own:

1. **The API key's role.** The operator creates a Contember role with read permissions only,
   using ACL predicates to hide rows, and an API key for it. Contember generates the GraphQL
   schema per role, so such a key has no `Mutation` type at all. The project and stage come
   from the binding and are part of the URL; a query cannot name another project.
2. **Sonda.** The key's schema is introspected and cached for 10 minutes per source, project
   and stage. This shows only what the key may do in the bound project stage, so the key
   should have no other membership. Every load fails if the schema can write: any `Mutation` field, or the
   `validateCreate…`/`validateUpdate…` queries that Contember adds only for roles that may
   write. The binding then serves nothing. `serve` checks every binding in parallel, each
   with its own 15-second timeout, and refuses to start with such a key; an unreachable
   engine only logs a warning, and its first request repeats the check;
   `sonda-server check --online` reports it.

The binding narrows what the role can read:

- `entities` lists the readable entities; without it, every entity of the role is.
- `allow_fields` lists the readable fields of an entity in `entities`. A field the application
  adds later stays closed until it is listed. An entity without an entry opens every field,
  also one added later, so list the fields of every entity that may hold personal data.
- `deny_fields` closes `Entity.field`, or a field of every entity with `*.field`. It also
  applies to a field in `allow_fields`: the stricter list wins.
- A relation is readable only when both its sides are. With `allow_fields` on both entities,
  both sides must be listed. A side the role cannot read cannot be listed, so a field list on
  that entity hides the relation. `check --online` and the startup log warn about a listed field
  that stays hidden.

An entity or field named in the binding that the schema does not have closes this binding,
and only it: every request to it fails with an error that names the entry, because a typo in
`deny_fields` would leave the field readable and Sonda cannot tell a typo from a rename. The
server starts and the other bindings answer. It is checked on every request against the cached
schema, so a rename in the application closes the binding within 10 minutes. The server logs
`data binding closed` at startup and for every refused request, and `check --online` fails.

`internal/gqlguard` loads the introspection result into `gqlparser` (MIT) and checks each
query in three steps:

- **Parse and validate** the agent's document against the schema. Exactly one `query`
  operation; no directives anywhere (`@include`/`@skip` would make counting ambiguous). The
  fields written in the document are counted against `data_max_fields` before validation,
  because its overlapping-fields step is quadratic.
- **Normalize.** Fragments are inlined (Contember has no interfaces or unions, so a fragment
  applies only to its own type), aliases kept, the operation name dropped. Variables are
  inlined as literals, typed by their definitions; a missing nullable variable removes its
  argument, as GraphQL does. The field budget is checked while printing, so nested fragment
  spreads cannot blow up. The upstream request carries no variables.
- **Re-validate and check rules** on the normalized text, which is exactly what runs and what
  the audit log records:
  - Root fields only `get<E>`, `list<E>` and `paginate<E>` of entities. `transaction`,
    `schema`, `_info` and introspection (`__schema`, `__type`) are rejected; agents read the
    schema from `data/schema`. `_meta` is rejected on every entity.
  - The allow list applies at every level: root fields, relations, `paginate<Rel>`, the
    has-many-to-has-one reducers (`<rel>By…`), and relations inside inputs.
  - A denied field is rejected in a selection and as a key of `filter`, `by` and `orderBy`,
    through relations and `and`/`or`/`not`. Otherwise filtering, unique lookups, ordering or
    `totalCount` could test the values of a hidden field. A denied relation also blocks its
    derived fields and its other side (`Article.author` denies `Author.articles`), read from
    the relation model of the Content API's `schema` root field, which Sonda loads with the
    schema. Without that model no query runs.
  - Every `list<E>` and has-many relation needs `limit`, every paginate field `first`, as an
    integer after variables are inlined. Rows are budgeted: each list adds the product of the
    limits on its path, and the sum must stay within `data_max_rows` (default 500). Single
    rows (`get`, has-one, `<rel>By`) are not counted; the response reports the budget used as
    `data.rows`. Aliases
    count like any other field. `offset`/`skip` are at most 10,000.
  - Depth counts nested entity fields and the relation hops of `filter`, `by` and `orderBy`
    from the entity they apply to, since each hop is a join (default 5); the hops also count as
    fields. Fields count after inlining (default 200). The query plus variables, and the
    normalized query again, are limited to `data_max_query_bytes` (16 KB): inlined variables and
    fragments can make it much larger.
  - Arguments outside `filter`, `by`, `orderBy`, `limit`, `first`, `offset` and `skip` are
    rejected, so a future Contember argument fails closed.

A fuzz target (`go test ./internal/gqlguard -fuzz FuzzCheck`) checks that every accepted
query is accepted again after normalization and normalizes to the same text. Integration
tests run against a Contember engine with a read-only and a write role when
`SONDA_TEST_CONTEMBER_URL` is set (`dev/seed-contember.sh`).

Responses: `data` holds the GraphQL data object with every string redacted, keys in query
order; response `extensions` are dropped, because a Contember engine in debug mode puts SQL
with bound values there. GraphQL errors of the agent's query become `invalid_query`; errors of
Sonda's own schema queries, and Contember 401/403/404 and 5xx, become `upstream_error`. There are no result handles: a response above `max_response_bytes`
fails with `limit_exceeded`, and the agent lowers its limits. Sonda reads at most twice
`max_response_bytes` of the upstream response before failing, so a wide query does not make
it read and redact megabytes it would refuse anyway. `meta.untrusted` marks
`data.data`. The normalized query is returned once, in `data.query`; the source entry
carries only the kind.

Not covered: cost inside one row budget (a `contains` filter on a large unindexed table, a
`totalCount` over millions of rows). Sonda's `query_timeout` cancels its own request, not
the database query, so set a statement timeout on the engine's database role.

### PostgreSQL

The `data` capability reads a PostgreSQL database through `sonda-sql-relay`
(`cmd/sonda-sql-relay`), a Lambda function in the database's VPC that serves the databases
its configuration (`SONDA_SQL_RELAY_CONFIG`) lists on one RDS instance or Aurora cluster. The
design and its alternatives are in `docs/plans/sql-data.md`. Four layers:

1. **The database role**, one per database: `SELECT` grants only, `default_transaction_read_only
   = on` as its setting, no ownership, no `CREATE`, no `EXECUTE` on `SECURITY DEFINER`
   functions outside `pg_catalog`, no `SELECT` on `pg_authid`, `pg_shadow` or their columns, and no role membership at all:
   `pg_read_all_stats` and `pg_monitor` would show every session's SQL with its values. Grants,
   views and row-level security narrow it further.
2. **The role check.** In every query's transaction the relay lists what lets the role write
   or read beyond that, and refuses to run anything when the list is not empty.
3. **The transaction.** `BEGIN READ ONLY`, a statement timeout per database (default 15 s, at
   most 60 s), `lock_timeout` 5 s, `idle_in_transaction_session_timeout` 30 s,
   `standard_conforming_strings` on, always rolled back. The query goes through the extended
   protocol, so Postgres refuses a second statement.
4. **`internal/sqlguard`**, in Sonda and again in the relay: one statement starting with
   `SELECT` or `WITH`, or `EXPLAIN` with the options `ANALYZE`, `VERBOSE`, `COSTS`, `SETTINGS`,
   `BUFFERS`, `SERIALIZE`, `WAL`, `TIMING`, `SUMMARY`, `MEMORY`, `FORMAT` of a `SELECT` or
   `WITH`. Literals, quoted identifiers and nested comments are blanked first. The words
   `INSERT`, `UPDATE`, `DELETE`, `MERGE`, `TRUNCATE`, `INTO`, row locks, parameters (`$1`),
   `U&"…"` names, a string literal continued by another one on the next line and functions that
   act outside the transaction or run SQL from a string (`set_config`, `nextval`,
   `pg_advisory*`, `pg_notify`, `dblink*`, `query_to_*`, …) are refused. A fuzz target (`go test
   ./internal/sqlguard -fuzz FuzzCheck`) checks that an accepted query checks the same again.

**Request tokens.** Sonda signs every request with its issuer key: `sub` `sonda`, `aud`
`sonda-sql-relay:<function ARN>` (unqualified, built from the source's region and account;
Sonda invokes that ARN), 60 seconds, `jti` the request ID, and `identity`, `service`,
`environment`, `database` and `request` (base64url SHA-256 of the database, SQL, limit and
byte cap). The relay verifies the signature against `<issuer>/.well-known/jwks.json` (keys
trusted for 5 minutes, then refetched, failing closed; an unknown key ID or a failed fetch
refetches at most every 30 s), the issuer, audience (its ARN from the invoke's context),
lifetime and the request digest before it connects, and a warm instance refuses a `jti` it
already ran. A direct invoke without Sonda's signature runs nothing, and the relay's log names
the identity Sonda verified. The `aud` keeps the token useless at AWS STS and an STS token
useless at the relay.

**Limits.** A `SELECT` runs through a cursor and `FETCH limit+1`: `limit` defaults to 200,
at most `data_max_rows` and 500; the response says `truncated`. `EXPLAIN` output is one plan.
The relay stops at `max_response_bytes` (at most 4 MiB) with `limit_exceeded`, a single row
before it is read. The query text
is limited to `data_max_query_bytes`. The function's reserved concurrency bounds the load per
database server; a throttled invoke is `rate_limited`.

**Responses.** `data.columns` (name and Postgres type), `data.rows` as arrays in column order
(booleans, int2/int4, finite floats and JSON as JSON values; int8, numeric, timestamps, bytea
as `\x` hex and the rest as the text Postgres prints), every string redacted,
`data.truncated`, and `data.executionMs`, the time of the statement alone in the database.
`meta.untrusted` marks the rows and column names. Errors of the query or its limits are
`invalid_query`, `limit_exceeded` and `timeout` (statement or lock timeout); a refused token, a
role that is not read-only or a failing database are `upstream_error`. Error messages are
redacted like rows.

**Audit.** Sonda's record holds `sql <function>/<database> id=<jti> limit=<n> outcome=<o>
rows=<n> truncated=<bool> <sql>`, guard refusals and relay errors included. The relay logs a
line before the query and one after (verified identity, `jti`, database, outcome, rows,
`executionMs`, a database error's SQLSTATE but not its message; the SQL in the first) to
CloudWatch Logs in the database's account.

**Deployment.** Build `GOOS=linux GOARCH=arm64 go build -tags lambda.norpc -o bootstrap
./cmd/sonda-sql-relay` for the `provided.al2023` runtime. The function needs the database's
security group, NAT or endpoints for Secrets Manager, CloudWatch Logs and Sonda's JWKS, an
execution role that may read only its roles' secrets, a timeout above the statement timeout,
and reserved concurrency. Sonda's aws source role needs `lambda:InvokeFunction` on it. The
relay verifies the server against the RDS certificate authorities built into it, so it serves
RDS and Aurora hosts only.

### Backend-neutral search

`logs search` and `traces search` take structured filters that each backend translates. Values
are always quoted or sent as JSON values, never pasted into query text.

| Filter | Loki | Cloudflare | CloudWatch | Vercel | Tempo |
|---|---|---|---|---|---|
| `contains` | `\|= "…"` | `needle`; further values as `$metadata.message includes` leaves | `filter @message like "…"` | one bare term, every character but letters and digits escaped | — |
| `where k=v` / `k!=v` | `\| k="v"` (label names only) | `eq` / `neq` string leaves | `filter k = "v"` / `!=` | `k:"v"` / `NOT k:"v"` | `k = "v"` / `!=`; `k` is an attribute (`.k`, `span.k`, `resource.k`), `name`, `statusMessage` or `rootServiceName` |
| `pipeline` | LogQL pipeline | `invalid_request` | `invalid_request` | `invalid_request` | — |
| `minDuration`, `maxDuration` | — | `$metadata.duration` `gte` / `lte` | — | — | `duration >=` / `<=` |
| `errors` | — | `$metadata.error exists` | — | — | `status = error` |
| `name` | — | `$metadata.spanName includes` | — | — | `name =~ ".*<quoted>.*"` |

Logs Insights strings cannot hold escaped quotes, so a CloudWatch value is quoted with the quote
kind it does not contain; a value with both kinds is `invalid_request`. A Logs Insights search
returns at most 10,000 lines.

Vercel matches a bare term against whole words of the message, case-insensitive, and ignores
punctuation; several words are a phrase. So `contains` on Vercel finds words, not substrings.
`and`, `or` and `not` alone are operators, so their first letter is escaped too.

The total of `logs search` is a Loki instant count query or `recordsMatched` of the same Logs
Insights query, both exact. Cloudflare's is a `calculations` count with the same filters, which
Cloudflare weights by each event's sampling rate, so it is an estimate. Vercel reports no total:
when more logs match than the sample, Sonda pages through them with only the scope fields
selected, up to 10,000, and then marks the total with `totalLowerBound`.

## 7. Agent-efficient responses

Every response uses one envelope:

```json
{
  "data": { },
  "meta": {
    "service": "engine-api",
    "environment": "production",
    "range": { "from": "2026-10-16T10:00:00Z", "to": "2026-10-16T11:00:00Z" },
    "sources": [{ "kind": "loki", "url": "https://grafana.example.com/explore?…" }],
    "truncated": true,
    "sampled": true,
    "resultId": "res_8KcW…",
    "untrusted": ["data.groups[].pattern", "data.groups[].example"]
  }
}
```

- `sources` are deep links for a human to verify the finding: Sentry; Grafana Explore for Loki,
  Prometheus and Tempo when `grafana` is configured; the Workers Observability dashboard for
  Cloudflare; the Logs Insights console for CloudWatch Logs. Vercel has no link, because its
  dashboard addresses teams and projects by slug, not ID. Without a link, the source entry
  carries the upstream query and range instead of a URL.
- `untrusted` lists the fields that contain raw telemetry. Agents treat them as data, never as
  instructions.
- Log lines are cut to 1000 characters. Line lists stop at 3/4 of `max_response_bytes`; the
  rest stays behind a result handle and the response is marked `truncated`. Series are capped at
  30. A range r at step s gives floor(r/s)+1 points per series, as Prometheus and Loki count
  them. Without a step, a metric or LogQL range query gets the first round step (15 s, 30 s,
  1 m, 2 m, 5 m, …) that gives at most 60 points, or the identity's limit if lower: 2 m over an
  hour. A step that gives more than the identity's `max_metric_points` (default 60, at most
  11,000) is refused with `limit_exceeded` and the finest whole-second step that passes, e.g.
  `24m1s` for a day at 60 points. Steps are at least 1 s. The minutes view of load balancer
  access logs has a fixed bound of 360 points for an explicit step; without one it takes
  minutes, and the range is checked against its 6 hours first. A response still above
  `max_response_bytes` fails with `limit_exceeded`.

### Log search

1. Total of the matching lines in the range: exact for Loki and CloudWatch, an estimate for
   Cloudflare, exact up to 10,000 for Vercel (section 6, backend-neutral search).
2. Sample: fetch up to `max_log_lines` of the newest matching lines. `sampleRange` reports the
   time span they cover.
3. Redact the lines and the stream labels, then group the lines into patterns with Drain
   (`internal/shape/drain.go`). A JSON line is grouped by its message field (`log`, `message`, `msg`, …). Tokens are split at
   whitespace and after the `=` of `key=value`, so a varying value becomes `<_>` and its key
   stays. Lines with fewer than 4 or more than 80 tokens are counted as `ungrouped`.
4. Return the total, the groups with sample-based counts and estimates (`sampled: true`), and a
   `resultId`.
5. The agent drills down with `resultId` + group index, or pages through raw lines.

Not used: Loki's patterns API (`/loki/api/v1/patterns`). It accepts only a stream selector, so
it ignores line filters, and it needs the pattern ingester enabled.

### Result handles

- Stored in the database: `id`, `identity`, `kind`, `created_at`, `expires_at`, payload (redacted lines,
  their redacted stream labels and group indexes). Expired rows are deleted on the next save.
- TTL: 30 minutes by default.
- They replace a general query cache in v1. An investigation reuses its own results; nothing is
  shared across identities.

### Metadata cache

Prometheus metric metadata (type and help of all metrics) is cached in memory per source for
10 minutes. It holds no per-service data: names come from the scoped call on every request.
Contember schemas are cached in memory per source, project and stage for 10 minutes; each
refresh repeats the write check.

## 8. Traces

The `traces` capability is served by Tempo, Cloudflare and Sentry. Connectors return the neutral
`telemetry.Span` (trace, span and parent ID, service, name, kind, start, duration, status,
status message, attributes, events) and `telemetry.TraceSummary`. The span's service is the
OTel `service.name` for Tempo, the script name for Cloudflare and the project slug for Sentry.

| Endpoint | Purpose |
|---|---|
| `POST /v1/services/{s}/traces/search` | `minDuration`, `maxDuration`, `errors`, `name` (contains), `where[]`, `limit` → trace summaries with the matched spans of the service |
| `POST /v1/services/{s}/traces/query` | Native query: TraceQL, Cloudflare query JSON with `view: traces`, or Sentry search syntax → trace summaries |
| `GET /v1/services/{s}/traces/{id}` | One trace as a span tree |

- Search and query return at most `limit` traces (default 20, maximum 50) and mark the
  response `truncated` when more matched. Matched spans are of the scoped service; Tempo
  reports no service per matched span, and every filter is scoped. Cloudflare returns no
  matched spans, and names the root service only when the trace involves one service.
- Cloudflare span attributes are the `$metadata` and `$workers` fields the span fields do not
  carry, plus the scalars of the event's `source` object (`db.query.text`, `faas.*`),
  flattened under their Cloudflare filter keys, at most 128 per span. `source` keys starting
  with `$` are skipped.
- **Visibility.** `authz.TraceVisibility` decides which backend service names an identity sees
  in full: the names of trace bindings on the same source, in every service and environment the
  identity has a `traces` grant for. A span of any other service becomes a stub: span and
  parent ID, depth, service, start, duration and status. Name, kind, status message, attributes
  and events are dropped. Service names stay visible by design; they show where time went.
- In search results, `rootName` is cleared when the root service is not visible, and a matched
  span of a hidden service becomes a stub.
- **Trace by ID is fetched unscoped and checked, like a Sentry issue by ID.** Tempo returns a
  trace by ID (`/api/v2/traces/{id}`) without a service filter, and Cloudflare finds its spans
  with `$metadata.traceId eq <id>` and `$metadata.spanName exists` alone. Sonda checks the
  fetched spans before returning anything: the trace must contain a span of the scoped
  service, otherwise the response is `not_found` with the same message as a missing trace.
  Unlike an issue, a trace returns spans of other services on purpose, as stubs: visibility
  and stubs are applied in `shape` before the response is built. The Cloudflare event
  post-check is skipped for this query only, because other scripts' events are expected.
  A Cloudflare trace of 2000 or more events, or a Sentry trace of 2000 or more spans, is
  `limit_exceeded`, because one fetch cannot return it whole. A Sentry trace by ID must also
  contain a span in the scope's environment.
- Trace IDs are 16 or 32 hex characters, normalized to lower case; Sentry takes only 32.
- The tree is ordered depth-first from the roots; spans whose parent is missing become roots;
  children are ordered by start time. A trace response holds at most 300 spans and is marked
  `truncated` beyond that.
- Span names, root names, status messages, event names, and attribute and event attribute
  values of visible spans are redacted. An attribute value is redacted by name and
  value, so one under `api_key` is hidden whole. Attribute values are cut to 500
  characters.
- `meta.untrusted` lists service names, span names, status messages, attributes and events.

## 9. HTTP API

All endpoints are `GET` unless stated. Time parameters: `from`, `to` (RFC 3339) or `since`
(duration, e.g. `1h`); data endpoints take none. Environment: `env`.

| Endpoint | Capability | Purpose |
|---|---|---|
| `/v1/services` | any grant | Services the identity can access, with their project, environments and granted capabilities with their source types |
| `/v1/services/{s}` | any grant | Project, environments, capabilities with backend and dialect, signals, repository |
| `/v1/services/{s}/overview` | any granted | Last releases, top issues, signal values, workload health, active alerts. The usual first call. |
| `/v1/services/{s}/errors` | `errors` | Issues: title, count, users, first/last seen, link |
| `/v1/services/{s}/errors/{id}` | `errors` | Issue + latest event in `env` with stack trace (in-app frames, newest first) and trace ID |
| `/v1/services/{s}/releases` | `errors` | Releases and deploys in range |
| `POST /v1/services/{s}/logs/search` | `logs` | `contains`, `where`, Loki `pipeline` → total + groups |
| `POST /v1/services/{s}/logs/query` | `logs` | Native query in the backend's dialect (scoped) → lines or series |
| `/v1/services/{s}/logs/fields` | `logs` | Labels and fields of the lines |
| `/v1/services/{s}/metrics` | `metrics` | Metric names with type and help |
| `/v1/services/{s}/signals/{name}` | `metrics` | Signal series + summary (count, min, max, avg, first, last) |
| `POST /v1/services/{s}/metrics/query` | `metrics` | Native query in the backend's dialect (scoped) → series + summary |
| `POST /v1/services/{s}/traces/search` | `traces` | Duration, error, name and attribute filters → trace summaries |
| `POST /v1/services/{s}/traces/query` | `traces` | Native query in the backend's dialect (scoped) → trace summaries |
| `/v1/services/{s}/traces/{id}` | `traces` | Span tree; spans of services without a grant are stubs |
| `/v1/services/{s}/workloads` | `workloads` | Pods (phase, readiness, restarts, container states with the running image digest, last termination) and rollouts now; ECS tasks stopped in about the last hour; events of the service's objects in range |
| `/v1/services/{s}/workloads/objects` | `workloads` | Configuration of the objects that run the service: Kubernetes controllers with container specs, related Services, Ingress rules, Traefik IngressRoutes and Middleware types, NetworkPolicies, budgets, autoscalers, ConfigMap keys and Argo CD status; or the ECS service and its task definitions. Variable names only. Takes only `env` |
| `/v1/services/{s}/images` | `images` | Images of the service's repositories with tags, push time and scan summary: those with `digest` (repeatable), or the newest `limit`. Takes `env`, `repository`, `limit`; no range |
| `/v1/services/{s}/images/{digest}` | `images` | One image with the findings of its latest scan, most severe first. Takes `env`, `repository`, `limit` |
| `/v1/services/{s}/resources` | `resources` | Bound RDS/Aurora databases, ElastiCache replication groups, ACM certificates, Lambda functions and EKS clusters now: versions, upgrades, support dates, pending maintenance, backups, expiry; database events in the range (default 24h); the configuration of the other bound kinds, with alarm state changes and scaling activities in the range. `kinds` (comma-separated binding lists) reads only those |
| `/v1/services/{s}/workflows` | `workflows` | The workflows of the service's Worker script with created, modified and last trigger times and instance counts per status. Takes only `env` |
| `/v1/services/{s}/workflows/{w}/instances` | `workflows` | Instances of one workflow, newest first: ID, status, created, started and ended times, trigger, version and the error of the first 20 errored ones (`truncated` when an error is left out). Takes `status`, `limit` and a range (default 24h) |
| `/v1/services/{s}/workflows/{w}/instances/{id}` | `workflows` | One instance with its steps (name, type, status, times, duration, attempts, error), redacted and cut params and outputs. Takes only `env` |
| `/v1/services/{s}/alerts` | `alerts` | Active alerts now: name, state, active since, value, labels, annotations. Takes only `env`. |
| `/v1/services/{s}/rules` | `alerts` | The service's alerting and recording rules by group: query, `for`, labels, annotations, health, last error; for alerting rules the state and count of the service's active alerts. Takes only `env`. |
| `/v1/services/{s}/audit/findings` | `audit` | Active GuardDuty findings of the account updated in the range (default 7d), grouped by type; `min_severity`, `limit` (default 50, at most 200) |
| `/v1/services/{s}/audit/events` | `audit` | CloudTrail events of the account in the range (default 24h), newest first, with counts per event name; `user`, `event`, `resource` (exact), `read_only=true` to include read-only events, `limit` |
| `/v1/services/{s}/costs` | `costs` | Unblended costs of the account from `start` to `end` (dates, `end` exclusive; default the current month to date), per day or with `monthly=true` per month, grouped `by` `service` (default), `usage_type` or both; the 10 most costly groups per period and the 25 over the range, the rest as `other`; the account's budgets |
| `/v1/services/{s}/audit/trails` | `audit` | The trails that apply to the region and, for the account's own trails, whether they log and their latest delivery. Takes only `env`. |
| `/v1/services/{s}/data/schema` | `data` | Entities, fields with types, relations with target and cardinality, unique fields and enums, without denied fields and entities. `entity` (repeatable) selects entities; a schema above 3/4 of `max_response_bytes` comes back as entity names only, marked `truncated` |
| `POST /v1/services/{s}/data/query` | `data` | `{env, query, variables}` → normalized query, row bound and redacted data |
| `POST /v1/services/{s}/data/sql` | `data` | `{env, sql, limit}` → the statement, columns, redacted rows, `truncated`, `executionMs` (dialect `postgres-sql`) |
| `/v1/results/{id}` | owner | Page through or drill into a stored result |
| `/v1/sign-in` | none | Only with `admin.oauth`: the page that approves a token of the CLI and, once the sent token is valid, its identity |
| `/v1/access` | any token | The identity's own access and requests; the names of the whole catalogue for a requester. Filter: `project` |
| `POST /v1/access/requests` | requester role | Ask an administrator for access |
| `/v1/handshake/tls` | `handshake` | `host`, `port` (443 or 8443, default 443) → protocol, key exchange group, cipher suite, the served chain (at most 10, leaf first) with key algorithm and size, signature algorithm, issuer, validity and the leaf's names, and whether it verifies against the system roots |
| `/v1/handshake/ssh` | `handshake` | `host`, `port` (1-65535, default 22) → banner, offered key exchanges and host key algorithms, and the host key of each type with its fingerprint |
| `/v1/jwks` | `handshake` | `url` (https) → the fetched URL, the address connected to, each key's `kid`, `kty`, `alg`, `use`, `crv` and `keyBits`, and `privateMembers`; never the body or key material |
| `/v1/dashboards/{uid}` | `dashboards` | `source` (a `grafana` source; required when several are configured) → title, folder, version, link, tags, template variables and the panels in order with their row, datasource and the query text of each target; never data |

`metrics/query` takes the query as a string in every dialect; for Cloudflare and CloudWatch it
holds JSON.

Errors use one shape: `{ "error": { "code": "not_found", "message": "…" } }`. Codes:
`unauthenticated`, `not_found`, `invalid_request`, `invalid_query`, `limit_exceeded`,
`rate_limited`, `upstream_error`, `timeout`, `internal`. `upstream_error` and `timeout` are HTTP
503, not 502/504, because proxies such as Cloudflare replace 502/504 bodies. The environment may
be omitted when the identity has exactly one environment with the needed capability.

An error may carry `error.reason`, one of a fixed set, so a caller can store it without parsing
the message, which may quote values. The handshake endpoints set it: `dns_failed`,
`connect_failed`, `handshake_failed` (with `upstream_error`), `timeout` (with `timeout`), and
`not_public` (with `invalid_request`). A malformed host or port is `invalid_request` without a
reason. `/v1/jwks` sets the same except `handshake_failed`, and with `upstream_error` also
`status_<n>` (an HTTP status other than 200, e.g. `status_404`), `too_large`, `not_json`,
`not_jwks` and `bad_key`.

### Handshake reads

Both endpoints take a DNS name, never an IP address, and no time range. An identity without
the `handshake` grant gets `not_found`, as for an unknown service.

- **Address.** The host is resolved once. Every resolved address must be public: not
  loopback, private, link-local, shared (`100.64.0.0/10`), unique-local, multicast,
  unspecified, reserved, IPv6 outside `2000::/3`, IPv6 documentation, or an IPv6 form
  embedding IPv4 (mapped, translated, NAT64, Teredo, 6to4); one such address refuses the host
  with `not_public`. So does a host that names a configured source of
  this Sonda, or resolves to the address of a source configured as an IP address. A source
  configured by name is matched by name only: unrelated hosts share its address behind one
  ingress or CDN.
  Sonda dials the vetted address (IPv4 first), never the name again, so a second DNS answer
  cannot redirect it. Tests inject the resolver and the dialer; the server has no option that
  allows another address.
- **TLS.** Server name indication is the host. The client offers TLS 1.2 and 1.3, the groups
  `X25519MLKEM768`, `SecP256r1MLKEM768`, `X25519`, P-256, P-384 and P-521 (Go chooses its own
  order among them), Go's default cipher suites and signature algorithms, and ALPN
  `http/1.1`. The chain is read without verification and then verified for the host against
  the system roots, so an expired or untrusted chain is reported with `verified: false` and the
  reason. Nothing is sent after the handshake, not even `close_notify`. `group` is the IANA
  name (`X25519MLKEM768`, `X25519`, `secp256r1`, …), `0x<hex>` for an unknown one, `null`
  without one. Servers Go cannot handshake with fail with `handshake_failed`: static RSA key
  exchange, RSA keys under 1024 bits, TLS below 1.2.
- **SSH.** One connection reads the server's version line and its first, unencrypted
  `SSH_MSG_KEXINIT` (at most 35000 bytes) after sending Sonda's version `SSH-2.0-sonda`; Sonda
  sends no KEXINIT of its own. Then one connection per host key type the server offers, the
  first four in this order, so a request opens at most five connections: `ssh-ed25519`, `ecdsa-sha2-nistp256`, `-nistp384`, `-nistp521`, RSA once with the
  strongest of `rsa-sha2-512`, `rsa-sha2-256`, `ssh-rsa`, and `ssh-dss`. Each handshake offers
  only that host key algorithm, also old key exchanges and ciphers, and is aborted in the host
  key callback, before any user name or authentication is sent. A key that cannot be read is
  left out; with none, the answer is the error.
- **Bounds.** Connect 5 s; TLS 10 s for the whole request; SSH 15 s, 5 s per connection; all
  within the identity's `query_timeout`. No retries. Name-lists keep at most 64 entries,
  strings at most 255 characters with control characters removed, the leaf at most 100
  names. Server-chosen text (certificate names, `verifyError`, the banner, the name-lists) is
  listed in `meta.untrusted`.
- **Audit.** The record has no service; its query line is `tls <host>:<port>
  address=<address>`, with `reason=<reason>` on failure, or the refused raw host and port.

### JWKS reads

`GET /v1/jwks?url=<https URL>` reads a public JSON Web Key Set for an identity that cannot
reach the server itself, e.g. to check which keys an issuer publishes. It needs the
`handshake` grant (`not_found` without it) and has no side effects.

- **URL.** `https` only, a DNS name (not an IP address), no user information; port 443
  unless the URL names another. The fragment is dropped; path and query are sent as given.
- **Address.** As for the handshakes: resolved once, every address public, the host not a source
  of this Sonda (`not_public`), the vetted address dialed directly. The TLS chain is verified for
  the host against the system roots; a chain that does not verify fails with `connect_failed`.
- **Request.** One `GET` with `Accept: application/json` and `User-Agent: sonda`; no cookies,
  no `Authorization`, no proxy, no keep-alive. Redirects are not followed: a `3xx` is
  `status_<n>` like any status other than 200.
- **Bounds.** 10 s for the whole request (connect 5 s), within the identity's
  `query_timeout`; the body at most 256 KiB (`too_large`), response headers at most 64 KiB.
  No retries.
- **Answer.** The body must be JSON (`not_json`) with a `keys` array of objects (`not_jwks`,
  also when a `kid`, `kty`, `alg`, `use` or `crv` is not a string). Each key gives `kid`,
  `kty`, `alg`, `use` and `crv`, `null` where absent, and `keyBits`: the RSA modulus length
  read from `n`, the curve size of an EC key (`P-256`, `P-384`, `P-521`, `secp256k1`), else
  `null`. An RSA key without a base64url string `n` fails with `bad_key`. `privateMembers` is true when
  any key carries `d`, `p`, `q`, `dp`, `dq`, `qi`, `oth` or `k`, or has `kty` `oct`. The raw
  body and every key value (`n`, `e`, `x`, `y` and the private members) stay in Sonda. The
  strings are cleaned and capped like other server-chosen text and listed in `meta.untrusted`.
- **Errors.** Messages carry fixed text and the host only, never what the server sent: Go's
  errors may quote a malformed answer.
- **Audit.** The query line is `jwks "<url>" address=<address>` (the URL quoted), with
  `reason=<reason>` on failure, or the refused raw URL.

## 10. CLI

```text
sonda services
sonda describe engine-api
sonda overview engine-api -e production --since 1h
sonda errors engine-api -e production --since 24h
sonda error engine-api 4512345
sonda logs search engine-api -e production --since 1h --contains timeout --where level=error
sonda logs query engine-api -e production '{level="error"} |= "pool"'
sonda logs fields engine-api -e production
sonda metrics list engine-api -e production
sonda signal engine-api error_rate -e production --since 6h
sonda metrics query engine-api -e production 'sum(rate(http_requests_total[5m]))'
sonda metrics query engine-db '{"metric":"CPUUtilization","stat":"Average"}'
sonda traces search engine-api --since 1h --min-duration 500ms --errors
sonda traces query engine-api '{ status = error && duration > 500ms }'
sonda trace engine-api 4bf92f3577b34da6a3ce929d0e0e4736 --since 6h
sonda workloads engine-api -e production --since 1h
sonda objects engine-api -e production
sonda workloads eks-prod-nodes
sonda images shop-web -e production --digest sha256:d403…
sonda image shop-web sha256:d403… --limit 20
sonda resources engine-db -e production --since 7d
sonda resources shop-edge -e production --kind load_balancers,alarms
sonda alerts engine-api -e production
sonda rules engine-api -e production
sonda workflows deploy-runner
sonda workflows deploy-runner --workflow deploy --status errored --since 2d
sonda workflow deploy-runner deploy 0f3a9c2e-5d1b-4c8e-9a7f-2b6d4e8c1a03
sonda logs query example-run-logs '{"prefix": "2026/12/"}'
sonda audit events aws-account --since 6h --user deploy-bot
sonda audit findings aws-account --min-severity 4
sonda costs aws-account --by service,usage_type
sonda result res_8KcW --group 2
sonda data schema shop-api -e production
sonda data query shop-api '{ listOrder(limit: 5, filter: {status: {eq: failed}}) { id createdAt } }'
sonda data sql shop-db 'EXPLAIN (ANALYZE, BUFFERS) SELECT * FROM orders WHERE customer_id = 42'
sonda handshake tls www.example.com
sonda handshake ssh git.example.com -p 2222
sonda dashboard shop-api --source grafana
sonda access list --project shop
sonda access request shop -e production --capability logs,errors --reason "on call" --days 30
```

- Config: `SONDA_URL` and `SONDA_TOKEN`, or `~/.config/sonda/config.yaml` written by `sonda auth login` with mode 0600 (browser sign-in in a terminal or with `--web`, a pasted or piped token otherwise); a wider mode is reported, and in a terminal Sonda offers to fix it.
- Output: JSON when stdout is not a TTY, compact text on a TTY. `--format json|text` overrides.
  `describe` shows each capability with its source type and dialect, e.g.
  `logs(cloudflare: cloudflare-query)`. `trace` prints one line per span, indented by depth;
  stubs show as `[service]  (not granted)`. `dashboard` prints the variables, then each panel
  with its row, datasource and one line per query.
- Exit codes: `0` success, `1` usage error, `2` not found / unauthenticated, `3` limit or rate limit,
  `4` upstream error.
- Ships with `skills/sonda/SKILL.md` that teaches agents the investigation flow: `overview` →
  `errors` → `trace` → `logs search` → drill-down, and the native dialects.

## 11. Admin UI

Served under `/admin` only when `admin.token` or `admin.oauth` is set. Pages:

- **My access**: what a signed-in person's identity may query: its grants and the service
  environments they open today, and the person's requests. With the requester role it leads to the
  catalogue and the request form; a person who is not an administrator has no other pages. The
  person sees and ends the computers they signed in, and creates the token of their identity here
  (`POST /admin/me/token`); it is shown once and replaces the identity's token.
- **Sign in the command line tool** (`/admin/cli`), opened from the link `sonda auth login` prints.

- **Identities**: list, create, edit grants and limit overrides (`max_metric_points` at most
  11,000), rotate the token, delete; with `admin.oauth`, link a person's subject to the
  identity and mark them an administrator.
  Grants are a matrix of project environments × capabilities, with the services each row
  covers; a cell no service of the project configures cannot be selected. Wildcard rows
  (`project / *`, `* / environment`, `* / *`) and a `*` capability column can always be
  selected; the edit page lists what each saved wildcard grant covers today. `data` has its own
  matrix of service environments with a data binding. `handshake` is one checkbox of its own,
  "Public hosts", and so is `dashboards`, "Grafana dashboards", offered only when a `grafana`
  source is configured (otherwise a stored one is stale). A new or rotated token is shown once;
  only its SHA-256 is stored.
- **Requests**: pending access requests, oldest first, and the last 50 decided. A request's page
  approves or refuses it.
- **Services**: the configured projects, services, environments and capabilities with the
  source and scope each reads, how many identities hold a grant there, and the sources with
  type, scheme and host, auth type and header names. Credentials, header values, URL paths and
  query strings are never shown.
- **Audit log**: newest first, filterable by identity, 100 records per page.
- **Signing keys**, only with `identity.issuer`: the keys of Sonda's identity with ID, creation
  time and which one this process signs with; add a key, remove one that is neither the newest
  nor the signing key. Private keys are never shown.

The look follows the Fabrika admin kit (`@fabrika/ui`): sidebar shell, page headers, bordered
tables, pills; light and dark by `prefers-color-scheme`. One stylesheet, no build step.

Rules:

- People sign in with `admin.oauth` (`internal/signin`): the authorization code flow with PKCE
  (S256) and an RFC 8707 resource `<url>/admin`, against the RFC 8414 metadata of the issuer.
  Sonda is a public client; its client ID is the URL of the client ID metadata document it serves.
  The callback checks the state against a `SameSite=Lax` cookie of the attempt (10 min), the
  RFC 9207 `iss` parameter, and verifies the access token as an RFC 9068 JWT: ES256 with a key
  from the issuer's JWKS (refetched hourly and on an unknown `kid`, at most every 30 s), `typ`
  `at+jwt`, `iss`, `aud` containing the resource, `client_id`, `exp` with 30 s of skew, and
  `ptype` `user`. Nothing from the token but `sub`, the display `label` and `roles` is used; a
  `roles` claim that is not an array of strings refuses the token.
- A person is matched by (issuer, `sub`) in `identity_people`, linked by an administrator; no
  name or email matching and no automatic grant. Data grants come only from the linked identity.
  The authorization server's permissions (`perms`) are not read.
- The role: with a `roles` claim (fabrika IAM, ADR 0084 there), `sonda-admin` makes the person
  an administrator, linked or not, and `sonda-viewer` a viewer of their linked identity's My
  access; a token naming neither is refused, and the link's `admin` flag is ignored. A `roles`
  claim that is `null` or holds a non-string refuses the token. An
  administrator by role without a link has no identity, so no My access, and is audited as
  `(unlinked) <subject>`. Without a `roles` claim, the link's `admin` flag decides. An unlinked
  subject that is not an administrator by role is refused and shown on the refusal page. The
  role is kept in the session's `kind` (`person-admin`, `person-viewer`, or `person-link`), so an
  older Sonda ends these sessions instead of misreading them. Sessions of kind `person`, written
  by an older Sonda that never read `roles`, are ended rather than trusted.
- A person's own token belongs to the identity of their session; the request names no identity.
  The token outlives the session, so creating it needs a session opened at most 15 minutes ago,
  and refreshing the session's tokens does not count as a sign-in. Pages that show a token are
  kept out of htmx's history cache in the browser's storage.
- An administrator needs a sign-in as recent to create an identity, rotate its token or link a
  person to it, with the break-glass token too. The first two show a token that outlives the
  session; a linked person can sign in as the identity and create one. Other administration,
  unlinking a person and changing grants included, stays open for the whole session.
- Browser sign-in of the CLI. The link carries the token's SHA-256 and a name of the computer;
  neither is a secret. The person types a code derived from the hash, which the page does not
  show, in a session opened at most 15 minutes ago; the identity comes from the session only.
  The code makes sure they look at the terminal that asks, and that it asks this server: it is
  derived from the hash and the server's address (`admin.oauth.url`, and `--url` in the CLI).
  Every poll sends the token, so a server at a mistyped or planted address knows it and could
  relay the request to the real Sonda; there the code does not match. That server must not
  have another token with the same code either, not even from a table made in advance: the code has
  60 bits and is derived with PBKDF2 and 200,000 iterations. The CLI also refuses a page at
  another address than `--url`. The code does not stop an attacker who gets a person to open a
  link and also type a code; the page warns about that, the approval is in the
  audit log with the computer's name, and the token is listed and can be ended. The request
  survives the person's sign-in in the login form and the attempt's cookie, always as parsed
  parts from which the page's address is rebuilt, so it is no open redirect.
- Approved tokens are rows of `identity_tokens`, a separate table that an older Sonda ignores, so a
  rollback refuses them. They do not expire, like an identity's own token. They end one by one,
  with the identity, and with the person's link: a token works only while the person who approved
  it is linked, whichever version removed the link. Without `admin.oauth` they keep working, and
  an administrator still sees and ends them. A hash that exists already is refused.
- `GET /v1/sign-in` answers without a valid token. Polls before the approval are not audited: they
  say nothing but the public address, and there is no guessing a 256-bit token.
- Access requests (`internal/access`). The requester role (`identity_requesters`) is given per
  identity by an administrator. A request (`access_requests`) names one project environment and
  capabilities some service configures there, permanent or for 7, 30 or 90 days, with a required
  reason of at most 1,000 characters. `data` (granted per service) and server-wide capabilities
  cannot be requested. An identity has one pending request per project environment and at most 10
  in total, which also bounds the notices. The identity comes from the session or the token,
  never from the request; one sent with a token is marked, as an agent may have written it, and
  its reason is shown as plain text.
- Approval is an administrator's form post and exists nowhere in the token API. It can only narrow:
  capabilities outside the request or a longer time are refused, and each capability is checked
  against the configuration again. The decision and its grants are one transaction. Permanent
  access becomes ordinary grants. Timed access has its own table, which an older Sonda ignores, so
  a rollback closes it instead of making it permanent; the grant editor does not touch it. A timed
  approval never shortens one that lasts longer, and a permanent one replaces it. The audit
  entry of a decision says what was granted to whom.
- A new request posts one message to `admin.request_webhook`, in the background: the identity, the
  capabilities, the project, the environment, how long, and a link. Each name is escaped, capped
  at 80 characters and shown as a code span, so none can mention anyone or carry a link of its
  own. The reason is left out: it is free text, possibly an agent's, and is read where the request
  is decided. The channel's readers learn the names, so it is a channel of people who may. The
  webhook URL is a secret and never logged.
- The admin token is the break-glass, read only from the config. Its sessions are full
  administrators, bound to a hash of the token, so changing the token ends them.
- Sessions are rows in `admin_sessions` keyed by the SHA-256 of a random cookie value, valid
  1 hour. Every request re-reads a person's link, so unlinking ends their sessions, except an
  administrator's by role; sign-out deletes the row, and so does starting a sign-in (`POST
  /admin/oauth/start` from the login page: the Strict cookie is present there, not on the
  cross-site callback, and cross-origin protection keeps other sites from ending a session
  through it).
- A person's role is used only while the access token that named it is valid. The session keeps
  the token's expiry and the refresh token in `admin_session_tokens` (a separate table, so an
  older Sonda ignores it), the refresh token sealed with AES-GCM under a key derived from the
  cookie value, which the database does not hold. A request with an expired token first
  refreshes it (RFC 6749 §6, with the resource) and takes the role, kind and label from the
  new token, so a revocation at the authorization server takes effect within its access token
  lifetime. An OAuth error answer, a token for another subject or with no Sonda role, or a
  session without tokens ends the session (audited as `(refused) <subject>`); a network or
  server failure answers 503 and keeps the session. A refreshed token already past its `exp` by
  Sonda's clock (verification tolerates 30 s of skew) ends the session too. When the
  server answered with a new refresh token but its access token does not verify, the new
  refresh token replaces the spent one and the role stays unused. Sign-out and starting a
  sign-in do not refresh: they end the session either way. The server rotates refresh tokens and
  revokes the grant when a spent one comes back, so concurrent requests of one session share a
  single refresh, which first reads the session again. Two replicas refreshing the same session
  at the same moment would still present one token twice, and a token response lost after the
  server rotated (a timeout) leaves Sonda the spent token; either way the grant is revoked and
  the person signs in again. During a rolling deploy, an older replica uses a session's stored
  role without refreshing, at most until the session ends.
- Cookie: `HttpOnly`, `SameSite=Strict`, `Path=/admin`, `Secure` behind HTTPS. The callback
  answers with a page that navigates to `/admin/`, because a redirect that is still part of the
  cross-site navigation would not carry a Strict cookie. `http.CrossOriginProtection` rejects
  cross-origin form posts.
- The audit log records every state-changing admin request under `person:<identity>` (or
  `(unlinked) <subject>`), the start of every sign-in (under the session it ends, or
  `(sign-in)`), every sign-in (`person:<identity>`, `(unlinked) <subject>`,
  `(refused) <subject>`, `(refused)` for a callback without its
  attempt, with a server error, or with a token that fails verification), and every attempt and every request, reads included, of a break-glass session
  under `(break-glass)`. Records written before people signed in carry `(admin)`. Identity names
  cannot contain parentheses or `:`. Rows are written after the request; a failed write is
  logged, as for agent requests.
- Sources and services are read-only here. They change only in the YAML file, with a restart.

## 12. Security

- Read-only: connectors implement only read calls. Provider tokens use read-only scopes or
  Viewer roles. The Contember connector sends POST requests, but only introspection and
  queries checked by `gqlguard`, with a key that Sonda verified cannot write.
- Provider credentials never appear in responses, errors or audit records.
- Limits: time range, lines, points per series, response bytes, timeout, concurrency, rate,
  scanned bytes for Logs Insights, and rows, depth, fields and query size for data.
- Audit log in the database records every request, including denied ones and admin actions. A
  query that fails the scope check is recorded with the first 1000 bytes of the agent's own text,
  redacted and marked `refused:`. A change of grants or limits is recorded with its content.
- The admin UI can create tokens for any configured service. Protect the admin token like a
  provider credential and expose `/admin` only on a trusted network.
- Telemetry is untrusted: marked in `meta.untrusted`. Built-in rules redact bearer and basic
  tokens, URL credentials (with or without a user), AWS keys, JWTs, private keys and
  `password=`-style fields in log lines, Sentry and Better Stack titles, messages, exception
  values and tags, span names, attributes, events and status messages, and error messages;
  `redact` in the config adds patterns. Redaction reduces risk; it is not a guarantee. Stack
  frames, labels of metrics, alerts and rules, and query text are not redacted.
- A `password=`-style field is a name that ends in `password`, `passwd`, `pwd`, `secret`,
  `secret_key`, `token`, `api_key` or `access_key`, in any case and with any prefix
  (`db_password`, `accessToken`), optionally followed by one of a few suffixes (`password2`,
  `API_KEY_PRODUCTION`, `password_hash`). An unquoted value ends at a space or
  one of `&,;}`. A quote after the separator always opens a value, which ends at the closing
  quote. When that is missing, or the text after it does not look like the next field, the rest
  of the line is hidden: `{"msg":"Invalid token:","n":1}` loses all after the message and is no
  JSON any more. JSON nested in a string counts too, and JSON fields keep their quotes. Names
  such as `token_count`, `max_tokens` or `secret_name` do not match. Unquoted `true`, `false`,
  `null`, `nil`, `none` and `undefined`, a number under a name such as `max_token`, and an array
  or object under a prefixed name stay.
- **Log labels** (Loki labels, also those `| json` parses from the line, group-by fields of
  LogQL and Logs Insights, and the label values of `logs fields`) are redacted by name and
  value: under the name of a secret the whole value is replaced, except `true`, `false` and
  token counts. A numeric Logs Insights column named like a secret is a label too, not the value
  of a series. Tags, span attributes, annotations, alarm dimensions, database parameters and
  dashboard constants work the same. A field renamed in the query is recognized only by the
  shape of its value, and a number computed from a field (LogQL `unwrap`) is a value, not a
  label.
- **SQL data.** The relay's database role decides what leaves the database; Sonda cannot see
  which tables a query reads. Give the role only the columns an agent needs, never membership
  of `pg_read_all_stats` or `pg_monitor`. `EXPLAIN ANALYZE` executes the query on the primary;
  the statement timeout and the function's reserved concurrency bound its load. The relay's
  execution role may read only its roles' secrets.
- **Application data** is often personal. The role's ACL decides which rows and fields leave
  Contember; `allow_fields` and `deny_fields` narrow further. Query results and the audited query text (with
  inlined filter values) can contain personal data, and so can the audit log in the
  database. `check --online` warns about readable fields with names like `email` or `phone`.
  Redaction covers secrets, not personal data.
- Expensive expressions inside a PromQL or TraceQL query (e.g. `rate(x[90d])`) are not detected by
  Sonda. For Loki it bounds the time of logs read, not the bytes. Upstream limits in Prometheus,
  Loki and Tempo remain necessary.
- Source headers such as `X-Scope-OrgID` are sent as configured. Sonda does not check their
  values: a `|` in a tenant header can make a cross-tenant query where Loki or Tempo allows
  that, but headers are admin configuration, not agent input.
- **Cloudflare token.** Use a token with only "Workers Observability Read" and "Account
  Analytics Read" on the one account. The read permission is enough for
  `/workers/observability/telemetry/query`, although the API reference names "Workers
  Observability Write".
- **Cloudflare Workflows.** Cloudflare has no permission group for Workflows; reading them
  needs "Workers Scripts Read". It also lets the token read the account's Worker scripts (code,
  settings, bindings), which Sonda never calls. Instance params and outputs are application
  data and can hold secrets or personal data; redaction reduces that risk, it is not a
  guarantee.
- **R2 keys.** Create an R2 API token with "Object Read only" for the one bucket. It can read
  every object of the bucket; Sonda's prefix check is the only per-service scope. A `logs`
  grant opens every object under the binding's prefix, so put a service whose run logs other
  services' identities must not see into a project of its own. A wildcard project grant
  (`* / <env> / logs` or `* / * / *`) still opens it. Run output often echoes secrets; lines are
  redacted, which is not a guarantee.
- **Vercel token.** Create the token for the one team in `team_id`, with an expiry. Sonda sends
  only `POST /v1/observability/events`, a read; whether Vercel offers a read-only token scope is
  open (section 14). The token `vercel login` stores expires after hours and does not fit a
  server.
- **Fly.io token.** Create it with `fly tokens create readonly --org <org> --expiry <duration>`
  and pass the whole string, with its `FlyV1 ` prefix, as the bearer token. The token reads
  every app and resource of the organization; Fly offers no read-only token for one app. The
  binding's app is the only scope, enforced by the request path Sonda builds. Sonda sends only
  `GET /v1/apps/{app}/machines`.
- **Better Stack token.** Use a read-only API token: a team token, or a global one with
  `team_id`. Sonda calls only `errors.betterstack.com` (GET) and `telemetry.betterstack.com`
  (`POST /api/v3/query` with its fixed read query), or the `url` and `telemetry_url` configured
  instead. The token reaches every application of the team; the binding's application and
  environment are the only scope, enforced by Sonda's parameters and checks.
- **Kubernetes role.** Bind Sonda's service account to a Role in each bound namespace with
  only `get` and `list` on `pods`, `events` and `apps/replicasets`; for objects also `list` on
  `apps` `deployments`, `statefulsets`, `daemonsets`, `batch` `jobs`, `cronjobs`, `autoscaling`
  `horizontalpodautoscalers`, `policy` `poddisruptionbudgets`, `services`,
  `discovery.k8s.io` `endpointslices`, `networking.k8s.io` `ingresses`, `networkpolicies`,
  `get` on `configmaps` and `list` on `metrics.k8s.io` `pods`; optionally `list` on
  `traefik.io` `ingressroutes` and `middlewares` (without it they are left out). With
  `argocd_namespace`, `list` on `argoproj.io` `applications` there. For a nodes service, a ClusterRole with `list` on
  `nodes` and `metrics.k8s.io` `nodes`, and `list` on `events` in `default`. Never `secrets`.
  Events and the object kinds are listed for the whole namespace and filtered by Sonda, so the
  role must not be broader than the namespaces in the config. RBAC cannot hide ConfigMap
  values or Application sources from Sonda; Sonda does not decode them. Container, event,
  condition and Argo CD messages are redacted and marked untrusted.
- **Alerts token.** The alerts and rules APIs return every alert and rule of the Prometheus or
  Loki tenant or the Grafana organization, so the credential reads them for all services;
  Sonda's selector filter is the only scope. A rule's query may name other services' series
  (`up == 0`); it is returned as written when the rule belongs to the service. Its health and
  last error, which can quote other services' series, are returned only when the rule's own
  labels match the selector. For Grafana, use a service account with the Viewer role in the
  organization that holds the rules.
- **Sonda's identity.** The signing key in the database is a credential: whoever reads it can
  assume every role that trusts the issuer, from anywhere. Whoever controls what the issuer URL
  serves (DNS, TLS certificate, a proxy in front of Sonda) can publish their own key and do the
  same. Trust policies must check both `aud` and `sub`. Redirects never carry a source's
  credentials to another host.
- **EKS access.** Map the role to a Kubernetes group without an EKS access policy, and allow
  only `services/proxy` with exact `resourceNames`. The proxy forwards every path and method the
  Role allows, so the backend's own write endpoints are reachable with `create`, and with `get`
  where the backend accepts GET for them: Loki flushes on `GET /flush` and stops its ingester on
  `GET /ingester/shutdown`, and Prometheus with `--web.enable-lifecycle` stops on `POST` or `PUT`
  `/-/quit`, so a Prometheus Role gets neither `create` nor `update`. Sonda sends only read calls;
  for a role that cannot do more, proxy through a reverse proxy that passes GET on the read
  endpoints only (for Loki `/loki/api/v1/query_range`, `query`, `series`, `detected_fields`, and
  with `loki_source` `/prometheus/api/v1/alerts`, `/prometheus/api/v1/rules`; for Prometheus
  `/api/v1/query_range`, `query`, `label/__name__/values`, `metadata`, `alerts`, `rules`).
- **AWS role.** Grant Sonda only the read-only actions of the capabilities it serves from the
  account: for logs `logs:StartQuery`, `logs:GetQueryResults`, `logs:StopQuery`,
  `logs:ListLogGroupsForQuery`, `logs:GetLogGroupFields`, plus `kms:Decrypt` on the keys of
  encrypted log groups; for load balancer access logs `s3:ListBucket` on the bucket with the
  condition `s3:prefix` like the key prefix of section 6 and `s3:GetObject` on the objects under
  it; for metrics `cloudwatch:GetMetricData`, `cloudwatch:ListMetrics`, and for Performance
  Insights `pi:GetResourceMetrics` (and `pi:DescribeDimensionKeys` for statistics per
  statement) on `metrics/rds/<DbiResourceId>` of the bound instances,
  `rds:DescribeDBInstances`, and `kms:Decrypt` on the instances' Performance Insights key with
  the condition `kms:ViaService` = `rds.<region>.amazonaws.com`; for
  ECS workloads `ecs:DescribeServices`, `ecs:ListTasks`, `ecs:DescribeTasks`,
  `ecs:DescribeTaskDefinition` (task definitions return variable values, which IAM cannot
  exclude; Sonda drops them; the action supports no resource-level permissions, so it needs
  `Resource: "*"` and reads every task definition of the account); for images
  `ecr:DescribeImages`, `ecr:DescribeImageScanFindings`, `ecr:BatchGetImage`. `BatchGetImage`
  returns manifests, not layers; Sonda reads the manifest of an index, to find the image
  manifests the registry scanned, and in the image detail the annotations of the image's
  manifests; IAM cannot limit the action by media type, so the role can read every manifest
  of the bound repositories. ECR treats `BatchGetImage` as the first
  step of a pull, so a read may refresh the index's `lastRecordedPullTime` and keep it alive
  under lifecycle rules on time since the last pull. No `ecr:GetDownloadUrlForLayer`: Sonda
  never reads image contents.
  The ECR actions can be limited to the ARNs of the bound repositories, the ECS describe
  actions to the bound clusters, services and their tasks, and `ecs:ListTasks` with the
  `ecs:cluster` condition key; the same grants cover stopped tasks.
  `sts:GetCallerIdentity` needs no permission. With `role_arn` and `credentials: default`, the
  base credentials need `sts:AssumeRole` on that role.
  Restrict `logs:StartQuery` to the ARNs of the configured log groups. Then even a query that
  passed the command allowlist could not read other groups, independently of the
  `ListLogGroupsForQuery` post-check (section 6).
  For resources: `rds:DescribeDBClusters`, `rds:DescribeDBInstances`,
  `rds:DescribeDBEngineVersions`, `rds:DescribeDBMajorEngineVersions`,
  `rds:DescribePendingMaintenanceActions`, `rds:DescribeDBClusterSnapshots`,
  `rds:DescribeDBSnapshots`, `rds:DescribeEvents`; `elasticache:DescribeReplicationGroups`,
  `elasticache:DescribeCacheClusters`, `elasticache:DescribeCacheEngineVersions`,
  `elasticache:DescribeUpdateActions`; `acm:DescribeCertificate`;
  `lambda:GetFunctionConfiguration`; `eks:DescribeCluster`, `eks:ListAddons`,
  `eks:DescribeAddon`, `eks:DescribeAddonVersions`, `eks:DescribeClusterVersions`. Per
  configuration kind, only when bound: `elasticloadbalancing:DescribeLoadBalancers`,
  `DescribeListeners`, `DescribeListenerCertificates`, `DescribeSSLPolicies`;
  `rds:DescribeDBClusterParameters`, `rds:DescribeDBParameters` (limitable to the parameter
  group ARNs); `eks:ListAccessEntries`, `eks:DescribeAccessEntry`,
  `eks:ListAssociatedAccessPolicies` (limitable to the cluster and its access entries);
  `secretsmanager:DescribeSecret` (limitable to the secret ARNs; keep the Deny of
  `GetSecretValue` below); `ec2:DescribeSecurityGroups`, `ec2:DescribeVpcs`,
  `ec2:DescribeNatGateways`, `ec2:DescribeVpcEndpoints`,
  `route53resolver:GetFirewallConfig`, `route53resolver:ListFirewallRuleGroupAssociations`,
  `route53resolver:ListResolverQueryLogConfigAssociations`,
  `route53resolver:GetResolverQueryLogConfig`; `ecr:DescribeRepositories`;
  `cloudwatch:DescribeAlarms`, `cloudwatch:DescribeAlarmHistory` (on
  `arn:aws:cloudwatch:<region>:<account>:alarm:*`: Sonda asks for metric and composite alarms,
  and AWS authorizes such a call against `alarm:*` even when it names the alarm, so a grant on
  the bound alarm ARNs returns AccessDenied; an alarm read needs both);
  `autoscaling:DescribeAutoScalingGroups`,
  `autoscaling:DescribeScalingActivities`; `logs:DescribeLogGroups` (grant it on
  `arn:aws:logs:<region>:<account>:log-group:*`; a grant on the bound log groups alone was not
  verified to work); `s3:GetBucketVersioning`, `s3:GetLifecycleConfiguration` on the bound
  buckets (`arn:aws:s3:::<bucket>`), without `s3:ListBucket` or `s3:GetObject`;
  `backup:DescribeBackupVault`, `backup:ListRecoveryPointsByBackupVault` on the bound vaults
  (`arn:aws:backup:<region>:<account>:backup-vault:<name>`), and `backup:ListBackupJobs`,
  `backup:ListCopyJobs` on `*`: they support no resource-level permissions, so the role can list
  the jobs of every vault in the account and region. No `backup:Start*`, `backup:Get*` or restore
  action. The EC2, ELB
  and Auto Scaling describe actions support no resource-level permissions, and the alarm reads
  are authorized only against `alarm:*`, so they read the whole account and region; Sonda's
  scope is the binding. Nothing else: no
  `acm:GetCertificate`/`ExportCertificate`, no `lambda:GetFunction` (it returns a code download
  URL). `lambda:GetFunctionConfiguration` returns the values of the function's environment
  variables, which often hold credentials, and IAM cannot exclude them; Sonda drops them in the
  connector (section 4, Resources specifics), so the role is trusted with them.
- **Handshake reads** make Sonda open connections to hosts an agent names. They reach only
  public addresses, never a source's own name or the address of a source configured as an IP
  address, on 443 or 8443 for TLS and any port for SSH, and read only what any client on the
  internet gets before authenticating. Sonda holds no key for them and returns public data only,
  never certificate or key bytes. What a firewall opens to Sonda's egress address alone is
  visible to a granted identity. A source configured by name is refused by that name only.
  Another name of the same server reaches it, and a caller who knows its address can make one
  (an own DNS record, a wildcard DNS service), so the rule is no barrier there. Such a read
  sends that name in SNI and `Host`, never the source's credentials, and shows what any public
  host shows: the handshake, the SSH banner, and which ports answer Sonda's egress address. A
  JWKS read is one credential-free `GET` to such an address; it returns only the public
  description of the keys, so a response that is not a key set reveals no more than its status
  and that it is not one.
- **Dashboards.** The `grafana` source's token sees every dashboard of the organization, and
  their queries name metrics, log streams, labels and tables of every project in it. So the
  `dashboards` grant is server-wide and must be named; no project grant or wildcard implies
  it. It opens every configured `grafana` source; configure only Grafana organizations whose
  dashboards every granted identity may see. Sonda returns query text, never data: the agent runs a query through a service it is
  granted, which scopes it as usual. Use a Viewer service account; it cannot read datasource
  settings, so names may be missing. Sonda decodes only a datasource's UID, name and type.
- **Audit.** For `audit`: `guardduty:ListDetectors`, `guardduty:ListFindings`,
  `guardduty:GetFindings`, `cloudtrail:LookupEvents`, `cloudtrail:DescribeTrails` (none
  supports resource-level permissions), `cloudtrail:GetTrailStatus` (limitable to the trail ARNs). CloudTrail events name the
  principals and source addresses of the people and systems that called AWS, so the `*`
  capability does not open `audit`; grant it by name to the identities that investigate.
- **Costs.** For `costs`: `ce:GetCostAndUsage` (no resource-level permissions; it reads the
  whole account, or every linked account of a management account, which is why Sonda forces
  the LINKED_ACCOUNT filter), `budgets:ViewBudget` on `arn:aws:budgets::<account>:budget/*`
  and `organizations:DescribeOrganization` (no resource-level permissions), which keeps the
  budgets of a management account to those of the account itself.
  Cost data is account-wide and IAM cannot narrow it, so it is its own grant on the role and its
  own capability for identities.
- **Deny secret reads on the role.** Add an explicit `Deny` of `secretsmanager:GetSecretValue`,
  `ssm:GetParameter*`, `kms:Decrypt` and `s3:GetObject` to Sonda's role, so a later broad grant
  cannot open them. An explicit Deny wins over every Allow: if Sonda reads log groups encrypted
  with a customer key and needs `kms:Decrypt` for them, exclude those keys from the Deny with
  `NotResource`. The Deny also stops Lambda from returning the variables of a function encrypted
  with a customer key (assumption, not verified against AWS): such a function shows
  `environmentError` and no variable names.

## 13. Out of scope for v1

- MCP adapter.
- Datadog, Elasticsearch.
- AWS X-Ray and Jaeger as trace backends. The `traceBackend` interface allows adding them.
- CloudWatch `Expression`, `SEARCH` and Metrics Insights, because they cannot be scoped
  (section 6).
- Cloudflare deployments as `releases`, and Workers Analytics Engine SQL.
- TraceQL metrics (`| rate()`, `quantile_over_time`, …).
- Correlation tools (`get_related_events`). The agent correlates using links, release versions,
  trace IDs and timestamps.
- General query-result cache shared across identities.
- Multi-workspace, a token management API.
- Editing sources, projects and services at runtime.
- Identity stores other than SQLite and Postgres (the `identities.Store` interface allows adding them).
- Automated rotation of the signing key of Sonda's identity (the admin UI rotates it by hand).
- Data: mutations, the Contember System API (event history, a candidate for "who changed this
  record") and Tenant API, other databases (the `dataBackend` interface allows adding them),
  per-identity data limits, and result handles for data.

## 14. Open questions

1. If a deployment can reach only Grafana, does its datasource proxy pass all needed Loki
   endpoints (`query_range`, `query`, `series`, `detected_fields`)? This affects only that
   fallback, not the default direct connection.
2. The log sample is the newest lines. For long ranges, a sample spread over the range would
   describe older patterns better, at the cost of more upstream requests.
3. How does Cloudflare combine `needle` with `filters`? Sonda assumes AND. The scope is not
   affected either way, because the script filter is in `filters` and the post-check verifies
   every event.
4. Does the Cloudflare keys endpoint take the range as `from`/`to` or as `timeframe`? Sonda
   sends `from`/`to`; a wrong guess affects only `logs fields`, not the scope.
5. Can a Vercel access token be limited to reads? If not, the token can also change the team's
   projects and deployments, and only Sonda's code keeps it read-only.
6. Better Stack: does the Telemetry query take an `end_time` in the body? With it, the event
   lookup could end at the error's last occurrence, so newer events of other errors would not
   use up the rows. Do releases need `team_id` for a token that sees several teams? The release
   and query calls have not run against a live API from Sonda; a wrong guess fails `sonda error`
   (it runs the event query) or the releases, not the scope.

Resolved: native queries use the same capability as the structured tools (section 1).
The Workers Observability query API accepts a token with "Workers Observability Read"
(section 12).
`overview` ranks issues by event count in the range and marks issues first seen in the range
with `new: true`.
