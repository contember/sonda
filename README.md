# Sonda

Your agent's eyes into production.

Sonda is a self-hosted, read-only gateway that gives AI agents one credential and one
service-centric interface to production telemetry and, where granted, to application data.
It stores neither: it queries the sources on demand, restricts every query to the services
an agent may see, and returns compact responses with links back to the source.

| Source | Capabilities |
|---|---|
| **Sentry** | errors, releases, traces |
| **Better Stack** error tracking | errors, releases |
| **Loki** | logs, alerts and rules of its ruler |
| **Prometheus** (and Mimir, Thanos, VictoriaMetrics, Grafana Cloud) | metrics, alerts and rules |
| **Cloudflare** Workers Observability and GraphQL Analytics | logs, metrics, traces |
| **Cloudflare R2** objects with run or build logs | logs |
| **Cloudflare Workflows** instances with their steps | workflows |
| **AWS CloudWatch** Logs Insights and metrics | logs, metrics |
| **AWS Application Load Balancer** access logs in S3 | logs |
| **AWS ECS** running and recently stopped tasks (stop reason, exit codes), deployments, service events and task definitions (variable names only) | workloads |
| **AWS ECR** images and their scan findings | images |
| **AWS RDS/Aurora, ElastiCache, ACM, Lambda, EKS**: versions, upgrades, maintenance, backups, expiry; load balancer listeners and TLS policies, RDS parameters, EKS access entries, secret metadata, security groups, VPC NAT/endpoints/Resolver, ECR repository settings, CloudWatch alarms, Auto Scaling activity, log group retention and encryption, S3 bucket versioning and lifecycle rules, AWS Backup vaults with their lock, recovery points, backup and copy jobs | resources |
| **Grafana Tempo** | traces |
| **Kubernetes** pods with their usage, ReplicaSets, events, the controllers and the Services, Ingresses, Traefik IngressRoutes and Middlewares, network policies, budgets, autoscalers, ConfigMap keys and Argo CD Applications that relate to them; nodes | workloads |
| **Grafana** managed alerting; dashboard panels and queries, never their data | alerts and rules; dashboards (server-wide grant) |
| **Vercel** runtime logs | logs |
| **Fly.io** Machines of an app: state, health checks, image and digest, lifecycle events | workloads |
| **Contember** Content API | data (read-only GraphQL) |

```text
agent ──sonda CLI──► sonda-server ──► Sentry / Better Stack / Loki / Prometheus / Cloudflare / R2 / CloudWatch / Tempo / Kubernetes / Grafana / Vercel / Fly.io / Contember
          one token     authz, query scoping, grouping, limits, audit
```

- **One token per agent.** Provider credentials stay on the server.
- **Service-centric.** Agents ask for `engine-api` in `production`; Sonda knows the Sentry
  project, the Loki selector, the Worker script, the log groups and the Tempo service name.
- **Enforced scoping.** Native queries are allowed in each backend's own dialect (LogQL,
  PromQL, TraceQL, Logs Insights, Cloudflare query JSON, Vercel KQL). Sonda adds the service scope to
  every query, so a query cannot reach another service. `describe` tells the agent which
  dialect a capability takes.
- **Read-only data.** The `data` capability runs GraphQL against a Contember project with a
  read-only API key. Sonda refuses a key that can write there, and checks every query: no
  mutations, a limit on every list, denied fields hidden also from filters and ordering.
- **Compact answers.** Log search returns an exact count (an estimate for Cloudflare, capped at
  10,000 for Vercel) and a sample grouped into patterns; metrics return summaries; a trace is a
  span tree. Large results stay on the server behind result handles.
- **Audited and limited.** Every request is logged; time range, lines, points per series,
  response size, timeouts, rate and concurrency are limited per identity.

Sonda does not reason about incidents. The agent does; Sonda supplies the evidence.

## Install the CLI

macOS and Linux, on arm64 and amd64; run it again to upgrade:

```bash
curl -fsSL https://raw.githubusercontent.com/contember/sonda/main/install.sh | sh
```

It downloads the latest release, verifies its SHA-256 checksum and puts `sonda` in
`~/.local/bin`, without sudo. On Windows, download `sonda_windows_amd64.exe` from the
[releases](https://github.com/contember/sonda/releases) and save it as `sonda.exe` in a
directory on `PATH`.

With Go 1.26.12 or newer:

```bash
go install github.com/contember/sonda/cmd/sonda@latest
```

`sonda --version` prints the installed version. The macOS binaries are not signed by an
Apple developer certificate. The install script is not affected, but macOS blocks a binary
downloaded with a browser until you run
`xattr -d com.apple.quarantine <file> && chmod +x <file>`.

## Quick start

```bash
go build -o . ./cmd/...            # builds sonda-server and sonda

cp sonda.example.yaml sonda.yaml   # configure sources and services
export SONDA_ADMIN_TOKEN=$(openssl rand -hex 32)
./sonda-server check -c sonda.yaml
./sonda-server serve -c sonda.yaml

# Open http://localhost:8080/admin, sign in with the admin token, create an identity
# and copy its token.
./sonda auth login --url http://localhost:8080   # paste the token; saved to ~/.config/sonda/config.yaml (0600)
                                                 # with admin.oauth, it signs in through the browser instead
./sonda services
./sonda overview engine-api -e production
```

Requires Go 1.26.12 or newer. A container image builds from the `Dockerfile`.

### Credentials on a local machine

Sonda reads credentials from the environment and does not load `.env` files itself. Keep them
out of `sonda.yaml` and out of git (`.env` is ignored):

```bash
# .env
SONDA_ADMIN_TOKEN=...
SENTRY_TOKEN=...

set -a; source .env; set +a
./sonda-server serve -c sonda.yaml
```

With a password manager the values do not touch the disk at all, e.g. 1Password:
`op run --env-file=.env -- ./sonda-server serve -c sonda.yaml` with `op://` references in
`.env`. AWS sources use your local profile from `~/.aws`.

## For agents

`skills/sonda/SKILL.md` teaches an agent the investigation flow and the commands. Install
it as a skill for Claude Code, or paste it into the agent's instructions.

| Command | Purpose |
|---|---|
| `sonda services`, `sonda describe <svc>` | What the token can access; backend and dialect per capability |
| `sonda overview <svc>` | Releases, top errors, signal summaries, pod health, active alerts |
| `sonda errors <svc>`, `sonda error <svc> <id>`, `sonda releases <svc>` | Errors: Sentry issues or Better Stack errors |
| `sonda logs search/query/fields <svc>`, `sonda result <id>` | Logs |
| `sonda metrics list/query <svc>`, `sonda signal <svc> <name>` | Metrics |
| `sonda traces search/query <svc>`, `sonda trace <svc> <id>` | Traces |
| `sonda workloads <svc>` | Kubernetes pods, ECS tasks or Fly.io Machines with their image digests, rollouts and events; ECS tasks stopped in about the last hour; a cluster's nodes |
| `sonda objects <svc>` | Configuration of what runs the service: controllers, Services, Ingress rules, Traefik IngressRoutes (without match rules, which can carry header or query values) and Middleware types, network policies, autoscalers, budgets, ConfigMap keys, Argo CD status; ECS task definitions. Variable names only |
| `sonda images <svc> [--digest D]...`, `sonda image <svc> <digest>` | ECR images with their scan summary; one image with its findings and manifest annotations |
| `sonda audit findings\|events\|trails <svc>` | An AWS account's GuardDuty findings, CloudTrail events (read-only ones only with `--read-only`) and trails |
| `sonda costs <svc> [--by service,usage_type] [--monthly]` | An AWS account's costs per day or month with its budgets (cached for an hour, capped per day) |
| `sonda resources <svc>` | Databases, caches, certificates, Lambda functions and EKS clusters: versions, upgrades, support dates, maintenance, backups, expiry; and the configuration of the other bound kinds (`--kind` selects) |
| `sonda alerts <svc>` | Active alerts of Prometheus, Grafana or Loki alerting rules |
| `sonda rules <svc>` | The alerting and recording rules behind them: query, `for`, labels, health, last error, state |
| `sonda workflows <svc> [--workflow W]`, `sonda workflow <svc> <workflow> <instance>` | Cloudflare Workflows of the service's Worker script, their instances, one instance with its steps |
| `sonda data schema/query <svc>` | Application data (read-only GraphQL) |
| `sonda data sql <svc> '<sql>'` | Application data (read-only PostgreSQL through a relay; `EXPLAIN ANALYZE` allowed) |
| `sonda handshake tls/ssh <host> [-p port]` | Certificate chain and key exchange group of a public TLS server, or the host keys of a public SSH server; needs the `handshake` grant |
| `sonda dashboard <uid> [--source S]` | Panels, template variables and query text of a Grafana dashboard, never its data; needs the `dashboards` grant |

The CLI prints JSON when its output is piped and compact text in a terminal.

## Configuration

Sources, projects with their services, and server limits are in `sonda.yaml` (see
`sonda.example.yaml`). A project groups the services of one product, across platforms. The server
reads it at startup. Agent identities are in the database and are managed in the admin UI. The
parts that matter for security:

- **Bindings** are the scoping boundary. Every query of the service is restricted to them:
  - Loki and Prometheus `selector`: must contain an `=` or `=~` matcher that rejects the empty
    value, and the labels must really identify the service in your data. A Prometheus selector
    must not match the metric name (`__name__`): queries name their own metrics.
  - Cloudflare `script`: the Worker script name. Metrics bindings can also map the service's
    Durable Object namespaces, D1 databases, queues and R2 buckets by name to their IDs
    (`durable_object_namespaces`, `d1_databases`, `queues`, `r2_buckets`).
  - Cloudflare R2 logs: `bucket` and `prefix` instead of `script`, for log files a service
    writes to R2 (one object per run or build). Needs the `r2` block on the source. `prefix` is
    required, has no leading `/` and ends with `/`; Sonda reads only keys under it. Agents name
    objects relative to the prefix. A `logs` grant opens the whole prefix, so a service whose
    runs must stay apart from other services' grants goes into a project of its own. A grant
    with `*` as the project (e.g. `* / production / logs`) still opens it.
  - Cloudflare `workflows` `script`: the Worker script whose Workflows the service sees.
  - CloudWatch `log_groups`: 1 to 50 exact log group names, no patterns or ARNs. Optional
    `aggregate_fields` makes the binding aggregate-only, for log groups whose events hold end
    users' personal data (web firewall or load balancer logs with client IPs and headers):
    queries must aggregate with `stats` and may reference only the listed fields and
    `@timestamp`, filters included; `logs search` is refused. A `*` segment stands for one
    array index (`labels.*.name`). `@message`, `@logStream`, `@log` and `@ptr` are never allowed.
  - Load balancer access logs: `bucket`, optional `prefix` and `load_balancer`, the ARN of one
    Application Load Balancer in the source's region. Sonda reads only that load balancer's
    files. They carry the clients' IP addresses, usually end users' ones.
  - CloudWatch metrics `namespace` and `dimensions`: 1 to 10 dimensions. A dimension may list
    values, e.g. `DBInstanceIdentifier: [db-1, db-2]`, at most 20 combinations; a query reads
    one series per combination. A binding of `AWS/RDS` with only `DBInstanceIdentifier` also
    reads Performance Insights (`db.load.avg` by tokenized SQL, wait event or database, and
    statistics per tokenized statement such as calls and rows per second). A
    namespace the application publishes itself may omit `dimensions`: the whole namespace is
    then the scope, including metrics without dimensions, so it must hold only this service's
    metrics. Sonda refuses that for `AWS/…` and the other namespaces AWS publishes
    (`ECS/ContainerInsights`, `CWAgent`, …).
  - Tempo `service`: the `resource.service.name` of the service's spans.
  - Sentry errors `project` and `environment`, and optionally `query`: Sentry search terms ANDed
    with every issue and event search, for services that share a project, e.g.
    `server_name:engine-e0-*`. Issue counts then cover only matching events in the range; the
    totals of a single issue and the releases stay project-wide.
  - Better Stack errors `application` (the numeric application ID) and `environment`, the
    environment name the SDK reports. There is no `query`: Better Stack's search matches a
    substring of the error's type or message, which cannot isolate a service, so services bound
    to the same application see the same errors. `--query` is that substring search, over
    unresolved errors.
  - Sentry traces `project` and `environment`, as for errors. Sentry has no project-scoped
    span search, so Sonda checks the project and environment of every span it returns.
  - Kubernetes `namespace` and `labels`: exact labels the service's pods and ReplicaSets carry.
    Or `nodes: true` alone: a service that stands for the cluster's nodes.
  - ECS `cluster` and `service`: the names (not ARNs) of the cluster and the ECS service whose
    running tasks are the service's workloads.
  - Fly.io `app`: the app whose Machines are the service's workloads. Sonda never reads a
    Machine's config, so its environment and files stay out of every response.
  - ECR `repositories`: 1 to 20 exact repository names (not ARNs or URIs) whose images the
    `images` capability reads.
  - AWS resources: any of `rds_clusters`, `rds_instances`, `elasticache` (replication group IDs),
    `certificates` (ACM certificate ARNs), `lambdas`, `eks_clusters`, `load_balancers` (ARNs),
    `rds_cluster_parameter_groups`, `rds_parameter_groups`, `eks_access_entries` (cluster names),
    `secrets` (names), `security_groups` and `vpcs` (IDs), `ecr_repositories`, `alarms`,
    `autoscaling_groups`, `log_groups` (CloudWatch Logs log group names, e.g.
    `/aws/eks/prod/cluster`), `s3_buckets` (bucket names in the source's region) and
    `backup_vaults` (AWS Backup vault names in the source's account and region), exact
    identifiers, at most 20 per kind (50 certificates and alarms). Sonda reads only their
    descriptions; it keeps the names of Lambda environment variables and drops their values, never
    reads a secret's value, and reads a log group's retention, size, KMS key, class and protection
    settings, never its events, and a bucket's versioning and lifecycle rules, never its objects
    or their keys.
  - Vercel `project` and `environment`: the project ID (`prj_…`, not the name) and the Vercel
    environment, e.g. `production` or `preview`.
  - Alerts `selector`: a Prometheus selector over the alert labels, with the same rule as above.
    The alerts API returns the alerts of every service, so this filter in Sonda is the scope.
    Optional `loki_source` names a loki source whose ruler is read too, for a service whose log
    alerts run in Loki. Rules (`sonda rules`) belong to the service when their own labels match
    the selector, or, for an alerting rule, when one of its active alerts does.
  - Contember `project` and `stage`, with an optional `entities` allow list,
    `allow_fields` and `deny_fields`. The API key's role is the main boundary (see below).
  - AWS `audit`: only the `source`; it reads the GuardDuty findings, CloudTrail events and
    trails of that source's account, so put it on a service that stands for the account.
  - AWS `costs`: only the `source`; it reads the Cost Explorer costs and budgets of that
    source's account.
- **Grants** give an identity capabilities (`errors`, `logs`, `metrics`, `traces`, `workloads`, `images`,
  `resources`, `alerts`, `workflows`, `data`, `audit`, `costs`) in project environments, e.g. `logs` in `production` of project `engine`. A grant covers every
  service of the project that configures the capability in that environment, including services
  added to the project later. `data` is the exception: it is granted per service, e.g. `data` in
  `production` of service `shop-api`, and opens only that service's data binding; it is never
  implied by the others. `audit` and `costs` are opened only by a grant that names them, never by
  the `*` capability. Anything else is not found. A `traces` grant also decides which spans of a
  trace an identity sees in full; spans of other services are reduced to service, timing and
  status.
- **Wildcard grants**: `*` in the project, the environment or the capability of a grant matches
  every value in that position, e.g. `engine / * / *` (everything of project `engine`) or
  `* / * / metrics` (metrics everywhere). It also matches projects, environments and capabilities
  added later. The other positions still match exactly, so `engine / * / *` opens nothing of
  another project. `*` is whole-position only (no `eng*`), and no wildcard covers `data`: data
  grants name their service and environment. `*` cannot name a project or an environment.
- **The `handshake` grant** lets an identity read the TLS or SSH handshake, or a public JWKS
  (`GET /v1/jwks`), of any public host.
  It belongs to no project, and no other grant or wildcard covers it.
- **The `dashboards` grant** lets an identity read the panels, template variables and query
  text of any dashboard the token of any configured `grafana` source sees, never their data;
  there is no grant per source; the agent runs the
  queries through a service it is granted. Like `handshake`, it belongs to no project, and no
  other grant or wildcard covers it. The queries name metrics, logs and labels of every project
  in that Grafana, so grant it only to identities that may know them.
- **Provider credentials** come from environment variables or, for AWS, the default credential
  chain or Sonda's own identity (below). `${NAME}` reads the variable `NAME`; when it is unset
  or empty and `NAME_FILE` is set, the value is read from that file (Docker and Kubernetes
  secrets). A token, password, admin token, credential header (`Authorization`, `Cookie`,
  `X-Api-Key`…), URL password or password in `server.database` written directly into the config
  file works, but `check` and `serve` warn about it. `grafana.url` must not contain credentials
  or a query, because it is copied into links returned to agents. Use read-only tokens and
  roles; the Security section of `docs/design.md` lists the Cloudflare permission and the AWS
  IAM actions.
- **Admin token** (`admin.token`) can create tokens for every project. Keep it secret and expose
  `/admin` only on a trusted network. With `admin.oauth`, people sign in through an authorization
  server instead, and the admin token is the break-glass: optional, and audited on every use.

Sources and bindings for Cloudflare, AWS, Tempo, Kubernetes, Grafana alerting, Vercel, Better Stack and Fly.io:

```yaml
sources:
  cloudflare:
    type: cloudflare
    account_id: "${CF_ACCOUNT_ID}"
    auth: { type: bearer, token: "${CF_API_TOKEN}" }  # url defaults to https://api.cloudflare.com/client/v4
    r2:                                # optional: an R2 API token, Object Read only, one bucket
      access_key_id: "${CF_R2_ACCESS_KEY_ID}"
      secret_access_key: "${CF_R2_SECRET_ACCESS_KEY}"
  aws-prod:
    type: aws
    region: eu-west-1
    role_arn: "${SONDA_AWS_ROLE_ARN}"  # optional; the default credential chain otherwise
    max_scan_bytes: 10GB               # Logs Insights is billed by scanned bytes
  tempo-prod:
    type: tempo
    url: http://tempo.monitoring.svc:3200
    headers: { X-Scope-OrgID: prod }   # multi-tenant Tempo only
    grafana_datasource_uid: tempo-prod
  k8s-prod:
    type: kubernetes                   # without url: the pod's service account (in-cluster)
    url: https://ABC123.gr7.eu-west-1.eks.amazonaws.com
    auth: { type: bearer, token: "${K8S_TOKEN}" }  # a read-only service account token
    ca_file: /etc/sonda/k8s-prod-ca.crt
    argocd_namespace: argocd           # optional: read Argo CD Applications there
  grafana:
    type: grafana                      # Grafana-managed alerts, rules and dashboards; a prometheus or loki source serves its own ruler's
    url: https://grafana.example.com
    auth: { type: bearer, token: "${GRAFANA_TOKEN}" }  # a Viewer service account token
  vercel:
    type: vercel
    team_id: team_abc123               # the team ID, not the slug
    auth: { type: bearer, token: "${VERCEL_TOKEN}" }  # url defaults to https://api.vercel.com
  betterstack:
    type: betterstack
    team_id: t123                      # optional; needed when the token sees several teams
    auth: { type: bearer, token: "${BETTERSTACK_TOKEN}" }  # a read-only API token
  fly:
    type: fly
    auth: { type: bearer, token: "${FLY_TOKEN}" }  # fly tokens create readonly; url defaults to https://api.machines.dev

projects:
  web:
    services:
      web-worker:
        environments:
          production:
            logs:    { source: cloudflare, script: web-worker }
            metrics: { source: cloudflare, script: web-worker, d1_databases: { main: 6f1c2b9e-3d4a-4e5f-8a7b-0c1d2e3f4a5b } }
            traces:  { source: cloudflare, script: web-worker }
        signals:
          errors: { metric: errors, by: [status] }  # Cloudflare signals are mappings
          slow_queries: { metric: d1_query_time_p99 }
  deploy:
    services:
      deploy-runner:
        environments:
          production:
            logs:      { source: cloudflare, script: deploy-runner }
            workflows: { source: cloudflare, script: deploy-runner }
  run-logs:                            # a project of its own: a logs grant opens the whole prefix
    services:
      example-run-logs:
        environments:
          production:
            logs: { source: cloudflare, bucket: example-run-logs, prefix: runs/ }
  engine:
    description: Content engine
    services:
      engine-db:
        environments:
          production:
            logs:    { source: aws-prod, log_groups: [/aws/rds/cluster/engine/postgresql] }
            metrics: { source: aws-prod, namespace: AWS/RDS, dimensions: { DBClusterIdentifier: engine } }
        signals:
          cpu: { metric: CPUUtilization, stat: Average }
      engine-alb:
        environments:
          production:
            # Access logs the load balancer writes to s3://example-elb-logs/alb/
            logs:
              source: aws-prod
              bucket: example-elb-logs
              prefix: alb
              load_balancer: arn:aws:elasticloadbalancing:eu-west-1:123456789012:loadbalancer/app/engine/50dc6c495c0c9188
            metrics: { source: aws-prod, namespace: AWS/ApplicationELB, dimensions: { LoadBalancer: app/engine/50dc6c495c0c9188 } }
      engine-api:
        environments:
          production:
            traces: { source: tempo-prod, service: engine-api }  # resource.service.name
            workloads: { source: k8s-prod, namespace: engine, labels: { app.kubernetes.io/name: engine-api } }
            alerts: { source: grafana, selector: '{service="engine-api"}' }
            # alerts: { source: prom-prod, selector: '{service="engine-api"}', loki_source: loki-prod }
  site:
    services:
      site-frontend:
        environments:
          production:
            logs: { source: vercel, project: prj_abc123, environment: production }
          preview:
            logs: { source: vercel, project: prj_abc123, environment: preview }
      site-admin:
        environments:
          production:
            errors: { source: betterstack, application: "123456", environment: production }
      site-api:
        environments:
          staging:
            workloads: { source: fly, app: site-api-staging }
```

A signal is PromQL for Prometheus and a mapping for Cloudflare or CloudWatch. All metrics
environments of a service with signals must use the same source type.

### AWS without access keys, and backends in a private EKS cluster

Sonda can be an OIDC issuer of its own identity, so AWS trusts it wherever it runs, without a
long-lived access key and without the hosting platform's workload identity. The same AWS
credentials sign EKS tokens, which reach a Loki, Prometheus or Tempo inside a cluster through
the API server's service proxy; nothing new runs in the private network.

```yaml
identity:
  issuer: https://sonda.example.com     # Sonda's public URL; serves /.well-known/openid-configuration

sources:
  aws-prod:
    type: aws
    region: eu-west-1
    credentials: identity               # AssumeRoleWithWebIdentity with Sonda's own token
    role_arn: arn:aws:iam::123456789012:role/sonda
  loki-prod:
    type: loki
    url: https://ABC123.gr7.eu-west-1.eks.amazonaws.com/api/v1/namespaces/logging/services/http:loki:3100/proxy
    ca_file: /etc/sonda/eks-prod-ca.crt # certificateAuthority.data of the cluster, decoded
    auth: { type: eks, cluster: prod, aws_source: aws-prod }
```

- In AWS: an IAM OIDC identity provider for the issuer URL with audience `sts.amazonaws.com`, and
  a role that trusts it with conditions on `aud` (`sts.amazonaws.com`) and `sub` (`sonda`).
- In the cluster: an access entry for the role in a Kubernetes group, and a Role in the
  backend's namespace with `get` on `services/proxy` for `resourceNames: ["http:loki:3100"]`.
  `get` is enough for Prometheus too: its client retries a refused `POST` query as `GET`.
- The proxy forwards every path, and Loki also answers `GET` on `/flush` and
  `/ingester/shutdown`. To keep the role read-only, put a reverse proxy in front that passes
  `GET` on `/loki/api/v1/query_range`, `query`, `series` and `detected_fields` only (and on
  `/prometheus/api/v1/alerts` and `/prometheus/api/v1/rules` when an alerts binding names the
  source in `loki_source`), and grant `services/proxy` on that one instead. For Prometheus,
  grant only `get`: with `--web.enable-lifecycle` (the Prometheus Operator sets it) it stops on
  `POST` or `PUT` `/-/quit`, which `create` and `update` would let through. A reverse proxy for
  it passes `GET` on the read endpoints `/api/v1/query_range`, `query`, `label/__name__/values`,
  `metadata`, `alerts` and `rules`.
- On EKS the control plane reaches a pod only on the ports the node security group opens to
  it. The recommended node security group rules of the `terraform-aws-eks` module open 443,
  10250 and the webhook ports 4443, 6443, 8443, 9443 and 10251. A proxy call to a backend on
  another port times out; listen on one of them or open the port.
- The signing key lives in Sonda's database and the issuer URL is the trust anchor; see
  Security in `docs/design.md`. Rotate it on the admin page Signing keys.

### Application data (Contember)

```yaml
sources:
  shop-content:
    type: contember
    url: https://api.example.com        # engine base URL; Sonda calls /content/{project}/{stage}
    auth: { type: bearer, token: "${SHOP_CONTEMBER_READER_TOKEN}" }

projects:
  shop:
    services:
      shop-api:
        environments:
          production:
            data:
              source: shop-content
              project: shop             # Contember project slug
              stage: live               # default
              entities: [Order, Product, Customer] # optional allow list; empty = everything the role reads
              allow_fields:             # optional, per entity in entities; a field added later stays closed
                Order: [id, state, total, customer]
                Customer: [id, orders]  # a relation needs both its sides
              deny_fields: ["*.email", Product.cost] # wins over allow_fields; a denied relation hides both its sides

limits:
  data_max_rows: 500                    # row budget: list limits, nested lists multiplied
```

Give the API key its own Contember role with read permissions only, and use its ACL
predicates to hide rows agents must not see. Contember then generates no mutations for the
key. Create the key with this one membership: Sonda can only see what the key may do in the
bound project and stage. It introspects the schema at startup and on every schema refresh
(10 minutes), and refuses a key that can write there: `serve` does not start, and requests
fail. An entity or field named in the binding that does not exist closes only this binding, because
a typo in `deny_fields` would leave a field readable: its requests fail with an error that names
the entry, the server logs `data binding closed`, and the other bindings answer.
`sonda-server check --online` reports both and warns about readable fields that look like
personal data. An entity without `allow_fields` opens every field, also one the application adds
later. Query results and the audited query text, also of a refused query,
can contain personal data; treat the audit log accordingly.

`data` grants are stored in their own table, `identity_service_grants`. An older Sonda ignores
that table, so a rollback needs no cleanup: identities keep their other grants, and the `data`
grants apply again after the upgrade. Grants with a wildcard are stored the same way, in
`identity_wildcard_grants`: an older Sonda ignores them instead of failing on the `*` capability.
So are `dashboards` grants, in `identity_dashboard_grants` and not with `handshake` in
`identity_server_grants`, because a Sonda that reads that table fails on a capability it does not
know. An older Sonda also does not delete these grants when it saves the identity, so a wildcard
grant comes back after the upgrade even if the identity was narrowed in between. To revoke one
while an older Sonda runs (including old replicas during a rolling deploy), delete the identity:
its grants of every kind go with it. The `max_metric_points` override has its own table too,
`identity_limit_overrides`: an older Sonda applies the server default instead and leaves the row
in place, and deleting the identity deletes it.

A `workflows` grant is stored with the other project grants, and an older Sonda fails to load an
identity that holds one, as it did for `alerts`, `images` and `resources`. Before rolling back past
the version that added `workflows`, delete the `workflows` grants (or the identities that hold
them).

## Admin UI

Set `admin.token`, `admin.oauth` or both to enable the UI at `/admin`. Without them, the UI is not
served.

### Signing in

- **People** sign in through an OAuth 2.1 authorization server (`admin.oauth`): authorization
  code flow with PKCE, for the resource `<url>/admin` (RFC 8707). Sonda verifies the access token
  as an RFC 9068 JWT (`typ: at+jwt`, ES256) against the server's JWKS: issuer, audience, its own
  client ID, expiry, and a `ptype` of `user`. Sonda is a public client whose client ID is the URL
  of a client ID metadata document it serves at `<url>/admin/oauth/client`, with the redirect URI
  `<url>/admin/oauth/callback`. Register both, and the resource, at the authorization server.
- **Matching.** A person is matched by the issuer and the `sub` of the token, never by a name or
  an email address. An administrator links that subject to an identity on the identity's page.
  The identity's grants decide what data the person may query; the token never grants data.
  An unlinked subject is refused (unless it holds `sonda-admin`, below), and the refusal page
  shows the subject, so the person can hand it to an administrator.
- **Roles.** When the token has a `roles` claim (fabrika IAM sends it for an application that
  declares roles), the roles decide what the person is in Sonda, and the link's *Administrator*
  mark is ignored:

  | Token roles | Linked to an identity | Not linked |
  |---|---|---|
  | `sonda-admin` (with or without `sonda-viewer`) | administrator, and *My access* of the identity | administrator, audited as `(unlinked) <subject>` |
  | `sonda-viewer` | *My access* of the identity | refused |
  | neither | refused | refused |

  Without a `roles` claim, a linked person sees *My access*, and only a link marked
  *Administrator* makes them an administrator; an unlinked person is refused.
- **What a person sees.** *My access* shows the identity's grants and the service environments
  those open today, and how to use Sonda from a terminal. An administrator manages identities,
  grants and signing keys and reads the audit log.
- **The command line tool.** `sonda auth login --url <url>` opens the browser; the person signs in
  there and types the code the terminal shows. The tool makes the token itself and sends only its
  SHA-256, so the token never passes through the browser or a hand-over. Each computer gets a token
  of its own, up to 20 per identity, listed on *My access* and on the identity's page, where one
  can be ended without touching the others. Over SSH, or for an agent without a terminal
  (`--web`), the link is only printed. The person's account must be linked to an identity, and the sign-in at most 15
  minutes old. `--url` must be the address in `admin.oauth.url`: the code is bound to it. Type a code only from a terminal that you, or an agent working for you,
  started: whoever started it gets your access.
- **Token to copy.** For a tool without a browser sign-in, the person can create the identity's own
  token on *My access*. It is shown once, and the identity's previous own token stops working.
- **Sessions** last at most 1 hour and are stored server-side, with the role the latest access
  token named. Sign-out deletes the session, and so does starting a new sign-in in the same
  browser. Unlinking a person or deleting their identity ends their sessions at once, except an
  administrator's by role.
- **Requesting access.** Out of the box a person sees only what they may read. An administrator can
  give an identity the *requester* role on its page: it then sees the names of all projects,
  services, environments and capabilities, and can ask for access under *My access* or with
  `sonda access request`. The role opens names only, never data, and never says who else has
  access. It belongs to the identity, so an agent that uses the person's token has it too; a
  request sent with the token is marked as such. An administrator approves, shortens, narrows or
  refuses each request under *Requests*; nothing in the HTTP API can approve one. `data` cannot be
  requested. Access approved for 7, 30 or 90 days ends by itself.
- **Ending a person's access.** Unlinking the person, or linking another one, ends the computers
  they signed in, but not the identity's own token. Unlink the person first, then rotate that
  token, or delete the identity. A revocation at the authorization server ends neither.
- **Revocation.** A role is used only while the access token that named it is valid. Once it
  expires, the next request first refreshes it with the refresh token Sonda keeps for the
  session, and takes the role from the new token. So revoking the person or a role at the
  authorization server takes effect within its access token lifetime (5 minutes for fabrika
  IAM): a lost `sonda-admin` with `sonda-viewer` kept turns the session into a viewer's, and a
  refused refresh, or a token with no Sonda role, ends the session (audited as
  `(refused) <subject>`). When the server cannot be reached, the request is refused with 503
  and the session is kept. Sonda's client metadata asks for the `refresh_token` grant; with a
  server that issues no refresh token, the session ends with the access token. Sessions opened
  by a Sonda older than this end at the upgrade; those people sign in again.
- **Break-glass.** `admin.token` still signs in, as a full administrator. Every attempt and every
  request of such a session, reads included, is in the audit log as `(break-glass)`. Changing the
  token ends those sessions. Bootstrap the first administrator with it: sign in with the token,
  link your subject, then sign in through the authorization server. With an authorization server
  that sends roles, a person holding `sonda-admin` needs no bootstrap.
- `admin.oauth.url` is an origin without a path: the UI and its cookies live at `/admin`.
- The audit log is written after each request, as for agent requests; a failed write is logged,
  not retried.

```yaml
admin:
  token: "${SONDA_ADMIN_TOKEN}"            # break-glass; optional with oauth
  oauth:
    issuer: https://iam.example.com        # serves /.well-known/oauth-authorization-server
    url: https://sonda.example.com         # this Sonda's public URL
  # Optional: a Slack incoming webhook. Each new access request posts one message: who asks
  # for what, in which project and environment, and a link. The reason is only behind the link.
  # Everyone in the channel learns these names, so choose one for people who may.
  request_webhook: "${SONDA_REQUEST_WEBHOOK}"
```

A Sonda from before access requests refuses to start with `request_webhook`: remove it before going
back to one. Such a Sonda ignores temporary access, so it closes until the upgrade. A Sonda from
before the browser sign-in of the command line tool refuses the tokens it created. They work again
after the upgrade, unless the person is unlinked then. If the older version unlinked a person and
linked them again, end their computers after the upgrade.

### Pages

- **Identities**: the list shows each identity's grants as a short line (a few projects and
  "and N others"), expandable to every grant. An identity's page lists its project grants as
  rules: the projects (or `*`), the environment (or `*`) and the capabilities, one row for every
  project that shares an environment and capabilities, with the service environments the rule
  reaches today and the wildcard grants that already cover it. A grant is added by picking a
  project and an environment and ticking capabilities; a rule's page edits its projects and
  capabilities. `*` stays its own rule, never a list of today's projects. `data` is granted per
  service environment, `handshake` and `dashboards` (with a `grafana` source) each on its own;
  the effective access per service environment is
  behind a disclosure. Override limits (`max_metric_points` included), rotate or revoke the token,
  end a computer the person signed in. Changes apply to the next
  request; no restart. A token is shown once; Sonda stores only its SHA-256.
  Creating an identity, rotating a token and linking a person need a sign-in at most 15
  minutes old.
- **Requests**: access people asked for. A request names one project and environment, the
  capabilities with the services they open, how long, and a reason. Approve all or part of it, for
  the time asked or shorter, or refuse it with a reason the person sees. Temporary access is listed
  on the identity's page, where it can be ended early.
- **Services**: a read-only view of the configuration: projects, their services and
  environments, what each capability reads, and the sources. It shows no credentials.
- **Audit log**: every agent request, every admin action and sign-in, filterable by identity.
  A query Sonda refused is recorded as `refused: <its text>`, a change of grants or limits with
  what was added and removed, or the old and new limits.
  A person's actions appear as `person:<identity>`, refused sign-ins as `(refused) <subject>`.
- **Signing keys** (with `identity.issuer`): rotate the key of Sonda's own identity. Add a key,
  wait 5 minutes for cached copies of the JWKS, restart every replica so it signs with the new
  key, then remove the old one.

The UI is server-rendered with htmx and embedded in `sonda-server`.

## HTTP API

The CLI is a thin client over the API in `api/`. All endpoints but
`GET /v1/sign-in` need `Authorization: Bearer <token>`.

| Endpoint | Capability |
|---|---|
| `GET /v1/services`, `GET /v1/services/{s}` | any grant |
| `GET /v1/services/{s}/overview` | any granted |
| `GET /v1/services/{s}/errors`, `/errors/{id}`, `/releases` | `errors` |
| `POST /v1/services/{s}/logs/search`, `/logs/query`; `GET /logs/fields` | `logs` |
| `GET /v1/services/{s}/metrics`, `/signals/{name}`; `POST /metrics/query` | `metrics` |
| `POST /v1/services/{s}/traces/search`, `/traces/query`; `GET /traces/{id}` | `traces` |
| `GET /v1/services/{s}/workflows`, `/workflows/{w}/instances`, `/workflows/{w}/instances/{id}` | `workflows` |
| `GET /v1/services/{s}/data/schema`; `POST /data/query`; `POST /data/sql` | `data` |
| `GET /v1/handshake/tls`, `/v1/handshake/ssh`, `/v1/jwks` | `handshake` |
| `GET /v1/dashboards/{uid}` (`source` when several `grafana` sources) | `dashboards` |
| `GET /v1/results/{id}` | the identity that created it |
| `GET /v1/sign-in` (with `admin.oauth`) | none: where a person approves a token of the CLI, and whose the sent token is |
| `GET /v1/access` (`project`) | any token: its own access and requests, plus all names for a requester |
| `POST /v1/access/requests` | the requester role |

Time ranges: `env`, `since` (`30m`, `6h`, `2d`) or `from`/`to` (RFC 3339) as query
parameters, or the same fields in POST bodies.

## Development

```bash
go test ./...
docker compose -f dev/docker-compose.yml up -d   # Loki :13100, Prometheus :19090, Tempo :13200 (OTLP :14318), Postgres :15432, Contember :14000
SONDA_TEST_LOKI_URL=http://localhost:13100 go test ./internal/logql   # LogQL scoping against a real Loki
dev/seed-traces.sh                               # traces of two services in the local Tempo
SONDA_TEST_TEMPO_URL=http://localhost:13200 go test ./internal/traceql   # TraceQL scoping against a real Tempo
SONDA_TEST_POSTGRES_URL=postgres://sonda:sonda@localhost:15432/sonda go test ./internal/store   # store against Postgres
eval "$(dev/seed-contember.sh)"                  # Contember engine :14000 with a read-only and a write key
go test ./internal/query -run Contember          # data queries against a real Contember
```

The design and its trade-offs are in `docs/design.md`.

A pushed tag `v<major>.<minor>.<patch>` releases the CLI: `.github/workflows/release.yml` builds
the binaries, tests the install script with them and publishes the GitHub release. Never move a
published tag, the Go module proxy keeps the first commit it saw; release a new version instead.

## License

MIT
