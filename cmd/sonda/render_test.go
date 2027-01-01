package main

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/contember/sonda/api"
)

func TestRenderTrace(t *testing.T) {
	start := time.Date(2026, 10, 19, 10, 0, 0, 0, time.UTC)
	resp := api.Response[api.Trace]{Data: api.Trace{
		TraceID:  "4bf92f3577b34da6a3ce929d0e0e4736",
		Services: []string{"engine-api", "tenant-api"},
		Spans: []api.Span{
			{SpanID: "a", Depth: 0, Service: "engine-api", Granted: true, Name: "POST /graphql", Start: start, DurationMs: 412.34, Status: "error"},
			{SpanID: "b", ParentID: "a", Depth: 1, Service: "engine-api", Granted: true, Name: "SELECT", Start: start, DurationMs: 1250},
			{SpanID: "c", ParentID: "b", Depth: 2, Service: "tenant-api", Start: start, DurationMs: 15},
		},
	}}
	want := []string{
		"# trace 4bf92f3577b34da6a3ce929d0e0e4736: engine-api, tenant-api",
		"engine-api        POST /graphql  412.3ms  error",
		"  engine-api      SELECT         1.25s",
		"    [tenant-api]  (not granted)  15.0ms",
	}

	var out bytes.Buffer
	renderTrace(&out, resp)
	if got := trimLines(out.String()); !slices.Equal(got, want) {
		t.Errorf("output:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestRenderTraceSearch(t *testing.T) {
	start := time.Date(2026, 10, 19, 10, 0, 0, 0, time.UTC)
	resp := api.Response[api.TraceSearchResult]{Data: api.TraceSearchResult{
		Query: `{ resource.service.name = "engine-api" }`,
		Traces: []api.TraceSummary{
			{TraceID: "t1", RootService: "engine-api", RootName: "POST /graphql", Start: start, DurationMs: 412.3, Matched: []api.Span{{SpanID: "a"}, {SpanID: "b"}}},
			{TraceID: "t2", RootService: "tenant-api", Start: start, DurationMs: 15},
		},
	}}
	want := []string{
		`# { resource.service.name = "engine-api" }`,
		"TRACE  ROOT                      START                 DURATION  MATCHED",
		"t1     engine-api POST /graphql  2026-10-19T10:00:00Z  412.3ms   2",
		"t2     tenant-api                2026-10-19T10:00:00Z  15.0ms    -",
	}

	var out bytes.Buffer
	renderTraceSearch(&out, resp)
	if got := trimLines(out.String()); !slices.Equal(got, want) {
		t.Errorf("output:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestFormatCapability(t *testing.T) {
	backends := map[api.Capability]api.BackendInfo{
		api.CapabilityErrors: {Source: "sentry"},
		api.CapabilityLogs:   {Source: "cloudflare", Dialect: api.DialectCloudflareQuery},
	}
	tests := []struct {
		capability api.Capability
		want       string
	}{
		{api.CapabilityErrors, "errors(sentry)"},
		{api.CapabilityLogs, "logs(cloudflare: cloudflare-query)"},
		{api.CapabilityTraces, "traces"},
	}
	for _, tt := range tests {
		if got := formatCapability(tt.capability, backends); got != tt.want {
			t.Errorf("formatCapability(%s) = %q, want %q", tt.capability, got, tt.want)
		}
	}
	aggregate := map[api.Capability]api.BackendInfo{
		api.CapabilityLogs: {Source: "aws", Dialect: api.DialectLogsInsights, AggregateFields: []string{"action", "labels.*.name"}},
	}
	if got, want := formatCapability(api.CapabilityLogs, aggregate), "logs(aws: logs-insights, aggregate-only over action,labels.*.name)"; got != want {
		t.Errorf("aggregate-only logs = %q, want %q", got, want)
	}
}

// trimLines drops the trailing padding that tabwriter leaves before an empty last column.
func trimLines(s string) []string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	for i, line := range lines {
		lines[i] = strings.TrimRight(line, " ")
	}
	return lines
}

func TestRenderWorkloads(t *testing.T) {
	at := time.Date(2026, 10, 26, 10, 0, 0, 0, time.UTC)
	resp := api.Response[api.Workloads]{Data: api.Workloads{
		Pods: []api.Pod{{Name: "engine-api-7d9f-x2k4p", Phase: "Running", Restarts: 4, Containers: []api.Container{
			{Name: "app", Image: "engine:1.4", Digest: "sha256:abc", State: "waiting", Reason: "CrashLoopBackOff", LastTermination: &api.Termination{Reason: "OOMKilled", ExitCode: 137, Finished: at, Message: "heap limit\nreached\n" + strings.Repeat("x", 400)}},
			{Name: "sidecar", Image: "proxy:2"},
		}}},
		Rollouts: []api.Rollout{{Name: "engine-api-7d9f", Revision: "12", Created: at, Replicas: 2, ReadyReplicas: 1, Images: []string{"engine:1.4"}}},
		Events: []api.WorkloadEvent{
			{Type: "Warning", Reason: "BackOff", Object: "Pod/engine-api-7d9f-x2k4p", Message: "Back-off restarting", Count: 9, LastSeen: at},
			{Type: "Normal", Object: "Service/web", Message: "(service web) has reached a steady state.", Count: 1, LastSeen: at},
		},
	}}
	want := []string{
		"",
		"PODS",
		"  engine-api-7d9f-x2k4p  Running  not ready  restarts=4  -  app: CrashLoopBackOff; app last exit: OOMKilled (137) at 2026-10-26T10:00:00Z: heap limit reached " + strings.Repeat("x", 281) + "…",
		"",
		"IMAGES",
		"  engine:1.4 sha256:abc  containers=1",
		"  proxy:2 -  containers=1",
		"",
		"ROLLOUTS",
		"  engine-api-7d9f  rev 12  2026-10-26T10:00:00Z  1/2 ready  engine:1.4",
		"",
		"EVENTS",
		"  2026-10-26T10:00:00Z Warning BackOff Pod/engine-api-7d9f-x2k4p ×9: Back-off restarting",
		"  2026-10-26T10:00:00Z Normal Service/web ×1: (service web) has reached a steady state.",
	}
	var out bytes.Buffer
	renderWorkloads(&out, resp)
	if got := trimLines(out.String()); !slices.Equal(got, want) {
		t.Errorf("output:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestRenderStoppedTasks(t *testing.T) {
	at := time.Date(2026, 10, 26, 10, 0, 0, 0, time.UTC)
	code := 137
	render := func(tasks []api.StoppedTask) string {
		var out bytes.Buffer
		renderWorkloads(&out, api.Response[api.Workloads]{Data: api.Workloads{StoppedTasks: tasks}})
		return strings.Join(trimLines(out.String()), "\n")
	}
	got := render([]api.StoppedTask{{
		Name: "a1", Phase: "STOPPED", Revision: "shop-web:7", Stopped: &at, StopCode: "EssentialContainerExited", Reason: "Essential container in task exited",
		Containers: []api.StoppedContainer{{Name: "app", ExitCode: &code, Reason: "OutOfMemoryError: Container killed due to memory usage"}, {Name: "sidecar"}},
	}})
	want := "STOPPED TASKS (ECS keeps them for about an hour)\n" +
		"  a1  STOPPED  2026-10-26T10:00:00Z  rev shop-web:7  EssentialContainerExited  Essential container in task exited; app exit 137 (OutOfMemoryError: Container killed due to memory usage); sidecar exit -\n"
	if !strings.Contains(got, want) {
		t.Errorf("output:\n%s\nwant:\n%s", got, want)
	}
	if got := render([]api.StoppedTask{}); !strings.Contains(got, "STOPPED TASKS (ECS keeps them for about an hour)\n  none\n") {
		t.Errorf("no stopped tasks:\n%s", got)
	}
	if got := render(nil); strings.Contains(got, "STOPPED TASKS") {
		t.Errorf("platform without stopped tasks:\n%s", got)
	}
}

func TestRenderAlerts(t *testing.T) {
	at := time.Date(2026, 10, 26, 10, 0, 0, 0, time.UTC)
	resp := api.Response[[]api.Alert]{
		Meta: api.Meta{Service: "engine", Environment: "production"},
		Data: []api.Alert{
			{Name: "ErrorRate", State: "firing", StateReason: "Error", ActiveAt: &at, Annotations: map[string]string{"description": "5xx above 1%"}},
			{Name: "HighLatency", State: "pending", ActiveAt: &at, Value: "2.4", Annotations: map[string]string{"summary": "p99 above 2s", "description": "long"}},
		},
	}
	want := []string{
		"# engine/production now",
		"  firing (Error)  ErrorRate    since 2026-10-26T10:00:00Z  value=-    5xx above 1%",
		"  pending         HighLatency  since 2026-10-26T10:00:00Z  value=2.4  p99 above 2s",
	}
	var out bytes.Buffer
	renderAlerts(&out, resp)
	if got := trimLines(out.String()); !slices.Equal(got, want) {
		t.Errorf("output:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestRenderRules(t *testing.T) {
	resp := api.Response[[]api.RuleGroup]{
		Meta: api.Meta{Service: "engine", Environment: "production"},
		Data: []api.RuleGroup{
			{Source: "prometheus", Name: "engine", File: "engine.yaml", Interval: "1m", Rules: []api.Rule{
				{Type: "alerting", Name: "ErrorRate", Query: "sum(rate(errors[5m]))\n  > 1", For: "5m", Health: "ok", State: "firing", ActiveAlerts: 2},
				{Type: "recording", Name: "job:errors:rate5m", Query: "sum(rate(errors[5m]))", Health: "err", LastError: "query timed out"},
			}},
			{Source: "loki", Name: "engine-logs", Rules: []api.Rule{
				{Type: "alerting", Name: "Panics", Query: `count_over_time({app="engine"} |= "panic"[5m]) > 0`, State: "inactive"},
			}},
		},
	}
	want := []string{
		"# engine/production now",
		"",
		"prometheus engine (engine.yaml) every 1m",
		"  alerting   ErrorRate          firing 2  for=5m  ok                    sum(rate(errors[5m])) > 1",
		"  recording  job:errors:rate5m  -         for=-   err: query timed out  sum(rate(errors[5m]))",
		"",
		"loki engine-logs",
		`  alerting  Panics  inactive 0  for=-  -  count_over_time({app="engine"} |= "panic"[5m]) > 0`,
	}
	var out bytes.Buffer
	renderRules(&out, resp)
	if got := trimLines(out.String()); !slices.Equal(got, want) {
		t.Errorf("output:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestRenderResources(t *testing.T) {
	at := time.Date(2026, 10, 26, 10, 0, 0, 0, time.UTC)
	days := 20
	resp := api.Response[api.Resources]{Data: api.Resources{
		Databases: []api.Database{{
			Identifier: "shop-db", Kind: "cluster", Engine: "aurora-postgresql", EngineVersion: "16.4", VersionStatus: "available", Status: "available",
			Upgrades:            api.Upgrades{Minor: []string{"16.6"}, Major: []string{}},
			Support:             []api.SupportPeriod{{Name: "open-source-rds-standard-support", End: &at}},
			BackupRetentionDays: 7, BackupWindow: "02:00-03:00", LatestRestorableTime: &at, MaintenanceWindow: "sun:04:00-sun:05:00",
			PendingMaintenance: []api.MaintenanceItem{{Action: "system-update", AutoAppliedAfter: &at, Description: "New OS"}},
			Members:            []api.DatabaseInstance{{Identifier: "shop-db-1", Writer: true, Class: "db.r6g.large", Status: "available", CA: "rds-ca-rsa2048-g1", CAValidTill: &at}},
			Snapshots:          []api.DatabaseSnapshot{{Identifier: "rds:shop-db-1", Type: "automated", Created: &at, Status: "available"}},
		}},
		Certificates: []api.Certificate{{Domain: "shop.example.com", Status: "ISSUED", NotAfter: &at, DaysLeft: &days, RenewalEligibility: "ELIGIBLE", InUseBy: []string{}}},
		Functions:    []api.Function{{Name: "shop-resize", Runtime: "nodejs18.x", State: "Active", Environment: []string{"API_KEY"}}},
		Events:       []api.ResourceEvent{{Time: at, Source: "db-cluster/shop-db", Message: "Backup completed"}},
	}}
	want := []string{
		"",
		"cluster shop-db  aurora-postgresql 16.4  available",
		"  version: available",
		"  upgrades: minor=16.6  major=-",
		"  support: open-source-rds-standard-support until 2026-10-26",
		"  backups: retention=7d window=02:00-03:00 latest restorable=2026-10-26T10:00:00Z",
		"  maintenance: window=sun:04:00-sun:05:00 autoMinor=false",
		"  pending system-update  auto after 2026-10-26  New OS",
		"  instance shop-db-1 writer  db.r6g.large  available  ca=rds-ca-rsa2048-g1 until 2026-10-26",
		"  snapshot rds:shop-db-1  automated  2026-10-26T10:00:00Z  available",
		"",
		"certificate shop.example.com  ISSUED  expires 2026-10-26 (20d left)  renewal=ELIGIBLE",
		"  in use by: -",
		"",
		"function shop-resize  nodejs18.x  Active  last modified -",
		"  env (names only): API_KEY",
		"",
		"EVENTS",
		"  2026-10-26T10:00:00Z  db-cluster/shop-db  Backup completed",
	}
	var out bytes.Buffer
	renderResources(&out, resp)
	if got := trimLines(out.String()); !slices.Equal(got, want) {
		t.Errorf("output:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestRenderLogGroupRetention(t *testing.T) {
	days := 90
	resp := api.Response[api.Resources]{Data: api.Resources{LogGroups: []api.CloudWatchLogGroup{
		{Name: "/aws/eks/prod/cluster", StoredBytes: 2048, Class: "STANDARD"},
		{Name: "/aws/lambda/resize", RetentionDays: &days, DeletionProtection: true},
	}}}
	var out bytes.Buffer
	renderResources(&out, resp)
	for _, want := range []string{
		"log group /aws/eks/prod/cluster  retention=never expires  stored=2048 bytes  class=STANDARD",
		"log group /aws/lambda/resize  retention=90 days  stored=0 bytes  class=-",
		"deletion protection=true",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
}

func TestRenderBucketLifecycle(t *testing.T) {
	days, kept := 400, 2
	big := int64(1 << 20)
	resp := api.Response[api.Resources]{Data: api.Resources{Buckets: []api.Bucket{
		{Name: "shop-logs", Versioning: "Enabled", Lifecycle: []api.LifecycleRule{{
			ID: "expire", Enabled: true, Prefix: "logs/", ExpirationDays: &days, NewerNoncurrentVersions: &kept, ObjectSizeGreaterThan: &big,
			Transitions: []api.LifecycleTransition{{StorageClass: "GLACIER_IR", Days: &days, Noncurrent: true, NewerNoncurrentVersions: &kept}},
		}}, TransitionMinimumSize: "all_storage_classes_128K"},
		{Name: "shop-assets", Lifecycle: []api.LifecycleRule{}},
	}}}
	var out bytes.Buffer
	renderResources(&out, resp)
	for _, want := range []string{
		"bucket shop-logs  versioning=Enabled  mfa delete=-  1 lifecycle rules  transition minimum=all_storage_classes_128K",
		"rule expire  enabled=true  prefix=logs/  size>1048576 bytes  expire days=400  newer noncurrent kept=2  noncurrent to GLACIER_IR after 400 days keeping 2 newer",
		"bucket shop-assets  versioning=-  mfa delete=-  0 lifecycle rules  transition minimum=-",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
}

func TestRenderBackupVault(t *testing.T) {
	at := time.Date(2026, 10, 26, 10, 0, 0, 0, time.UTC)
	days := int64(7)
	resp := api.Response[api.Resources]{Data: api.Resources{BackupVaults: []api.BackupVault{
		{Name: "shop-airgapped", Type: "LOGICALLY_AIR_GAPPED_BACKUP_VAULT", State: "AVAILABLE", Locked: true, LockDate: &at, MinRetentionDays: &days, RecoveryPointCount: 3,
			RecoveryPoints: []api.RecoveryPoint{{Resource: "db", Status: "COMPLETED", Created: &at, SourceVault: "vault-a"}},
			BackupJobs:     []api.BackupJob{{Resource: "db", State: "FAILED", Created: &at, StatusMessage: "no permission"}},
			CopyJobs:       []api.CopyJob{{Resource: "db", State: "COMPLETED", Created: &at, Completed: &at, SourceVault: "vault-a", DestinationVault: "vault-b"}}},
		{Name: "shop-daily", Type: "BACKUP_VAULT"},
	}}}
	var out bytes.Buffer
	renderResources(&out, resp)
	for _, want := range []string{
		"backup vault shop-airgapped  LOGICALLY_AIR_GAPPED_BACKUP_VAULT AVAILABLE  lock=on, permanent from 2026-10-26T10:00:00Z  retention days min=7 max=-  3 recovery points",
		"point db  COMPLETED  created=2026-10-26T10:00:00Z completed=- delete at=-  from vault-a",
		"backup db  FAILED  created=2026-10-26T10:00:00Z completed=-: no permission",
		"copy db  COMPLETED  created=2026-10-26T10:00:00Z completed=2026-10-26T10:00:00Z  vault-a -> vault-b",
		"backup vault shop-daily  BACKUP_VAULT -  lock=none  retention days min=- max=-  0 recovery points",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
}

func TestRenderEmptyOverviewSaysWhy(t *testing.T) {
	var out bytes.Buffer
	renderOverview(&out, api.Response[api.Overview]{})
	if !strings.Contains(out.String(), "nothing to summarize") {
		t.Errorf("output:\n%s", out.String())
	}
}

func TestRenderObjects(t *testing.T) {
	three := 3
	resp := api.Response[api.WorkloadObjects]{Meta: api.Meta{Service: "engine-api", Environment: "production"}, Data: api.WorkloadObjects{
		Controllers: []api.Controller{{Kind: "Deployment", Name: "engine-api", Replicas: &three, ReadyReplicas: 2, Strategy: "RollingUpdate",
			Containers: []api.ContainerSpec{{Name: "app", Image: "engine:2", Env: []string{"PORT"}, SecretEnv: []string{"DB_PASSWORD"},
				EnvRefs: map[string]string{"DB_PASSWORD": "Secret/db:password"}}}}},
		ConfigMaps: []api.ConfigMap{{Name: "engine-env", Missing: true}},
		IngressRoutes: []api.IngressRoute{{Name: "engine-web", EntryPoints: []string{"websecure"}, TLS: &api.IngressTLS{CertResolver: "acme"},
			Routes: []api.Route{{Index: 1, Priority: 20, Services: []api.RouteService{{Name: "engine-api", Port: "http"}},
				Middlewares: []api.MiddlewareRef{{Name: "security-headers"}, {Name: "rate-limit", Namespace: "shared"}}}}}},
		Middlewares: []api.Middleware{{Name: "security-headers", Types: []string{"headers"}}},
		Applications: []api.Application{{Name: "engine", Sync: "Synced", Health: "Healthy",
			Sources:   []api.AppSource{{Repo: "https://git.example.com/infra.git", Path: "apps/engine", TargetRevision: "main"}},
			Resources: []api.AppResource{{Object: "Deployment/engine-api", Sync: "Synced", Health: "Healthy"}}}},
	}}
	var out bytes.Buffer
	renderObjects(&out, resp)
	for _, want := range []string{
		"Deployment/engine-api  2/3 ready, RollingUpdate",
		"env PORT",
		"env from secrets DB_PASSWORD",
		"env refs DB_PASSWORD<-Secret/db:password",
		"engine-env  MISSING",
		"engine-web  entryPoints=websecure tls=resolver acme",
		"route #1 → engine-api:http  priority=20  middlewares security-headers, shared/rate-limit",
		"security-headers  headers",
		"source https://git.example.com/infra.git path=apps/engine target=main",
		"Deployment/engine-api sync=Synced health=Healthy",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
}

func TestRenderNodes(t *testing.T) {
	resp := api.Response[api.Workloads]{Data: api.Workloads{Nodes: []api.Node{{
		Name: "ip-10-0-1-1", Ready: true, InstanceType: "m6i.large", KubeletVersion: "v1.33.1",
		Allocatable: map[string]string{"cpu": "1930m", "memory": "7Gi"}, Usage: &api.Usage{CPUMillicores: 500, MemoryBytes: 2 << 30},
	}}}}
	var out bytes.Buffer
	renderWorkloads(&out, resp)
	if !strings.Contains(out.String(), "cpu 500m/1930m mem 2048Mi/7Gi") || strings.Contains(out.String(), "PODS") {
		t.Errorf("output:\n%s", out.String())
	}
}

func TestRenderImagesTellsNoScanFromNoFindings(t *testing.T) {
	// Decoded from JSON: a clean scan arrives as "counts": {}, which must stay non-nil.
	var resp api.Response[[]api.Image]
	if err := json.Unmarshal([]byte(`{"data": [
		{"repository": "shop", "digest": "sha256:a1", "tags": ["v1"], "platforms": [
			{"digest": "sha256:b2", "platform": "linux/arm64", "scan": {"status": "COMPLETE", "counts": {}}}]},
		{"repository": "shop", "digest": "sha256:c3", "tags": []},
		{"repository": "shop", "digest": "sha256:d4", "tags": ["v0"], "scan": {"status": "COMPLETE", "counts": {"HIGH": 2, "CRITICAL": 1}}},
		{"repository": "shop", "digest": "sha256:e5", "tags": [], "scan": {"status": "FAILED"}},
		{"repository": "shop", "digest": "sha256:f6", "tags": ["v2"], "platforms": []},
		{"repository": "shop", "digest": "sha256:g7", "tags": [], "artifact": "attestation"},
		{"repository": "shop", "digest": "sha256:h8", "tags": ["buildcache"], "artifact": "build-cache"}
	], "meta": {"service": "web", "environment": "production"}}`), &resp); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"# web/production now",
		"  shop  sha256:a1  v1          -  linux/arm64: complete 0 findings",
		"  shop  sha256:c3  -           -  not scanned",
		"  shop  sha256:d4  v0          -  complete critical=1 high=2",
		"  shop  sha256:e5  -           -  failed",
		"  shop  sha256:f6  v2          -  index without image manifests",
		"  shop  sha256:g7  -           -  attestation (not an image)",
		"  shop  sha256:h8  buildcache  -  build-cache (not an image)",
	}
	var out bytes.Buffer
	renderImages(&out, resp)
	if got := trimLines(out.String()); !slices.Equal(got, want) {
		t.Errorf("output:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestRenderImageOfIndex(t *testing.T) {
	resp := api.Response[api.ImageDetail]{
		Meta: api.Meta{Service: "web", Environment: "production"},
		Data: api.ImageDetail{
			Image: api.Image{Repository: "shop", Digest: "sha256:a1", Tags: []string{"v1"}, Annotations: map[string]string{"org.opencontainers.image.revision": "4fceab0"}, Platforms: []api.ImagePlatform{
				{Digest: "sha256:b2", Platform: "linux/amd64", Scan: &api.ImageScan{Status: "COMPLETE", Counts: map[string]int{"HIGH": 1}}, Annotations: map[string]string{"org.nodejs.version": "v22.12.0", "a.first": "x"}},
				{Digest: "sha256:c3", Platform: "linux/arm64"},
			}},
			Findings: []api.ImageFinding{{ID: "CVE-1", Severity: "HIGH", Package: "openssl", Version: "3.1.0", Platform: "linux/amd64"}},
		},
	}
	want := []string{
		"# web/production now",
		"shop@sha256:a1  tags=v1  pushed=-",
		"  annotation org.opencontainers.image.revision=4fceab0",
		"index of 2 platform image(s), each scanned on its own:",
		"  linux/amd64 sha256:b2  scan: complete high=1  completed=-  database=-",
		"    annotation a.first=x",
		"    annotation org.nodejs.version=v22.12.0",
		"  linux/arm64 sha256:c3  scan: not scanned",
		"  linux/amd64  HIGH  CVE-1  openssl  3.1.0",
	}
	var out bytes.Buffer
	renderImage(&out, resp)
	if got := trimLines(out.String()); !slices.Equal(got, want) {
		t.Errorf("output:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	// Without a scan there is no "no findings" line, which would read as a clean scan.
	out.Reset()
	renderImage(&out, api.Response[api.ImageDetail]{Data: api.ImageDetail{Image: api.Image{Repository: "shop", Digest: "sha256:c3"}, Findings: []api.ImageFinding{}}})
	if strings.Contains(out.String(), "no findings") || !strings.Contains(out.String(), "scan: not scanned") {
		t.Errorf("never scanned:\n%s", out.String())
	}

	out.Reset()
	renderImage(&out, api.Response[api.ImageDetail]{Data: api.ImageDetail{Image: api.Image{Repository: "shop", Digest: "sha256:g7", Artifact: "attestation"}, Findings: []api.ImageFinding{}}})
	if got := out.String(); !strings.Contains(got, "scan: none, attestation (not an image)") || strings.Contains(got, "no findings") {
		t.Errorf("attestation:\n%s", got)
	}
}
