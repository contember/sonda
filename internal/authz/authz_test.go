package authz

import (
	"context"
	"crypto/sha256"
	"errors"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/config"
	"github.com/contember/sonda/internal/identities"
	"github.com/contember/sonda/internal/store"
)

func testAuthorizer(t *testing.T) *Authorizer {
	t.Helper()
	yaml := `
sources:
  loki: { type: loki, url: "http://loki:3100" }
  prom: { type: prometheus, url: "http://prom:9090" }
projects:
  api:
    services:
      api:
        environments:
          production:
            logs: { source: loki, selector: '{app="api", env="prod"}' }
            metrics: { source: prom, selector: '{job="api"}' }
          staging:
            logs: { source: loki, selector: '{app="api", env="staging"}' }
  billing:
    services:
      billing:
        environments:
          production:
            logs: { source: loki, selector: '{app="billing"}' }
limits:
  max_log_lines: 200
`
	cfg, err := config.Parse([]byte(yaml), func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "sonda.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	requestsPerMinute := 30
	err = st.Create(context.Background(), identities.Identity{
		Name:        "agent",
		TokenSHA256: sha256.Sum256([]byte("token-a")),
		Grants: []identities.Grant{
			{Project: "api", Environment: "production", Capability: api.CapabilityLogs},
			{Project: "api", Environment: "staging", Capability: api.CapabilityLogs},
			{Project: "api", Environment: "production", Capability: api.CapabilityMetrics},
		},
		Limits:    identities.LimitOverrides{RequestsPerMinute: &requestsPerMinute},
		CreatedAt: time.Now(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return New(cfg, st)
}

func authenticate(t *testing.T, a *Authorizer) *Identity {
	t.Helper()
	identity, err := a.Authenticate(context.Background(), "token-a")
	if err != nil {
		t.Fatal(err)
	}
	return identity
}

func TestAuthenticate(t *testing.T) {
	a := testAuthorizer(t)
	identity := authenticate(t, a)
	if identity.Name != "agent" {
		t.Fatalf("identity = %s", identity.Name)
	}
	if identity.Limits.RequestsPerMinute != 30 || identity.Limits.MaxLogLines != 200 {
		t.Errorf("limits = %+v, want the override and the server limit", identity.Limits)
	}
	for _, token := range []string{"token-b", ""} {
		if _, err := a.Authenticate(context.Background(), token); !hasCode(err, api.CodeUnauthenticated) {
			t.Errorf("token %q: %v", token, err)
		}
	}
}

func TestScopes(t *testing.T) {
	a := testAuthorizer(t)
	identity := authenticate(t, a)

	scope, err := a.LogScope(identity, "api", "staging")
	if err != nil {
		t.Fatal(err)
	}
	if got := lokiScope(t, scope).Selector(); got != `{app="api", env="staging"}` {
		t.Errorf("selector = %s", got)
	}

	// Only one environment has metrics, so it is chosen without an explicit name.
	metrics, err := a.MetricScope(identity, "api", "")
	if err != nil || metrics.Environment() != "production" {
		t.Fatalf("metric scope = %v, %v", metrics.Environment(), err)
	}

	if _, err := a.LogScope(identity, "api", ""); !hasCode(err, api.CodeInvalidRequest) {
		t.Errorf("ambiguous environment: %v", err)
	}
	if _, err := a.MetricScope(identity, "api", "staging"); !hasCode(err, api.CodeNotFound) {
		t.Errorf("ungranted capability in environment: %v", err)
	}
	if _, err := a.LogScope(identity, "billing", "production"); !hasCode(err, api.CodeNotFound) {
		t.Errorf("ungranted service: %v", err)
	}
	if _, err := a.ErrorScope(identity, "api", "production"); !hasCode(err, api.CodeNotFound) {
		t.Errorf("unconfigured capability: %v", err)
	}

	// The same error for unknown and forbidden services hides which services exist.
	_, unknown := a.Service(identity, "nope")
	_, forbidden := a.Service(identity, "billing")
	if unknown.Error() != `not_found: service "nope" not found` || forbidden.Error() != `not_found: service "billing" not found` {
		t.Errorf("errors differ in shape: %v / %v", unknown, forbidden)
	}
}

func TestScopeMatchersAreCopies(t *testing.T) {
	a := testAuthorizer(t)
	identity := authenticate(t, a)
	logs, _ := a.LogScope(identity, "api", "production")
	scope := lokiScope(t, logs)
	scope.Matchers()[0].Value = "billing"
	if got := scope.Matchers()[0].Value; got != "api" {
		t.Fatalf("scope mutated through Matchers(): %s", got)
	}
}

func TestServicesListsOnlyGranted(t *testing.T) {
	a := testAuthorizer(t)
	identity := authenticate(t, a)
	services := a.Services(identity)
	if len(services) != 1 || services[0].Name != "api" {
		t.Fatalf("services = %v", services)
	}
}

func TestProjectGrantCoversItsServices(t *testing.T) {
	cfg, err := config.Parse([]byte(`
sources:
  loki: { type: loki, url: "http://loki:3100" }
  prom: { type: prometheus, url: "http://prom:9090" }
projects:
  shop:
    services:
      shop-web:
        environments:
          production:
            logs: { source: loki, selector: '{app="web"}' }
      shop-api:
        environments:
          production:
            logs: { source: loki, selector: '{app="api"}' }
            metrics: { source: prom, selector: '{job="api"}' }
  billing:
    services:
      billing:
        environments:
          production:
            logs: { source: loki, selector: '{app="billing"}' }
`), func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	a := New(cfg, nil)
	identity := &Identity{Name: "agent", Grants: []identities.Grant{
		{Project: "shop", Environment: "production", Capability: api.CapabilityLogs},
	}}
	for _, service := range []string{"shop-web", "shop-api"} {
		if _, err := a.LogScope(identity, service, "production"); err != nil {
			t.Errorf("logs of %s: %v", service, err)
		}
	}
	if _, err := a.LogScope(identity, "billing", "production"); !hasCode(err, api.CodeNotFound) {
		t.Errorf("logs of another project: %v", err)
	}
	if _, err := a.MetricScope(identity, "shop-api", "production"); !hasCode(err, api.CodeNotFound) {
		t.Errorf("ungranted capability of the project: %v", err)
	}
	var names []string
	for _, svc := range a.Services(identity) {
		names = append(names, svc.Name)
	}
	if got := strings.Join(names, ","); got != "shop-api,shop-web" {
		t.Errorf("services = %s", got)
	}
}

func lokiScope(t *testing.T, scope LogScope) SelectorScope {
	t.Helper()
	loki, ok := scope.Loki()
	if !ok {
		t.Fatalf("scope of %s is not a Loki scope", scope.Source().Type)
	}
	return loki
}

func hasCode(err error, code api.ErrorCode) bool {
	var e *apierr.Error
	return errors.As(err, &e) && e.Code == code
}

func backendsAuthorizer(t *testing.T) *Authorizer {
	t.Helper()
	yaml := `
sources:
  sentry: { type: sentry, org: acme, auth: { type: bearer, token: t } }
  loki: { type: loki, url: "http://loki" }
  prom: { type: prometheus, url: "http://prom" }
  cf: { type: cloudflare, account_id: acc, auth: { type: bearer, token: t } }
  aws: { type: aws, region: eu-west-1 }
  tempo: { type: tempo, url: "http://tempo" }
  tempo-eu: { type: tempo, url: "http://tempo-eu" }
  content: { type: contember, url: "http://engine", auth: { type: bearer, token: t } }
projects:
  worker:
    services:
      worker:
        environments:
          production:
            logs: { source: cf, script: worker }
            metrics: { source: cf, script: worker }
            traces: { source: cf, script: worker }
  db:
    services:
      db:
        environments:
          production:
            errors: { source: sentry, project: db, environment: production }
            logs: { source: aws, log_groups: [/aws/rds/db], aggregate_fields: [country, labels.*.name] }
            metrics: { source: aws, namespace: AWS/RDS, dimensions: { DBClusterIdentifier: db } }
            traces: { source: tempo, service: db }
            data: { source: content, project: db, entities: [Order], allow_fields: { Order: [id, note, email] }, deny_fields: ["*.email", Order.note] }
  api:
    services:
      api:
        environments:
          production:
            logs: { source: loki, selector: '{app="api"}' }
            metrics: { source: prom, selector: '{job="api"}' }
            traces: { source: tempo, service: api }
  billing:
    services:
      billing:
        environments:
          production:
            traces: { source: tempo, service: billing }
  billing-eu:
    services:
      billing-eu:
        environments:
          production:
            traces: { source: tempo-eu, service: billing }
`
	cfg, err := config.Parse([]byte(yaml), func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	return New(cfg, nil)
}

func grantAll(services ...string) *Identity {
	identity := &Identity{Name: "agent"}
	for _, svc := range services {
		for _, capability := range []api.Capability{api.CapabilityErrors, api.CapabilityLogs, api.CapabilityMetrics, api.CapabilityTraces} {
			identity.Grants = append(identity.Grants, identities.Grant{Project: svc, Environment: "production", Capability: capability})
		}
	}
	return identity
}

func TestLogScopeVariants(t *testing.T) {
	a := backendsAuthorizer(t)
	identity := grantAll("worker", "db", "api")

	worker, err := a.LogScope(identity, "worker", "")
	if err != nil {
		t.Fatal(err)
	}
	cf, ok := worker.Cloudflare()
	if !ok || cf.AccountID() != "acc" || cf.Script() != "worker" || worker.Dialect() != api.DialectCloudflareQuery {
		t.Errorf("cloudflare scope = %+v, %v", cf, ok)
	}
	if _, ok := worker.Loki(); ok {
		t.Error("cloudflare log scope is also a Loki scope")
	}
	if _, ok := worker.CloudWatch(); ok {
		t.Error("cloudflare log scope is also a CloudWatch scope")
	}

	db, err := a.LogScope(identity, "db", "")
	if err != nil {
		t.Fatal(err)
	}
	groups, ok := db.CloudWatch()
	if !ok || db.Dialect() != api.DialectLogsInsights {
		t.Fatalf("db log scope is not a CloudWatch scope")
	}
	groups.LogGroups()[0] = "/aws/rds/billing"
	if got := groups.LogGroups(); len(got) != 1 || got[0] != "/aws/rds/db" {
		t.Errorf("scope mutated through LogGroups(): %v", got)
	}

	apiLogs, err := a.LogScope(identity, "api", "")
	if err != nil {
		t.Fatal(err)
	}
	if got := lokiScope(t, apiLogs).Selector(); got != `{app="api"}` || apiLogs.Dialect() != api.DialectLogQL {
		t.Errorf("loki selector = %s", got)
	}
	if _, ok := apiLogs.Cloudflare(); ok {
		t.Error("loki log scope is also a Cloudflare scope")
	}
}

func TestMetricScopeVariants(t *testing.T) {
	a := backendsAuthorizer(t)
	identity := grantAll("worker", "db", "api")

	worker, err := a.MetricScope(identity, "worker", "")
	if err != nil {
		t.Fatal(err)
	}
	if cf, ok := worker.Cloudflare(); !ok || cf.Script() != "worker" || worker.Dialect() != api.DialectCloudflareMetric {
		t.Errorf("cloudflare metric scope = %+v, %v", cf, ok)
	}

	db, err := a.MetricScope(identity, "db", "")
	if err != nil {
		t.Fatal(err)
	}
	cw, ok := db.CloudWatch()
	if !ok || cw.Namespace() != "AWS/RDS" || db.Dialect() != api.DialectCloudWatchMetric {
		t.Fatalf("cloudwatch metric scope = %+v, %v", cw, ok)
	}
	cw.Dimensions()["DBClusterIdentifier"][0] = "billing"
	if got := cw.Dimensions()["DBClusterIdentifier"]; !slices.Equal(got, []string{"db"}) {
		t.Errorf("scope mutated through Dimensions(): %s", got)
	}
	if _, ok := db.Prometheus(); ok {
		t.Error("cloudwatch metric scope is also a Prometheus scope")
	}

	apiScope, err := a.MetricScope(identity, "api", "")
	if err != nil {
		t.Fatal(err)
	}
	if prom, ok := apiScope.Prometheus(); !ok || prom.Selector() != `{job="api"}` || apiScope.Dialect() != api.DialectPromQL {
		t.Errorf("prometheus scope = %+v, %v", prom, ok)
	}
}

func TestTraceScopeVariants(t *testing.T) {
	a := backendsAuthorizer(t)
	identity := grantAll("worker", "db")

	worker, err := a.TraceScope(identity, "worker", "")
	if err != nil {
		t.Fatal(err)
	}
	if cf, ok := worker.Cloudflare(); !ok || cf.Script() != "worker" || worker.ServiceName() != "worker" || worker.Dialect() != api.DialectCloudflareQuery {
		t.Errorf("cloudflare trace scope = %+v, %v", cf, ok)
	}
	if _, ok := worker.Tempo(); ok {
		t.Error("cloudflare trace scope is also a Tempo scope")
	}

	db, err := a.TraceScope(identity, "db", "")
	if err != nil {
		t.Fatal(err)
	}
	tempo, ok := db.Tempo()
	if !ok || tempo.ServiceName() != "db" || db.ServiceName() != "db" || db.Dialect() != api.DialectTraceQL {
		t.Errorf("tempo trace scope = %+v, %v", tempo, ok)
	}
	if _, err := a.TraceScope(identity, "api", ""); !hasCode(err, api.CodeNotFound) {
		t.Errorf("ungranted traces: %v", err)
	}
}

func TestTraceVisibility(t *testing.T) {
	a := backendsAuthorizer(t)
	identity := grantAll("api", "db", "billing-eu")
	scope, err := a.TraceScope(identity, "api", "")
	if err != nil {
		t.Fatal(err)
	}
	visible := a.TraceVisibility(identity, scope)
	tests := []struct {
		service string
		want    bool
	}{
		{"api", true},
		// Granted, on the same source.
		{"db", true},
		// Granted only on another source, which records a different service under that name.
		{"billing", false},
		{"worker", false},
		{"unknown", false},
	}
	for _, tt := range tests {
		if got := visible(tt.service); got != tt.want {
			t.Errorf("visible(%q) = %v, want %v", tt.service, got, tt.want)
		}
	}

	onlyLogs := &Identity{Name: "agent", Grants: []identities.Grant{
		{Project: "api", Environment: "production", Capability: api.CapabilityTraces},
		{Project: "db", Environment: "production", Capability: api.CapabilityLogs},
	}}
	scope, err = a.TraceScope(onlyLogs, "api", "")
	if err != nil {
		t.Fatal(err)
	}
	if a.TraceVisibility(onlyLogs, scope)("db") {
		t.Error("service without a traces grant is visible")
	}
}

func TestEnvironmentBackends(t *testing.T) {
	a := backendsAuthorizer(t)
	identity := grantAll("db")
	svc, err := a.Service(identity, "db")
	if err != nil {
		t.Fatal(err)
	}
	envs := a.Environments(identity, svc)
	if len(envs) != 1 {
		t.Fatalf("environments = %+v", envs)
	}
	want := map[api.Capability]api.BackendInfo{
		api.CapabilityErrors:  {Source: "sentry", Dialect: api.DialectSentrySearch},
		api.CapabilityLogs:    {Source: "aws", Dialect: api.DialectLogsInsights, AggregateFields: []string{"country", "labels.*.name"}},
		api.CapabilityMetrics: {Source: "aws", Dialect: api.DialectCloudWatchMetric},
		api.CapabilityTraces:  {Source: "tempo", Dialect: api.DialectTraceQL},
	}
	if !reflect.DeepEqual(envs[0].Backends, want) {
		t.Errorf("backends = %+v", envs[0].Backends)
	}
}

func TestDataGrantNamesOneService(t *testing.T) {
	cfg, err := config.Parse([]byte(`
sources:
  content: { type: contember, url: "http://engine", auth: { type: bearer, token: t } }
projects:
  shop:
    services:
      shop-api:
        environments:
          production:
            data: { source: content, project: shop }
      shop-admin:
        environments:
          production:
            data: { source: content, project: shop-admin }
`), func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	a := New(cfg, nil)

	project := &Identity{Name: "agent", Grants: []identities.Grant{{Project: "shop", Environment: "production", Capability: api.CapabilityData}}}
	for _, svc := range []string{"shop-api", "shop-admin"} {
		if _, err := a.DataScope(project, svc, ""); !hasCode(err, api.CodeNotFound) {
			t.Errorf("a project data grant opened %s: %v", svc, err)
		}
	}

	service := &Identity{Name: "agent", Grants: []identities.Grant{{Service: "shop-api", Environment: "production", Capability: api.CapabilityData}}}
	if _, err := a.DataScope(service, "shop-api", "production"); err != nil {
		t.Errorf("granted service: %v", err)
	}
	if _, err := a.DataScope(service, "shop-admin", "production"); !hasCode(err, api.CodeNotFound) {
		t.Errorf("a data grant of shop-api opened shop-admin: %v", err)
	}
	if got := a.Services(service); len(got) != 1 || got[0].Name != "shop-api" {
		t.Errorf("services = %v", got)
	}
}

func TestDataScope(t *testing.T) {
	a := backendsAuthorizer(t)
	identity := grantAll("db")
	if _, err := a.DataScope(identity, "db", ""); !hasCode(err, api.CodeNotFound) {
		t.Fatalf("data without a data grant: %v", err)
	}
	identity.Grants = append(identity.Grants, identities.Grant{Service: "db", Environment: "production", Capability: api.CapabilityData})
	scope, err := a.DataScope(identity, "db", "")
	if err != nil {
		t.Fatal(err)
	}
	cs, ok := scope.Contember()
	if !ok || cs.Project() != "db" || cs.Stage() != "live" || scope.Dialect() != api.DialectContemberGraphQL {
		t.Fatalf("contember scope = %+v, %v", cs, ok)
	}
	if !cs.Denied("Customer", "email") || !cs.Denied("Order", "note") || cs.Denied("Customer", "note") {
		t.Error("deny_fields not applied")
	}
	if cs.Denied("Order", "id") || !cs.Denied("Order", "total") || !cs.Denied("Order", "email") || cs.Denied("Customer", "total") {
		t.Error("allow_fields not applied, or it wins over deny_fields")
	}
	entities := cs.Entities()
	entities[0] = "Changed"
	if cs.Entities()[0] != "Order" {
		t.Error("Entities is not a copy")
	}
	backends := a.Environments(identity, a.cfg.Services["db"])[0].Backends
	if !reflect.DeepEqual(backends[api.CapabilityData], api.BackendInfo{Source: "contember", Dialect: api.DialectContemberGraphQL}) {
		t.Errorf("data backend = %+v", backends[api.CapabilityData])
	}
}

const wildcardConfig = `
sources:
  loki: { type: loki, url: "http://loki:3100" }
  prom: { type: prometheus, url: "http://prom:9090" }
  content: { type: contember, url: "http://engine", auth: { type: bearer, token: t } }
  aws: { type: aws, region: eu-central-1 }
projects:
  crm:
    services:
      crm-api:
        environments:
          production:
            logs: { source: loki, selector: '{app="crm-api", env="prod"}' }
            metrics: { source: prom, selector: '{job="crm-api", env="prod"}' }
            data: { source: content, project: crm }
            audit: { source: aws }
            costs: { source: aws }
          staging:
            logs: { source: loki, selector: '{app="crm-api", env="staging"}' }
            metrics: { source: prom, selector: '{job="crm-api", env="staging"}' }
      crm-web:
        environments:
          production:
            logs: { source: loki, selector: '{app="crm-web"}' }
  shop:
    services:
      shop-api:
        environments:
          production:
            logs: { source: loki, selector: '{app="shop-api", env="prod"}' }
            metrics: { source: prom, selector: '{job="shop-api", env="prod"}' }
          staging:
            logs: { source: loki, selector: '{app="shop-api", env="staging"}' }
`

// access is one service environment capability and whether the grants under test open it.
type access struct {
	service, environment string
	capability           api.Capability
	want                 bool
}

func TestWildcardGrants(t *testing.T) {
	cfg, err := config.Parse([]byte(wildcardConfig), func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	a := New(cfg, nil)
	tests := []struct {
		name   string
		grant  identities.Grant
		access []access
	}{
		{"every environment and capability of one project", identities.Grant{Project: "crm", Environment: "*", Capability: "*"}, []access{
			{"crm-api", "production", api.CapabilityLogs, true},
			{"crm-api", "staging", api.CapabilityMetrics, true},
			{"crm-web", "production", api.CapabilityLogs, true},
			{"shop-api", "production", api.CapabilityLogs, false},
			{"shop-api", "staging", api.CapabilityLogs, false},
			{"crm-api", "production", api.CapabilityData, false},
		}},
		{"one capability in every project and environment", identities.Grant{Project: "*", Environment: "*", Capability: api.CapabilityMetrics}, []access{
			{"crm-api", "production", api.CapabilityMetrics, true},
			{"crm-api", "staging", api.CapabilityMetrics, true},
			{"shop-api", "production", api.CapabilityMetrics, true},
			{"crm-api", "production", api.CapabilityLogs, false},
			{"shop-api", "staging", api.CapabilityLogs, false},
		}},
		{"every capability in one environment of every project", identities.Grant{Project: "*", Environment: "production", Capability: "*"}, []access{
			{"crm-api", "production", api.CapabilityLogs, true},
			{"shop-api", "production", api.CapabilityMetrics, true},
			{"crm-api", "staging", api.CapabilityLogs, false},
			{"shop-api", "staging", api.CapabilityLogs, false},
		}},
		{"every environment of one project for one capability", identities.Grant{Project: "shop", Environment: "*", Capability: api.CapabilityLogs}, []access{
			{"shop-api", "production", api.CapabilityLogs, true},
			{"shop-api", "staging", api.CapabilityLogs, true},
			{"shop-api", "production", api.CapabilityMetrics, false},
			{"crm-api", "production", api.CapabilityLogs, false},
		}},
		{"everything except data and audit", identities.Grant{Project: "*", Environment: "*", Capability: "*"}, []access{
			{"crm-api", "staging", api.CapabilityMetrics, true},
			{"shop-api", "staging", api.CapabilityLogs, true},
			{"crm-api", "production", api.CapabilityData, false},
			{"crm-api", "production", api.CapabilityAudit, false},
			{"crm-api", "production", api.CapabilityCosts, false},
		}},
		{"audit only where a grant names it", identities.Grant{Project: "crm", Environment: "production", Capability: api.CapabilityAudit}, []access{
			{"crm-api", "production", api.CapabilityAudit, true},
			{"crm-api", "production", api.CapabilityLogs, false},
		}},
		{"audit named in every project", identities.Grant{Project: "*", Environment: "*", Capability: api.CapabilityAudit}, []access{
			{"crm-api", "production", api.CapabilityAudit, true},
			{"crm-api", "production", api.CapabilityCosts, false},
		}},
		{"costs only where a grant names it", identities.Grant{Project: "crm", Environment: "*", Capability: api.CapabilityCosts}, []access{
			{"crm-api", "production", api.CapabilityCosts, true},
			{"crm-api", "production", api.CapabilityAudit, false},
		}},
		{"a wildcard data grant opens nothing", identities.Grant{Project: "*", Environment: "*", Capability: api.CapabilityData}, []access{
			{"crm-api", "production", api.CapabilityData, false},
			{"crm-api", "production", api.CapabilityLogs, false},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			identity := &Identity{Name: "agent", Grants: []identities.Grant{tt.grant}}
			for _, c := range tt.access {
				_, _, err := a.resolve(identity, c.service, c.environment, c.capability)
				if got := err == nil; got != c.want {
					t.Errorf("%s / %s / %s: allowed = %v, want %v (%v)", c.service, c.environment, c.capability, got, c.want, err)
				}
				if !c.want && err != nil && !hasCode(err, api.CodeNotFound) {
					t.Errorf("%s / %s / %s: %v, want not found", c.service, c.environment, c.capability, err)
				}
			}
		})
	}
}

// A wildcard is matched on every request, so it covers what the configuration adds later.
func TestWildcardGrantCoversLaterAdditions(t *testing.T) {
	identity := &Identity{Name: "agent", Grants: []identities.Grant{
		{Project: "*", Environment: "*", Capability: api.CapabilityMetrics},
		{Project: "crm", Environment: "*", Capability: "*"},
	}}
	later := wildcardConfig + `
  billing:
    services:
      billing:
        environments:
          production:
            metrics: { source: prom, selector: '{job="billing"}' }
            logs: { source: loki, selector: '{app="billing"}' }
`
	later = strings.Replace(later, `      crm-web:
        environments:
          production:`, `      crm-web:
        environments:
          preview:
            alerts: { source: prom, selector: '{app="crm-web"}' }
          production:`, 1)
	cfg, err := config.Parse([]byte(later), func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	a := New(cfg, nil)
	for _, c := range []access{
		{"billing", "production", api.CapabilityMetrics, true},
		{"billing", "production", api.CapabilityLogs, false},
		{"crm-web", "preview", api.CapabilityAlerts, true},
	} {
		_, _, err := a.resolve(identity, c.service, c.environment, c.capability)
		if got := err == nil; got != c.want {
			t.Errorf("%s / %s / %s: allowed = %v, want %v (%v)", c.service, c.environment, c.capability, got, c.want, err)
		}
	}
	var names []string
	for _, svc := range a.Services(identity) {
		names = append(names, svc.Name)
	}
	if strings.Join(names, ",") != "billing,crm-api,crm-web,shop-api" {
		t.Errorf("services = %v", names)
	}
}
