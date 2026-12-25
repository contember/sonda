package query

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/config"
	"github.com/contember/sonda/internal/identities"
)

// rulers fakes a Prometheus ruler and a Loki ruler on one server. Loki serves the Prometheus
// API under /prometheus.
type rulers struct {
	mu        sync.Mutex
	responses map[string]string
}

func (f *rulers) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	body, ok := f.responses[r.URL.Path]
	f.mu.Unlock()
	if !ok {
		http.NotFound(w, r)
		return
	}
	_, _ = io.WriteString(w, body)
}

func (f *rulers) set(path, body string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.responses[path] = body
}

const promRules = `{"status":"success","data":{"groups":[
	{"name":"api","file":"/rules/api.yaml","interval":60,"evaluationTime":0.0012,"lastEvaluation":"2026-12-12T10:00:00Z","rules":[
		{"type":"alerting","name":"ApiErrors","query":"sum(rate(errors{service=\"api\"}[5m])) > 1","duration":300,"keepFiringFor":120,
		 "labels":{"service":"api","severity":"page"},"annotations":{"summary":"errors, password=hunter2","api_token":"two words","__dashboardUid__":"abc"},
		 "alerts":[],"health":"ok","lastError":"","state":"inactive","lastEvaluation":"2026-12-12T10:00:00Z"},
		{"type":"recording","name":"service:errors:rate5m","query":"sum by (service) (rate(errors[5m]))","labels":{},"health":"ok","lastError":""},
		{"type":"recording","name":"api:latency:p99","query":"histogram_quantile(0.99, ...)","labels":{"service":"api"},"health":"err","lastError":"query failed: url https://u:secret@db.example/","lastEvaluation":"0001-01-01T00:00:00Z"}
	]},
	{"name":"shared","file":"/rules/shared.yaml","interval":30,"lastEvaluation":"0001-01-01T00:00:00Z","rules":[
		{"type":"alerting","name":"InstanceDown","query":"up == 0","duration":60,"labels":{"severity":"page"},"health":"err","lastError":"many-to-many matching for billing-db","state":"firing",
		 "alerts":[
			{"labels":{"alertname":"InstanceDown","service":"api","instance":"a"},"state":"pending","activeAt":"2026-12-12T09:00:00Z","value":"0"},
			{"labels":{"alertname":"InstanceDown","service":"billing","instance":"b"},"state":"firing","activeAt":"2026-12-12T09:00:00Z","value":"0"},
			{"labels":{"alertname":"InstanceDown","service":"billing","instance":"c"},"state":"firing","activeAt":"2026-12-12T09:00:00Z","value":"0"}]},
		{"type":"alerting","name":"DiskFull","query":"disk > 0.9","labels":{"severity":"warn"},"health":"ok","state":"firing",
		 "alerts":[{"labels":{"alertname":"DiskFull","service":"billing"},"state":"firing","activeAt":"2026-12-12T09:00:00Z","value":"1"}]}
	]},
	{"name":"billing","file":"/rules/billing.yaml","interval":60,"rules":[
		{"type":"alerting","name":"BillingErrors","query":"errors > 1","labels":{"service":"billing"},"health":"ok","state":"inactive","alerts":[]}
	]}
]}}`

const lokiRules = `{"status":"success","data":{"groups":[
	{"name":"api-logs","file":"api","interval":60,"rules":[
		{"type":"alerting","name":"ApiPanics","query":"sum(count_over_time({app=\"api\"} |= \"panic\" [5m])) > 0","duration":0,
		 "labels":{"service":"api"},"health":"ok","state":"firing",
		 "alerts":[{"labels":{"alertname":"ApiPanics","service":"api"},"state":"firing","activeAt":"2026-12-12T09:30:00Z","value":"3"}]}
	]}
]}}`

const promAlerts = `{"status":"success","data":{"alerts":[
	{"labels":{"alertname":"InstanceDown","service":"api"},"state":"pending","activeAt":"2026-12-12T09:00:00Z","value":"0"},
	{"labels":{"alertname":"DiskFull","service":"billing"},"state":"firing","activeAt":"2026-12-12T09:00:00Z","value":"1"}]}}`

const lokiAlerts = `{"status":"success","data":{"alerts":[
	{"labels":{"alertname":"ApiPanics","service":"api"},"state":"firing","activeAt":"2026-12-12T09:30:00Z","value":"3"}]}}`

func newRulesService(t *testing.T, binding string) (*Service, *authz.Identity, *rulers) {
	t.Helper()
	fake := &rulers{responses: map[string]string{
		"/api/v1/rules":             promRules,
		"/api/v1/alerts":            promAlerts,
		"/prometheus/api/v1/rules":  lokiRules,
		"/prometheus/api/v1/alerts": lokiAlerts,
	}}
	server := httptest.NewServer(fake)
	t.Cleanup(server.Close)
	cfg, err := config.Parse(fmt.Appendf(nil, `
sources:
  prom: { type: prometheus, url: %[1]q }
  loki: { type: loki, url: %[1]q }
projects:
  api:
    services:
      api:
        environments:
          production:
            alerts: %[2]s
`, server.URL, binding), func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	connectors, err := NewConnectors(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(cfg, authz.New(cfg, nil), connectors, nil)
	if err != nil {
		t.Fatal(err)
	}
	identity := &authz.Identity{Name: "agent", Limits: cfg.Limits, Grants: []identities.Grant{{Project: "api", Environment: "production", Capability: api.CapabilityAlerts}}}
	return s, identity, fake
}

func TestRulesAreScopedAndMerged(t *testing.T) {
	s, identity, _ := newRulesService(t, `{ source: prom, selector: '{service="api"}', loki_source: loki }`)
	resp, err := s.Rules(context.Background(), identity, "api", "production")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][]string{}
	var order []string
	for _, group := range resp.Data {
		order = append(order, group.Source+"/"+group.Name)
		for _, rule := range group.Rules {
			got[group.Name] = append(got[group.Name], rule.Name)
		}
	}
	// Prometheus groups first, then Loki's. Billing's group has no rule of the service and is
	// dropped; of the shared group only the rule with an active instance of the service stays.
	if want := []string{"prometheus/api", "prometheus/shared", "loki/api-logs"}; !reflect.DeepEqual(order, want) {
		t.Errorf("groups = %v, want %v", order, want)
	}
	wantRules := map[string][]string{
		"api":      {"ApiErrors", "api:latency:p99"},
		"shared":   {"InstanceDown"},
		"api-logs": {"ApiPanics"},
	}
	if !reflect.DeepEqual(got, wantRules) {
		t.Errorf("rules = %v, want %v", got, wantRules)
	}

	group := resp.Data[0]
	if group.File != "/rules/api.yaml" || group.Interval != "1m" || group.EvaluationTime != "1.2ms" || group.LastEvaluation == nil {
		t.Errorf("group = %+v", group)
	}
	errorsRule := group.Rules[0]
	want := api.Rule{
		Type: "alerting", Name: "ApiErrors", Query: `sum(rate(errors{service="api"}[5m])) > 1`, For: "5m", KeepFiringFor: "2m",
		Labels: map[string]string{"service": "api", "severity": "page"}, Annotations: map[string]string{"summary": "errors, password=[REDACTED]", "api_token": "[REDACTED]"},
		Health: "ok", State: "inactive",
	}
	if !reflect.DeepEqual(errorsRule, want) {
		t.Errorf("alerting rule = %+v\nwant %+v", errorsRule, want)
	}
	recording := group.Rules[1]
	if recording.Type != "recording" || recording.State != "" || recording.For != "" || recording.Health != "err" || strings.Contains(recording.LastError, "secret") {
		t.Errorf("recording rule = %+v", recording)
	}
	// State and count cover the service's instances only: billing's two firing instances
	// neither count nor make the rule firing. A rule that came in through an instance reports
	// no health or last error, which are of the whole rule.
	if shared := resp.Data[1]; shared.LastEvaluation != nil || shared.Rules[0].State != "pending" || shared.Rules[0].ActiveAlerts != 1 ||
		shared.Rules[0].Health != "" || shared.Rules[0].LastError != "" {
		t.Errorf("shared group = %+v", shared)
	}
	if loki := resp.Data[2].Rules[0]; loki.State != "firing" || loki.ActiveAlerts != 1 || loki.For != "" {
		t.Errorf("loki rule = %+v", loki)
	}
	if len(resp.Meta.Sources) != 2 || resp.Meta.Sources[0].Kind != "prometheus" || resp.Meta.Sources[1].Kind != "loki" || resp.Meta.Truncated {
		t.Errorf("meta = %+v", resp.Meta)
	}
	for _, path := range []string{"data[].rules[].labels", "data[].rules[].annotations", "data[].rules[].query", "data[].rules[].lastError"} {
		if !strings.Contains(strings.Join(resp.Meta.Untrusted, " "), path) {
			t.Errorf("untrusted lacks %s: %v", path, resp.Meta.Untrusted)
		}
	}
}

func TestAlertsIncludeTheLokiRuler(t *testing.T) {
	s, identity, _ := newRulesService(t, `{ source: prom, selector: '{service="api"}', loki_source: loki }`)
	resp, err := s.Alerts(context.Background(), identity, "api", "production")
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Data) != 2 || resp.Data[0].Name != "ApiPanics" || resp.Data[1].Name != "InstanceDown" {
		t.Errorf("alerts = %+v", resp.Data)
	}

	// Without loki_source, only the Prometheus ruler is read.
	s, identity, _ = newRulesService(t, `{ source: prom, selector: '{service="api"}' }`)
	resp, err = s.Alerts(context.Background(), identity, "api", "production")
	if err != nil || len(resp.Data) != 1 || resp.Data[0].Name != "InstanceDown" || len(resp.Meta.Sources) != 1 {
		t.Errorf("alerts without the Loki ruler = %+v, %v", resp, err)
	}
	rules, err := s.Rules(context.Background(), identity, "api", "production")
	if err != nil || len(rules.Data) != 2 {
		t.Errorf("rules without the Loki ruler = %+v, %v", rules.Data, err)
	}
}

func TestRulesFailWhenARulerFails(t *testing.T) {
	s, identity, fake := newRulesService(t, `{ source: prom, selector: '{service="api"}', loki_source: loki }`)
	// A malformed rule of another service fails the request, but its names never reach the
	// error.
	fake.set("/prometheus/api/v1/rules", `{"status":"success","data":{"groups":[{"name":"billing-payments","rules":[
		{"type":"silence","name":"BillingCardDeclines","labels":{"service":"billing"}}]}]}}`)
	fake.set("/prometheus/api/v1/alerts", `{"status":"error","error":"ruler unavailable"}`)
	_, err := s.Rules(context.Background(), identity, "api", "production")
	if !isAPICode(err, api.CodeUpstreamError) || !strings.Contains(err.Error(), "unknown type") {
		t.Errorf("rules: %v", err)
	}
	if err != nil && (strings.Contains(err.Error(), "Billing") || strings.Contains(err.Error(), "billing")) {
		t.Errorf("error names another service's rule: %v", err)
	}
	if _, err := s.Alerts(context.Background(), identity, "api", "production"); !isAPICode(err, api.CodeUpstreamError) || !strings.Contains(err.Error(), "ruler unavailable") {
		t.Errorf("alerts: %v", err)
	}
}

func TestRulesAreTruncated(t *testing.T) {
	s, identity, fake := newRulesService(t, `{ source: prom, selector: '{service="api"}', loki_source: loki }`)
	rule := `{"type":"recording","name":"r","query":"up","labels":{"service":"api"},"health":"ok"}`
	group := `{"name":"g","rules":[` + strings.TrimSuffix(strings.Repeat(rule+",", 150), ",") + `]}`
	fake.set("/api/v1/rules", `{"status":"success","data":{"groups":[`+group+`,`+group+`]}}`)
	resp, err := s.Rules(context.Background(), identity, "api", "production")
	if err != nil {
		t.Fatal(err)
	}
	// 150 + 50 rules; the second group's rest and the Loki group are left out.
	if len(resp.Data) != 2 || len(resp.Data[0].Rules) != 150 || len(resp.Data[1].Rules) != 50 || !resp.Meta.Truncated {
		t.Errorf("%d groups, truncated %v", len(resp.Data), resp.Meta.Truncated)
	}

	// Rules also stop at 3/4 of max_response_bytes, 3000 bytes.
	identity.Limits.MaxResponseBytes = 4000
	resp, err = s.Rules(context.Background(), identity, "api", "production")
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(resp.Data)
	if len(resp.Data) != 1 || len(resp.Data[0].Rules) == 0 || len(resp.Data[0].Rules) >= 150 || len(encoded) > 4000 || !resp.Meta.Truncated {
		t.Errorf("%d groups, %d bytes, truncated %v", len(resp.Data), len(encoded), resp.Meta.Truncated)
	}
}
