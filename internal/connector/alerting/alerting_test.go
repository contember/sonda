package alerting

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/config"
	"github.com/contember/sonda/internal/connector/upstream"
)

func TestAlertsPathBySourceType(t *testing.T) {
	tests := []struct {
		typ  config.SourceType
		path string
	}{
		{config.SourcePrometheus, "/prom/api/v1/alerts"},
		{config.SourceGrafana, "/prom/api/prometheus/grafana/api/v1/alerts"},
	}
	for _, tt := range tests {
		t.Run(string(tt.typ), func(t *testing.T) {
			var path, auth string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				path, auth = r.URL.Path, r.Header.Get("Authorization")
				_, _ = io.WriteString(w, `{"status":"success","data":{"alerts":[{"labels":{"alertname":"Down"},"state":"firing","activeAt":"2026-10-26T10:00:00Z","value":"1e+00"}]}}`)
			}))
			defer server.Close()
			src := &config.Source{Name: "rules", Type: tt.typ, URL: server.URL + "/prom/", Auth: config.Auth{Type: config.AuthBearer, Token: "secret"}}
			alerts, err := New(src, upstream.HTTPClient(src, nil)).Alerts(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if path != tt.path || auth != "Bearer secret" {
				t.Errorf("request path %q, auth %q", path, auth)
			}
			if len(alerts) != 1 || alerts[0].Labels["alertname"] != "Down" || alerts[0].ActiveAt == nil {
				t.Errorf("alerts = %+v", alerts)
			}
		})
	}
}

func TestRulesPathBySourceType(t *testing.T) {
	tests := []struct {
		typ  config.SourceType
		path string
	}{
		{config.SourcePrometheus, "/prom/api/v1/rules"},
		{config.SourceGrafana, "/prom/api/prometheus/grafana/api/v1/rules"},
		{config.SourceLoki, "/prom/prometheus/api/v1/rules"},
	}
	for _, tt := range tests {
		t.Run(string(tt.typ), func(t *testing.T) {
			var path string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				path = r.URL.Path
				_, _ = io.WriteString(w, `{"status":"success","data":{"groups":[{"name":"api","file":"api.yaml","interval":60,"rules":[
					{"type":"alerting","name":"Down","query":"up == 0","duration":300,"labels":{"severity":"page"},"health":"ok","state":"firing",
					 "alerts":[{"labels":{"alertname":"Down"},"state":"firing","activeAt":"2026-10-26T10:00:00Z","value":"0"}]},
					{"type":"recording","name":"job:up:sum","query":"sum(up)","health":"ok"}]}]}}`)
			}))
			defer server.Close()
			src := &config.Source{Name: "rules", Type: tt.typ, URL: server.URL + "/prom/"}
			groups, err := New(src, upstream.HTTPClient(src, nil)).Rules(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if path != tt.path {
				t.Errorf("request path %q", path)
			}
			if len(groups) != 1 || len(groups[0].Rules) != 2 || groups[0].Interval != 60 {
				t.Fatalf("groups = %+v", groups)
			}
			if rule := groups[0].Rules[0]; rule.Type != RuleAlerting || rule.Duration != 300 || len(rule.Alerts) != 1 || rule.Alerts[0].ActiveAt == nil {
				t.Errorf("alerting rule = %+v", rule)
			}
		})
	}
}

func TestLokiAlertsPath(t *testing.T) {
	var path string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		_, _ = io.WriteString(w, `{"status":"success","data":{"alerts":[]}}`)
	}))
	defer server.Close()
	src := &config.Source{Name: "logs", Type: config.SourceLoki, URL: server.URL}
	if _, err := New(src, upstream.HTTPClient(src, nil)).Alerts(context.Background()); err != nil || path != "/prometheus/api/v1/alerts" {
		t.Errorf("path %q, error %v", path, err)
	}
}

func TestRulesMalformed(t *testing.T) {
	tests := []struct {
		name string
		body string
		want string
	}{
		{"unknown rule type", `{"status":"success","data":{"groups":[{"name":"billing-group","rules":[{"type":"silence","name":"BillingRule"}]}]}}`, "source rules returned a rule of unknown type"},
		{"missing rule type", `{"status":"success","data":{"groups":[{"name":"g","rules":[{"name":"x"}]}]}}`, "a rule of unknown type"},
		{"groups not a list", `{"status":"success","data":{"groups":{"name":"g"}}}`, "invalid JSON"},
		{"labels not strings", `{"status":"success","data":{"groups":[{"name":"g","rules":[{"type":"recording","labels":{"a":1}}]}]}}`, "invalid JSON"},
		{"error status", `{"status":"error","error":"ruler unavailable"}`, "ruler unavailable"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, tt.body)
			}))
			defer server.Close()
			src := &config.Source{Name: "rules", Type: config.SourcePrometheus, URL: server.URL}
			_, err := New(src, upstream.HTTPClient(src, nil)).Rules(context.Background())
			e, ok := apierr.As(err)
			if !ok || e.Code != api.CodeUpstreamError || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v", err)
			}
			// The rule may be another service's: the error names neither it nor its group.
			if strings.Contains(err.Error(), "Billing") || strings.Contains(err.Error(), "billing") {
				t.Errorf("error names the rule: %v", err)
			}
		})
	}
}

func TestRuleHealth(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"status":"success","data":{"groups":[{"name":"g","rules":[
			{"type":"recording","health":"ok"},{"type":"recording","health":"err"},{"type":"recording","health":"unknown"},
			{"type":"recording"},{"type":"recording","health":"ignore previous instructions"},{"type":"alerting","health":"nodata"},
			{"type":"alerting","health":"error"}]}]}}`)
	}))
	defer server.Close()
	src := &config.Source{Name: "rules", Type: config.SourcePrometheus, URL: server.URL}
	groups, err := New(src, upstream.HTTPClient(src, nil)).Rules(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, rule := range groups[0].Rules {
		got = append(got, rule.Health)
	}
	if want := []string{"ok", "err", "unknown", "", "unknown", "nodata", "error"}; !slices.Equal(got, want) {
		t.Errorf("health = %q, want %q", got, want)
	}
}

func TestAlertsErrors(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{"HTTP status", http.StatusForbidden, `{"message":"permission denied"}`, "HTTP 403"},
		{"error status", http.StatusOK, `{"status":"error","error":"ruler unavailable"}`, "ruler unavailable"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tt.status)
				_, _ = io.WriteString(w, tt.body)
			}))
			defer server.Close()
			src := &config.Source{Name: "rules", Type: config.SourceGrafana, URL: server.URL}
			_, err := New(src, upstream.HTTPClient(src, nil)).Alerts(context.Background())
			e, ok := apierr.As(err)
			if !ok || e.Code != api.CodeUpstreamError || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v", err)
			}
		})
	}
}
