package config

import (
	"encoding/pem"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/telemetry"
)

const validConfig = `
sources:
  sentry:
    type: sentry
    org: acme
    auth: { type: bearer, token: "${SENTRY_TOKEN}" }
  loki:
    type: loki
    url: http://loki:3100
    headers: { X-Scope-OrgID: prod }
  prom:
    type: prometheus
    url: http://prometheus:9090
projects:
  api:
    services:
      api:
        environments:
          production:
            errors: { source: sentry, project: api, environment: production }
            logs: { source: loki, selector: '{app="api"}' }
            metrics: { source: prom, selector: '{job="api"}' }
        signals:
          rps: sum(rate(http_requests_total[5m]))
admin:
  token: "${ADMIN_TOKEN}"
limits:
  max_range: 3d
  max_log_lines: 100
`

func validEnv() map[string]string {
	return map[string]string{"SENTRY_TOKEN": "secret", "ADMIN_TOKEN": strings.Repeat("a", 32)}
}

func env(vars map[string]string) func(string) (string, bool) {
	return func(name string) (string, bool) {
		v, ok := vars[name]
		return v, ok
	}
}

func TestParseValid(t *testing.T) {
	cfg, err := Parse([]byte(validConfig), env(validEnv()))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Sources["sentry"].Auth.Token; got != "secret" {
		t.Errorf("token = %q, want expanded env value", got)
	}
	if got := cfg.Sources["sentry"].URL; got != "https://sentry.io" {
		t.Errorf("sentry url default = %q", got)
	}
	if cfg.Admin == nil || cfg.Admin.Token != validEnv()["ADMIN_TOKEN"] {
		t.Errorf("admin = %+v", cfg.Admin)
	}
	if cfg.Limits.MaxRange != 3*24*time.Hour || cfg.Limits.MaxLogLines != 100 {
		t.Errorf("limits not applied: %+v", cfg.Limits)
	}
	if cfg.Limits.RequestsPerMinute != DefaultLimits.RequestsPerMinute || cfg.Limits.MaxMetricPoints != 60 {
		t.Errorf("default limits not inherited: %+v", cfg.Limits)
	}
	if got := len(cfg.Services["api"].Environments["production"].Logs.Selector.Matchers); got != 1 {
		t.Errorf("log matchers = %d", got)
	}
}

func TestParseMaxMetricPoints(t *testing.T) {
	tests := []struct {
		value string
		want  string
	}{
		{"11000", ""},
		{"0", "limits.max_metric_points must be positive"},
		{"11001", "limits.max_metric_points must be at most 11000"},
	}
	for _, tt := range tests {
		t.Run(tt.value, func(t *testing.T) {
			input := strings.Replace(validConfig, "max_log_lines: 100", "max_log_lines: 100\n  max_metric_points: "+tt.value, 1)
			cfg, err := Parse([]byte(input), env(validEnv()))
			if tt.want == "" {
				if err != nil || cfg.Limits.MaxMetricPoints != 11000 {
					t.Fatalf("limits = %+v, error = %v", cfg, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want containing %q", err, tt.want)
			}
		})
	}
}

func TestLogReadLimits(t *testing.T) {
	parse := func(binding, limits string) (*Config, error) {
		return Parse([]byte(`
sources:
  loki: { type: loki, url: "http://loki:3100" }
  cf: { type: cloudflare, account_id: acc, auth: { type: bearer, token: t } }
projects:
  p:
    services:
      s:
        environments:
          production:
            logs: { `+binding+` }
`+limits), env(nil))
	}
	const loki = `source: loki, selector: '{app="s"}'`
	const server = "limits: { log_max_range: 6h, log_heavy_range: 1h }"
	for _, tt := range []struct {
		name, binding, limits string
		want                  LogReadLimits
	}{
		{"default", loki, "", LogReadLimits{MaxRange: 3 * time.Hour, HeavyRange: 2 * time.Hour}},
		{"server", loki, server, LogReadLimits{MaxRange: 6 * time.Hour, HeavyRange: time.Hour}},
		{"binding", loki + ", max_range: 2d", server, LogReadLimits{MaxRange: 48 * time.Hour, HeavyRange: time.Hour}},
		{"binding both", loki + ", max_range: 2d, heavy_range: 1d", "", LogReadLimits{MaxRange: 48 * time.Hour, HeavyRange: 24 * time.Hour}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := parse(tt.binding, tt.limits)
			if err != nil {
				t.Fatal(err)
			}
			if got := cfg.Services["s"].Environments["production"].Logs.Read; got != tt.want {
				t.Errorf("limits = %+v, want %+v", got, tt.want)
			}
		})
	}
	cfg, err := parse(loki+", max_range: 2h, heavy_range: 2h", "")
	if err != nil || !strings.Contains(strings.Join(cfg.Warnings, "\n"), "logs.heavy_range is not below") {
		t.Errorf("heavy_range at max_range: no warning, error %v", err)
	}
	for _, tt := range []struct{ binding, limits, want string }{
		{loki + ", max_range: soon", "", "logs.max_range: invalid duration"},
		{loki + ", heavy_range: 0s", "", "logs.heavy_range: invalid duration"},
		{loki + ", max_range: 500ms", "", "must be at least 1s"},
		{loki, "limits: { log_max_range: 0s }", "limits.log_max_range: invalid duration"},
		{"source: cf, script: s, max_range: 1h", "", "logs.max_range is not allowed for cloudflare sources"},
	} {
		if _, err := parse(tt.binding, tt.limits); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s %s: error = %v, want containing %q", tt.binding, tt.limits, err, tt.want)
		}
	}
}

func TestSecretFromFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sentry_token")
	if err := os.WriteFile(path, []byte("from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	vars := validEnv()
	delete(vars, "SENTRY_TOKEN")
	vars["SENTRY_TOKEN_FILE"] = path
	cfg, err := Parse([]byte(validConfig), env(vars))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Sources["sentry"].Auth.Token; got != "from-file" {
		t.Errorf("token = %q", got)
	}

	vars["SENTRY_TOKEN_FILE"] = filepath.Join(t.TempDir(), "missing")
	if _, err := Parse([]byte(validConfig), env(vars)); err == nil || !strings.Contains(err.Error(), "read SENTRY_TOKEN_FILE") {
		t.Errorf("missing file: error = %v", err)
	}
}

func TestSecretFilePrecedence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sentry_token")
	if err := os.WriteFile(path, []byte("from-file\r\n\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		vars map[string]string
		want string
	}{
		{"value wins over file", map[string]string{"SENTRY_TOKEN": "from-env", "SENTRY_TOKEN_FILE": path}, "from-env"},
		{"empty value falls back to file", map[string]string{"SENTRY_TOKEN": "", "SENTRY_TOKEN_FILE": path}, "from-file"},
		{"file only", map[string]string{"SENTRY_TOKEN_FILE": path}, "from-file"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vars := validEnv()
			delete(vars, "SENTRY_TOKEN")
			for k, v := range tt.vars {
				vars[k] = v
			}
			cfg, err := Parse([]byte(validConfig), env(vars))
			if err != nil {
				t.Fatal(err)
			}
			if got := cfg.Sources["sentry"].Auth.Token; got != tt.want {
				t.Errorf("token = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestGrafanaURLRefusesCredentials(t *testing.T) {
	input := validConfig + "grafana:\n  url: https://admin:grafpw@grafana.example.com\n"
	_, err := Parse([]byte(input), env(validEnv()))
	if err == nil || !strings.Contains(err.Error(), "grafana.url must be scheme://host[:port][/path] without credentials or a query") || strings.Contains(err.Error(), "grafpw") {
		t.Errorf("error = %v", err)
	}
}

func TestGrafanaURLRefusesQuery(t *testing.T) {
	input := validConfig + "grafana:\n  url: https://grafana.example.com/?auth_token=abc\n"
	_, err := Parse([]byte(input), env(validEnv()))
	if err == nil || !strings.Contains(err.Error(), "grafana.url must be") || strings.Contains(err.Error(), "abc") {
		t.Errorf("error = %v", err)
	}
}

func TestPartlyLiteralCredentialsWarn(t *testing.T) {
	vars := validEnv()
	vars["T"], vars["P"] = "t", "p"
	warnings := func(t *testing.T, input string) string {
		t.Helper()
		cfg, err := Parse([]byte(input), env(vars))
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(cfg.Warnings, "\n")
	}
	tokens := map[string]string{
		`token: "${SENTRY_TOKEN}"`: "",
		`token: "lit${T}"`:         "sources.sentry.auth.token is partly written",
		`token: "${T} extra"`:      "sources.sentry.auth.token is partly written",
		`token: "Bearer ${T}"`:     "sources.sentry.auth.token starts with an authorization scheme",
	}
	for replacement, want := range tokens {
		got := warnings(t, strings.Replace(validConfig, `token: "${SENTRY_TOKEN}"`, replacement, 1))
		if want == "" && got != "" || want != "" && !strings.Contains(got, want) {
			t.Errorf("%s: warnings %q, want %q", replacement, got, want)
		}
	}
	// The scheme hint is only for auth.token; elsewhere a prefix is just partly literal.
	got := warnings(t, strings.Replace(validConfig, `token: "${ADMIN_TOKEN}"`, `token: "Bearer ${ADMIN_TOKEN}"`, 1))
	if !strings.Contains(got, "admin.token is partly written") || strings.Contains(got, "authorization scheme") {
		t.Errorf("admin.token: warnings %q", got)
	}
	basic := strings.Replace(validConfig, "    url: http://prometheus:9090", "    url: http://prometheus:9090\n    auth: { type: basic, username: \"123\", password: \"Basic ${P}\" }", 1)
	got = warnings(t, basic)
	if !strings.Contains(got, "sources.prom.auth.password is partly written") || strings.Contains(got, "authorization scheme") {
		t.Errorf("auth.password: warnings %q", got)
	}
	// Header values may wrap a reference in any form; only a value without one warns.
	headers := map[string]bool{
		`Cookie: "session=${T}"`:                  false,
		`Authorization: "Token token=${T}"`:       false,
		`X-Sentry-Auth: "Sentry sentry_key=${T}"`: false,
		`X-Api-Key: "${T}:${P}"`:                  false,
		`Authorization: "Bearer written"`:         true,
	}
	for header, warn := range headers {
		got := warnings(t, strings.Replace(validConfig, "X-Scope-OrgID: prod", "X-Scope-OrgID: prod, "+header, 1))
		if warn && !strings.Contains(got, "is written in the config file") || !warn && got != "" {
			t.Errorf("%s: warnings %q, want warning %v", header, got, warn)
		}
	}
	got = warnings(t, strings.Replace(validConfig, "url: http://loki:3100", `url: "http://u:pw${P}@loki:3100"`, 1))
	if !strings.Contains(got, "sources.loki.url contains a password") {
		t.Errorf("partly literal URL password did not warn: %q", got)
	}
	databases := map[string]bool{
		"postgres://sonda:pw@db/sonda":           true,
		"postgres://sonda@db/sonda?password=pw":  true,
		"postgresql://sonda:pw@db/sonda":         true,
		"postgres://sonda@db/sonda":              false,
		"postgres://sonda:@db/sonda":             false,
		"/var/lib/sonda.db":                      false,
		"file:sonda.db?cache=shared&password=no": false,
	}
	for database, warn := range databases {
		got := warnings(t, "server:\n  database: \""+database+"\"\n"+validConfig)
		if strings.Contains(got, "server.database contains a password") != warn || strings.Contains(got, "pw") {
			t.Errorf("%s: warnings %q, want warning %v", database, got, warn)
		}
	}
}

func TestRepositoryRefusesCredentials(t *testing.T) {
	for repository, refused := range map[string]bool{
		"https://bob:ghp_secret@github.com/acme/api":    true,
		"https://ghp_secret@github.com/acme/api":        true,
		"https://bob:ghp_secret@github.com:acme/api":    true,
		"https://github.com/acme/api?token=ghp_secret":  true,
		"ssh://git:ghp_secret@github.com/acme/api.git":  true,
		"https://bob:pa/ghp_secret@github.com/acme/api": true,
		"bob:ghp_secret@github.com/acme/api":            true,
		"github.com/acme/api?token=ghp_secret":          true,
		"git+https://ghp_secret@github.com/acme/api":    true,
		"https://github.com/acme/api#ghp_secret":        true,
		"ssh://git@github.com/acme/api.git":             false,
		"https://github.com/acme/api":                   false,
		"github.com/acme/api":                           false,
		"git@github.com:acme/api.git":                   false,
	} {
		input := strings.Replace(validConfig, "      api:\n", "      api:\n        repository: \""+repository+"\"\n", 1)
		_, err := Parse([]byte(input), env(validEnv()))
		if refused {
			if err == nil || !strings.Contains(err.Error(), "services.api.repository must not contain") || strings.Contains(err.Error(), "ghp_secret") {
				t.Errorf("%s: error = %v", repository, err)
			}
		} else if err != nil {
			t.Errorf("%s: %v", repository, err)
		}
	}
}

func TestSensitiveHeader(t *testing.T) {
	for name, want := range map[string]bool{
		"Authorization": true, "Proxy-Authorization": true, "Cookie": true, "X-Api-Key": true,
		"X-Auth-Token": true, "X-Sentry-Auth": true, "X-Scope-OrgID": false, "Monkey": false, "Accept": false,
	} {
		if got := sensitiveHeader(name); got != want {
			t.Errorf("sensitiveHeader(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestURLChecks(t *testing.T) {
	input := strings.Replace(validConfig, "url: http://loki:3100", "url: http://user:pw@loki:3100", 1)
	cfg, err := Parse([]byte(input), env(validEnv()))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(cfg.Warnings, "\n"); !strings.Contains(got, "sources.loki.url contains a password") || strings.Contains(got, "pw") {
		t.Errorf("warnings = %q", got)
	}
	for _, bad := range []string{"http://user:12#34@loki:3100", "http://user:123/abc@loki:3100", "http://user:123?x=1@loki:3100", "http://u:a@bb/c@loki:3100", "http://u:a@bb?c@loki:3100", "http://u:ab/cd@loki:3100"} {
		input = strings.Replace(validConfig, "url: http://loki:3100", `url: "`+bad+`"`, 1)
		_, err = Parse([]byte(input), env(validEnv()))
		if err == nil || !strings.Contains(err.Error(), "sources.loki.url: invalid URL") || !strings.Contains(err.Error(), "percent-encode") ||
			strings.Contains(err.Error(), "123") || strings.Contains(err.Error(), "12#") || strings.Contains(err.Error(), "bb") || strings.Contains(err.Error(), "ab/") {
			t.Errorf("%s: error = %v", bad, err)
		}
	}
	// A literal password next to a host from the environment still warns; a referenced one does not.
	vars := validEnv()
	vars["LOKI_HOST"], vars["LOKI_PASS"] = "loki:3100", "pw"
	for url, warn := range map[string]bool{"https://user:hunter2@${LOKI_HOST}": true, "https://user:${LOKI_PASS}@${LOKI_HOST}": false} {
		input = strings.Replace(validConfig, "url: http://loki:3100", `url: "`+url+`"`, 1)
		cfg, err := Parse([]byte(input), env(vars))
		if err != nil {
			t.Fatalf("%s: %v", url, err)
		}
		if got := strings.Contains(strings.Join(cfg.Warnings, "\n"), "sources.loki.url contains a password"); got != warn {
			t.Errorf("%s: warned = %v, want %v", url, got, warn)
		}
	}
}

func TestWarnsAboutCredentialsInFile(t *testing.T) {
	cfg, err := Parse([]byte(validConfig), env(validEnv()))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Warnings) != 0 {
		t.Errorf("warnings for referenced credentials: %v", cfg.Warnings)
	}
	input := strings.Replace(validConfig, `token: "${SENTRY_TOKEN}"`, `token: written-here`, 1)
	input = strings.Replace(input, `X-Scope-OrgID: prod`, `X-Scope-OrgID: prod, X-Api-Key: written-too`, 1)
	cfg, err = Parse([]byte(input), env(validEnv()))
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(cfg.Warnings, "\n")
	for _, want := range []string{"sources.sentry.auth.token is written in the config file", "sources.loki.headers.X-Api-Key is written in the config file"} {
		if !strings.Contains(got, want) {
			t.Errorf("warnings lack %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "X-Scope-OrgID") || strings.Contains(got, "written-here") {
		t.Errorf("unexpected warning content:\n%s", got)
	}
}

func TestRequestWebhook(t *testing.T) {
	parse := func(webhook, oauth string) (*Config, error) {
		input := strings.Replace(validConfig, `  token: "${ADMIN_TOKEN}"`, "  token: \"${ADMIN_TOKEN}\"\n  request_webhook: \""+webhook+"\"\n"+oauth, 1)
		return Parse([]byte(input), env(validEnv()))
	}
	oauth := "  oauth: { issuer: \"https://iam.example.com\", url: \"https://sonda.example.com\" }"
	if cfg, err := parse("https://hooks.example.com/hook-secret", oauth); err != nil || cfg.Admin.RequestWebhook != "https://hooks.example.com/hook-secret" {
		t.Errorf("valid: %v", err)
	}
	for name, args := range map[string][2]string{
		"without oauth": {"https://hooks.example.com/hook-secret", ""},
		"plain http":    {"http://hooks.example.com/hook-secret", oauth},
		"not a URL":     {"hook-secret", oauth},
	} {
		if _, err := parse(args[0], args[1]); err == nil || strings.Contains(err.Error(), "hook-secret") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestParseAdminOAuth(t *testing.T) {
	oauthOnly := strings.Replace(validConfig, `  token: "${ADMIN_TOKEN}"`, "  oauth:\n    issuer: https://iam.example.com/\n    url: https://sonda.example.com", 1)
	cfg, err := Parse([]byte(oauthOnly), env(validEnv()))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Admin.Token != "" || *cfg.Admin.OAuth != (AdminOAuth{Issuer: "https://iam.example.com", URL: "https://sonda.example.com"}) {
		t.Errorf("admin = %+v, oauth %+v", cfg.Admin, cfg.Admin.OAuth)
	}

	both := strings.Replace(validConfig, `  token: "${ADMIN_TOKEN}"`, "  token: \"${ADMIN_TOKEN}\"\n  oauth: { issuer: \"http://localhost:8787\", url: \"http://127.0.0.1:8080\" }", 1)
	if cfg, err := Parse([]byte(both), env(validEnv())); err != nil || cfg.Admin.Token == "" || cfg.Admin.OAuth == nil {
		t.Errorf("token and loopback oauth: %v", err)
	}

	for name, oauth := range map[string]string{
		"plain http":     "{ issuer: \"http://iam.example.com\", url: \"https://sonda.example.com\" }",
		"no url":         "{ issuer: \"https://iam.example.com\" }",
		"query":          "{ issuer: \"https://iam.example.com?tenant=a\", url: \"https://sonda.example.com\" }",
		"credentials":    "{ issuer: \"https://iam.example.com\", url: \"https://user:pw@sonda.example.com\" }",
		"url with path":  "{ issuer: \"https://iam.example.com\", url: \"https://example.com/sonda\" }",
		"no token, none": "",
	} {
		t.Run(name, func(t *testing.T) {
			input := strings.Replace(validConfig, `  token: "${ADMIN_TOKEN}"`, "  oauth: "+oauth, 1)
			if oauth == "" {
				input = strings.Replace(validConfig, `  token: "${ADMIN_TOKEN}"`, "  token: \"\"", 1)
			}
			if _, err := Parse([]byte(input), env(validEnv())); err == nil {
				t.Error("accepted")
			}
		})
	}
}

func TestParseErrors(t *testing.T) {
	tests := []struct {
		name    string
		replace [2]string
		want    string
	}{
		{"missing env var", [2]string{"", ""}, "SENTRY_TOKEN is not set"},
		{"unknown source", [2]string{"source: loki,", "source: nope,"}, `unknown source "nope"`},
		{"wrong source type", [2]string{"source: loki,", "source: prom,"}, "expected loki"},
		{"selector matching everything", [2]string{`{job="api"}`, `{job!=""}`}, "rejects the empty value"},
		{"invalid selector", [2]string{`{app="api"}`, `{app=}`}, "selector"},
		{"metric name matcher", [2]string{`{job="api"}`, `{job="api", __name__!~"go_.+"}`}, "metrics.selector: must not match the metric name"},
		{"metric name before braces", [2]string{`{job="api"}`, `up{job="api"}`}, "metrics.selector: must not match the metric name"},
		{"invalid signal", [2]string{"sum(rate(http_requests_total[5m]))", "sum(("}, "invalid PromQL"},
		{"short admin token", [2]string{`"${ADMIN_TOKEN}"`, "too-short"}, "at least 32 characters"},
		{"unknown field", [2]string{"max_range: 3d", "max_rang: 3d"}, "field max_rang not found"},
		{"bad duration", [2]string{"max_range: 3d", "max_range: soon"}, "invalid duration"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vars := validEnv()
			input := validConfig
			if tt.replace[0] == "" {
				vars = nil
			} else {
				input = strings.Replace(input, tt.replace[0], tt.replace[1], 1)
			}
			_, err := Parse([]byte(input), env(vars))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want containing %q", err, tt.want)
			}
		})
	}
}

const backendsConfig = `
sources:
  cf:
    type: cloudflare
    account_id: "${CF_ACCOUNT_ID}"
    auth: { type: bearer, token: "${CF_TOKEN}" }
  aws:
    type: aws
    region: eu-west-1
    role_arn: "${ROLE_ARN}"
    external_id: sonda
    max_scan_bytes: 2GB
  tempo:
    type: tempo
    url: http://tempo:3200
projects:
  worker:
    services:
      worker:
        environments:
          production:
            logs: { source: cf, script: edge-worker }
            metrics:
              source: cf
              script: edge-worker
              d1_databases: { main: 6f1c2b9e-3d4a-4e5f-8a7b-0c1d2e3f4a5b }
              queues: { jobs: 0123456789abcdef0123456789abcdef }
            traces: { source: cf, script: edge-worker }
        signals:
          requests: { metric: requests, by: [status] }
          rows: { metric: d1_rows_read }
  db:
    services:
      db:
        environments:
          production:
            logs: { source: aws, log_groups: [/aws/rds/cluster/engine/postgresql] }
            metrics: { source: aws, namespace: AWS/RDS, dimensions: { DBClusterIdentifier: engine } }
            traces: { source: tempo, service: engine-api }
        signals:
          cpu: { metric: CPUUtilization, stat: p99 }
`

func backendsEnv() map[string]string {
	return map[string]string{"CF_ACCOUNT_ID": "acc", "CF_TOKEN": "cf-secret", "ROLE_ARN": "arn:aws:iam::1:role/sonda"}
}

func TestParseALBLogsBinding(t *testing.T) {
	text := strings.Replace(backendsConfig, "logs: { source: aws, log_groups: [/aws/rds/cluster/engine/postgresql] }",
		"logs: { source: aws, bucket: logs, prefix: lb/alb, load_balancer: arn:aws:elasticloadbalancing:eu-west-1:123456789012:loadbalancer/app/web/50dc6c495c0c9188 }", 1)
	cfg, err := Parse([]byte(text), env(backendsEnv()))
	if err != nil {
		t.Fatal(err)
	}
	logs := cfg.Services["db"].Environments["production"].Logs
	want := ALBLogs{Bucket: "logs", Prefix: "lb/alb", LoadBalancer: "arn:aws:elasticloadbalancing:eu-west-1:123456789012:loadbalancer/app/web/50dc6c495c0c9188", Account: "123456789012", Region: "eu-west-1", FileID: "app.web.50dc6c495c0c9188"}
	if logs.ALB == nil || *logs.ALB != want || logs.LogGroups != nil || logs.Dialect() != api.DialectALBAccessLog {
		t.Errorf("alb logs = %+v, dialect %s", logs.ALB, logs.Dialect())
	}
}

func TestParseAggregateFields(t *testing.T) {
	text := strings.Replace(backendsConfig, "log_groups: [/aws/rds/cluster/engine/postgresql] }",
		"log_groups: [/aws/rds/cluster/engine/postgresql], aggregate_fields: [action, '@requestId', labels.*.name] }", 1)
	cfg, err := Parse([]byte(text), env(backendsEnv()))
	if err != nil {
		t.Fatal(err)
	}
	logs := cfg.Services["db"].Environments["production"].Logs
	if !slices.Equal(logs.AggregateFields, []string{"action", "@requestId", "labels.*.name"}) || logs.Dialect() != api.DialectLogsInsights {
		t.Errorf("aggregate fields = %q, dialect %s", logs.AggregateFields, logs.Dialect())
	}
	cfg, err = Parse([]byte(backendsConfig), env(backendsEnv()))
	if err != nil {
		t.Fatal(err)
	}
	if fields := cfg.Services["db"].Environments["production"].Logs.AggregateFields; fields != nil {
		t.Errorf("aggregate fields without the setting = %q", fields)
	}
}

func TestParseCustomNamespaceWithoutDimensions(t *testing.T) {
	text := strings.Replace(backendsConfig, "namespace: AWS/RDS, dimensions: { DBClusterIdentifier: engine }", "namespace: shop/prod", 1)
	cfg, err := Parse([]byte(text), env(backendsEnv()))
	if err != nil {
		t.Fatal(err)
	}
	metrics := cfg.Services["db"].Environments["production"].Metrics
	if metrics.Namespace != "shop/prod" || metrics.Dimensions == nil || len(metrics.Dimensions) != 0 {
		t.Errorf("metrics = %+v", metrics)
	}
}

func TestParseBackends(t *testing.T) {
	cfg, err := Parse([]byte(backendsConfig), env(backendsEnv()))
	if err != nil {
		t.Fatal(err)
	}
	cf := cfg.Sources["cf"]
	if cf.URL != "https://api.cloudflare.com/client/v4" || cf.CloudflareAccountID != "acc" || cf.Auth.Token != "cf-secret" {
		t.Errorf("cloudflare source = %+v", cf)
	}
	aws := cfg.Sources["aws"].AWS
	if aws == nil || aws.Region != "eu-west-1" || aws.RoleARN != "arn:aws:iam::1:role/sonda" || aws.ExternalID != "sonda" || aws.MaxScanBytes != 2_000_000_000 {
		t.Errorf("aws source = %+v", aws)
	}

	worker := cfg.Services["worker"].Environments["production"]
	if got := worker.Capabilities(); len(got) != 3 || got[2] != api.CapabilityTraces {
		t.Errorf("capabilities = %v", got)
	}
	if worker.Logs.Script != "edge-worker" || worker.Logs.Dialect() != api.DialectCloudflareQuery {
		t.Errorf("cloudflare logs = %+v", worker.Logs)
	}
	if worker.Metrics.Dialect() != api.DialectCloudflareMetric || worker.Traces.Dialect() != api.DialectCloudflareQuery {
		t.Errorf("cloudflare dialects = %s, %s", worker.Metrics.Dialect(), worker.Traces.Dialect())
	}
	resources := worker.Metrics.CloudflareResources
	if len(resources) != 2 || resources[telemetry.CloudflareD1Databases]["main"] != "6f1c2b9e-3d4a-4e5f-8a7b-0c1d2e3f4a5b" ||
		resources[telemetry.CloudflareQueues]["jobs"] != "0123456789abcdef0123456789abcdef" {
		t.Errorf("cloudflare resources = %v", resources)
	}
	want := Signal{Dialect: api.DialectCloudflareMetric, Query: `{"metric":"requests","by":["status"]}`}
	if got := cfg.Services["worker"].Signals["requests"]; got != want {
		t.Errorf("cloudflare signal = %+v", got)
	}

	db := cfg.Services["db"].Environments["production"]
	if len(db.Logs.LogGroups) != 1 || db.Logs.Dialect() != api.DialectLogsInsights {
		t.Errorf("aws logs = %+v", db.Logs)
	}
	if db.Metrics.Namespace != "AWS/RDS" || !slices.Equal(db.Metrics.Dimensions["DBClusterIdentifier"], []string{"engine"}) || db.Metrics.Dialect() != api.DialectCloudWatchMetric {
		t.Errorf("aws metrics = %+v", db.Metrics)
	}
	listed, err := Parse([]byte(strings.Replace(backendsConfig, "{ DBClusterIdentifier: engine }", "{ DBInstanceIdentifier: [engine-1, engine-2] }", 1)), env(backendsEnv()))
	if err != nil {
		t.Fatal(err)
	}
	if got := listed.Services["db"].Environments["production"].Metrics.Dimensions; !slices.Equal(got["DBInstanceIdentifier"], []string{"engine-1", "engine-2"}) {
		t.Errorf("listed dimensions = %v", got)
	}
	if db.Traces.ServiceName != "engine-api" || db.Traces.Dialect() != api.DialectTraceQL {
		t.Errorf("tempo traces = %+v", db.Traces)
	}
	want = Signal{Dialect: api.DialectCloudWatchMetric, Query: `{"metric":"CPUUtilization","stat":"p99"}`}
	if got := cfg.Services["db"].Signals["cpu"]; got != want {
		t.Errorf("cloudwatch signal = %+v", got)
	}

	cfg, err = Parse([]byte(strings.Replace(backendsConfig, "    max_scan_bytes: 2GB\n", "", 1)), env(backendsEnv()))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Sources["aws"].AWS.MaxScanBytes; got != 10_000_000_000 {
		t.Errorf("default max_scan_bytes = %d", got)
	}
}

func TestParseBackendErrors(t *testing.T) {
	manyGroups := make([]string, 51)
	for i := range manyGroups {
		manyGroups[i] = fmt.Sprintf("/g/%d", i)
	}
	tests := []struct {
		name    string
		replace [2]string
		want    string
	}{
		{"unknown source type", [2]string{"type: tempo", "type: jaeger"}, "type must be sentry, loki, prometheus, tempo, cloudflare, aws, kubernetes, grafana, vercel, betterstack, contember or fly"},

		{"cloudflare without account", [2]string{`    account_id: "${CF_ACCOUNT_ID}"` + "\n", ""}, "sources.cf.account_id is required"},
		{"cloudflare basic auth", [2]string{`{ type: bearer, token: "${CF_TOKEN}" }`, "{ type: basic, username: u, password: p }"}, "sources.cf.auth must be bearer"},
		{"cloudflare without auth", [2]string{`    auth: { type: bearer, token: "${CF_TOKEN}" }` + "\n", ""}, "sources.cf.auth must be bearer"},
		{"cloudflare with region", [2]string{"type: cloudflare\n", "type: cloudflare\n    region: eu-west-1\n"}, "sources.cf.region is allowed only for aws sources"},

		{"aws without region", [2]string{"    region: eu-west-1\n", ""}, "sources.aws.region is required"},
		{"aws with url", [2]string{"type: aws\n", "type: aws\n    url: http://aws\n"}, "sources.aws.url is not allowed"},
		{"aws with auth", [2]string{"type: aws\n", "type: aws\n    auth: { type: bearer, token: t }\n"}, "sources.aws.auth is not allowed"},
		{"aws with headers", [2]string{"type: aws\n", "type: aws\n    headers: { X-A: b }\n"}, "sources.aws.headers is not allowed"},
		{"aws with org", [2]string{"type: aws\n", "type: aws\n    org: acme\n"}, "sources.aws.org is allowed only for sentry sources"},
		{"aws with account", [2]string{"type: aws\n", "type: aws\n    account_id: acc\n"}, "sources.aws.account_id is allowed only for cloudflare sources"},
		{"external id without role", [2]string{`    role_arn: "${ROLE_ARN}"` + "\n", ""}, "external_id is allowed only with role_arn"},
		{"invalid scan size", [2]string{"max_scan_bytes: 2GB", "max_scan_bytes: lots"}, "invalid size"},

		{"tempo without url", [2]string{"    url: http://tempo:3200\n", ""}, "sources.tempo.url: invalid URL"},
		{"tempo with role", [2]string{"type: tempo\n", "type: tempo\n    role_arn: arn\n"}, "sources.tempo.role_arn is allowed only for aws sources"},

		{"cloudflare logs without script", [2]string{"logs: { source: cf, script: edge-worker }", "logs: { source: cf }"}, "logs.script is required"},
		{"cloudflare logs with selector", [2]string{"logs: { source: cf, script: edge-worker }", `logs: { source: cf, script: w, selector: '{app="w"}' }`}, "logs.selector is not allowed for cloudflare sources"},
		{"logs on tempo", [2]string{"logs: { source: cf,", "logs: { source: tempo,"}, `source "tempo" has type tempo, expected loki, cloudflare, aws or vercel`},
		{"null aggregate fields", [2]string{"logs: { source: aws, log_groups: [/aws/rds/cluster/engine/postgresql] }", "logs: { source: aws, log_groups: [/aws/rds/cluster/engine/postgresql], aggregate_fields: null }"}, "logs.aggregate_fields must be a list of 1 to 100 field names"},
		{"tilde aggregate fields", [2]string{"logs: { source: aws, log_groups: [/aws/rds/cluster/engine/postgresql] }", "logs: { source: aws, log_groups: [/aws/rds/cluster/engine/postgresql], aggregate_fields: ~ }"}, "logs.aggregate_fields must be a list of 1 to 100 field names"},
		{"blank aggregate fields", [2]string{"logs: { source: aws, log_groups: [/aws/rds/cluster/engine/postgresql] }", "logs: { source: aws, log_groups: [/aws/rds/cluster/engine/postgresql], aggregate_fields:  }"}, "logs.aggregate_fields must be a list of 1 to 100 field names"},
		{"scalar aggregate fields", [2]string{"logs: { source: aws, log_groups: [/aws/rds/cluster/engine/postgresql] }", "logs: { source: aws, log_groups: [/aws/rds/cluster/engine/postgresql], aggregate_fields: action }"}, "logs.aggregate_fields must be a list of 1 to 100 field names"},
		{"mapping aggregate fields", [2]string{"logs: { source: aws, log_groups: [/aws/rds/cluster/engine/postgresql] }", "logs: { source: aws, log_groups: [/aws/rds/cluster/engine/postgresql], aggregate_fields: { a: b } }"}, "logs.aggregate_fields must be a list of 1 to 100 field names"},
		{"empty aggregate fields", [2]string{"logs: { source: aws, log_groups: [/aws/rds/cluster/engine/postgresql] }", "logs: { source: aws, log_groups: [/aws/rds/cluster/engine/postgresql], aggregate_fields: [] }"}, "logs.aggregate_fields must have 1 to 100 entries"},
		{"aggregate field message", [2]string{"logs: { source: aws, log_groups: [/aws/rds/cluster/engine/postgresql] }", "logs: { source: aws, log_groups: [/aws/rds/cluster/engine/postgresql], aggregate_fields: [action, '@message'] }"}, `logs.aggregate_fields: "@message" holds the raw event`},
		{"aggregate field log stream", [2]string{"logs: { source: aws, log_groups: [/aws/rds/cluster/engine/postgresql] }", "logs: { source: aws, log_groups: [/aws/rds/cluster/engine/postgresql], aggregate_fields: ['@logStream'] }"}, `"@logStream" holds the raw event`},
		{"aggregate field log", [2]string{"logs: { source: aws, log_groups: [/aws/rds/cluster/engine/postgresql] }", "logs: { source: aws, log_groups: [/aws/rds/cluster/engine/postgresql], aggregate_fields: ['@log'] }"}, `"@log" holds the raw event`},
		{"aggregate field ptr", [2]string{"logs: { source: aws, log_groups: [/aws/rds/cluster/engine/postgresql] }", "logs: { source: aws, log_groups: [/aws/rds/cluster/engine/postgresql], aggregate_fields: ['@PTR'] }"}, `"@PTR" holds the raw event`},
		{"aggregate field keyword", [2]string{"logs: { source: aws, log_groups: [/aws/rds/cluster/engine/postgresql] }", "logs: { source: aws, log_groups: [/aws/rds/cluster/engine/postgresql], aggregate_fields: [action, BY] }"}, `"BY" is a Logs Insights keyword`},
		{"aggregate field expression", [2]string{"logs: { source: aws, log_groups: [/aws/rds/cluster/engine/postgresql] }", "logs: { source: aws, log_groups: [/aws/rds/cluster/engine/postgresql], aggregate_fields: ['count(*)'] }"}, `"count(*)" must be a field name`},
		{"aggregate field quoted", [2]string{"logs: { source: aws, log_groups: [/aws/rds/cluster/engine/postgresql] }", "logs: { source: aws, log_groups: [/aws/rds/cluster/engine/postgresql], aggregate_fields: ['`a b`'] }"}, "must be a field name"},
		{"aggregate field leading wildcard", [2]string{"logs: { source: aws, log_groups: [/aws/rds/cluster/engine/postgresql] }", "logs: { source: aws, log_groups: [/aws/rds/cluster/engine/postgresql], aggregate_fields: ['*.name'] }"}, "must be a field name"},
		{"aggregate field empty segment", [2]string{"logs: { source: aws, log_groups: [/aws/rds/cluster/engine/postgresql] }", "logs: { source: aws, log_groups: [/aws/rds/cluster/engine/postgresql], aggregate_fields: ['labels..name'] }"}, "must be a field name"},
		{"aggregate field partial wildcard", [2]string{"logs: { source: aws, log_groups: [/aws/rds/cluster/engine/postgresql] }", "logs: { source: aws, log_groups: [/aws/rds/cluster/engine/postgresql], aggregate_fields: ['labels.1*.name'] }"}, "must be a field name"},
		{"duplicate aggregate field", [2]string{"logs: { source: aws, log_groups: [/aws/rds/cluster/engine/postgresql] }", "logs: { source: aws, log_groups: [/aws/rds/cluster/engine/postgresql], aggregate_fields: [action, action] }"}, `duplicate field "action"`},
		{"aggregate fields on alb logs", [2]string{"logs: { source: aws, log_groups: [/aws/rds/cluster/engine/postgresql] }", "logs: { source: aws, bucket: logs, load_balancer: arn:aws:elasticloadbalancing:eu-west-1:123456789012:loadbalancer/app/web/50dc6c495c0c9188, aggregate_fields: [action] }"}, "logs.aggregate_fields is not allowed for aws sources"},
		{"aggregate fields on cloudflare logs", [2]string{"logs: { source: cf, script: edge-worker }", "logs: { source: cf, script: edge-worker, aggregate_fields: [action] }"}, "logs.aggregate_fields is not allowed for cloudflare sources"},
		{"no log groups", [2]string{"[/aws/rds/cluster/engine/postgresql]", "[]"}, "log_groups must have 1 to 50 entries"},
		{"too many log groups", [2]string{"[/aws/rds/cluster/engine/postgresql]", "[" + strings.Join(manyGroups, ", ") + "]"}, "log_groups must have 1 to 50 entries"},
		{"log group pattern", [2]string{"[/aws/rds/cluster/engine/postgresql]", "[/aws/rds/*]"}, "must be an exact name"},
		{"empty log group", [2]string{"[/aws/rds/cluster/engine/postgresql]", `[""]`}, "empty log group name"},
		{"duplicate log group", [2]string{"[/aws/rds/cluster/engine/postgresql]", "[/a, /a]"}, `duplicate log group "/a"`},
		{"alb logs with log groups", [2]string{"logs: { source: aws, log_groups: [/aws/rds/cluster/engine/postgresql] }", "logs: { source: aws, log_groups: [/a], bucket: logs, load_balancer: arn:aws:elasticloadbalancing:eu-west-1:123456789012:loadbalancer/app/web/50dc6c495c0c9188 }"}, "logs.log_groups is not allowed for aws sources"},
		{"alb logs without load balancer", [2]string{"logs: { source: aws, log_groups: [/aws/rds/cluster/engine/postgresql] }", "logs: { source: aws, bucket: logs }"}, "must be the ARN of an Application Load Balancer"},
		{"alb logs with a network load balancer", [2]string{"logs: { source: aws, log_groups: [/aws/rds/cluster/engine/postgresql] }", "logs: { source: aws, bucket: logs, load_balancer: arn:aws:elasticloadbalancing:eu-west-1:123456789012:loadbalancer/net/web/50dc6c495c0c9188 }"}, "must be the ARN of an Application Load Balancer"},
		{"alb logs in another region", [2]string{"logs: { source: aws, log_groups: [/aws/rds/cluster/engine/postgresql] }", "logs: { source: aws, bucket: logs, load_balancer: arn:aws:elasticloadbalancing:eu-central-1:123456789012:loadbalancer/app/web/50dc6c495c0c9188 }"}, "is not in the region of source aws (eu-west-1)"},
		{"alb logs without bucket", [2]string{"logs: { source: aws, log_groups: [/aws/rds/cluster/engine/postgresql] }", "logs: { source: aws, load_balancer: arn:aws:elasticloadbalancing:eu-west-1:123456789012:loadbalancer/app/web/50dc6c495c0c9188 }"}, `logs.bucket: "" must be an S3 bucket name`},
		{"alb logs prefix with slash", [2]string{"logs: { source: aws, log_groups: [/aws/rds/cluster/engine/postgresql] }", "logs: { source: aws, bucket: logs, prefix: alb/, load_balancer: arn:aws:elasticloadbalancing:eu-west-1:123456789012:loadbalancer/app/web/50dc6c495c0c9188 }"}, "must be a key prefix without a slash at either end"},
		{"aws logs with namespace", [2]string{"logs: { source: aws,", "logs: { source: aws, namespace: AWS/RDS,"}, "logs.namespace is not allowed for aws sources"},

		{"aws metrics without namespace", [2]string{"namespace: AWS/RDS, ", ""}, "metrics.namespace is required"},
		{"aws metrics without dimensions", [2]string{", dimensions: { DBClusterIdentifier: engine }", ""}, "metrics.dimensions are required for namespace AWS/RDS"},
		{"aws metrics with empty dimensions", [2]string{"{ DBClusterIdentifier: engine }", "{}"}, "dimensions must have 1 to 10 entries"},
		{"aws-published namespace without dimensions", [2]string{"namespace: AWS/RDS, dimensions: { DBClusterIdentifier: engine }", "namespace: ECS/ContainerInsights"}, "metrics.dimensions are required for namespace ECS/ContainerInsights"},
		{"custom namespace with empty dimensions", [2]string{"namespace: AWS/RDS, dimensions: { DBClusterIdentifier: engine }", "namespace: shop/prod, dimensions: {}"}, "leave it out to bind the whole namespace shop/prod"},
		{"aws metrics with too many dimensions", [2]string{"{ DBClusterIdentifier: engine }", "{ A: a, B: b, C: c, D: d, E: e, F: f, G: g, H: h, I: i, J: j, K: k }"}, "dimensions must have 1 to 10 entries"},
		{"duplicate dimension value", [2]string{"{ DBClusterIdentifier: engine }", "{ DBInstanceIdentifier: [a, a] }"}, `dimensions.DBInstanceIdentifier: "a" is listed twice`},
		{"empty dimension list", [2]string{"{ DBClusterIdentifier: engine }", "{ DBInstanceIdentifier: [] }"}, "must not be empty"},
		{"too many dimension combinations", [2]string{"{ DBClusterIdentifier: engine }", "{ A: [a, b, c, d, e], B: [a, b, c, d, e] }"}, "allow 25 combinations of values, at most 20"},
		{"dimension mapping", [2]string{"{ DBClusterIdentifier: engine }", "{ A: { b: c } }"}, "a string or a list of strings"},
		{"log group ARN", [2]string{"[/aws/rds/cluster/engine/postgresql]", "[\"arn:aws:logs:eu-west-1:1:log-group:/aws/x\"]"}, "must be a log group name, not an ARN"},
		{"aws metrics with empty dimension", [2]string{"{ DBClusterIdentifier: engine }", `{ DBClusterIdentifier: "" }`}, "must not be empty"},
		{"metrics on tempo", [2]string{"metrics:\n              source: cf", "metrics:\n              source: tempo"}, "expected prometheus, cloudflare or aws"},
		{"d1 database name instead of ID", [2]string{"main: 6f1c2b9e-3d4a-4e5f-8a7b-0c1d2e3f4a5b", "main: main-db"}, `d1_databases.main: "main-db" must be a database UUID`},
		{"queue name instead of ID", [2]string{"jobs: 0123456789abcdef0123456789abcdef", "jobs: jobs-queue"}, "must be a queue ID of 32 hex characters, not the queue name"},
		{"invalid r2 bucket", [2]string{"queues: {", "r2_buckets: { assets: Assets_Bucket }\n              queues: {"}, `r2_buckets.assets: "Assets_Bucket" must be a bucket name`},
		{"invalid durable object namespace", [2]string{"queues: {", "durable_object_namespaces: { rooms: ROOMS }\n              queues: {"}, "must be a namespace ID of 32 hex characters"},
		{"duplicate resource ID", [2]string{"{ jobs: 0123456789abcdef0123456789abcdef }", "{ jobs: 0123456789abcdef0123456789abcdef, retry: 0123456789abcdef0123456789abcdef }"}, "queues: jobs and retry have the same ID"},
		{"empty resources", [2]string{"{ jobs: 0123456789abcdef0123456789abcdef }", "{}"}, "metrics.queues must not be empty"},
		{"resources on cloudflare logs", [2]string{"logs: { source: cf, script: edge-worker }", "logs: { source: cf, script: edge-worker, queues: { a: 0123456789abcdef0123456789abcdef } }"}, "logs.queues is not allowed for cloudflare sources"},
		{"resources on aws metrics", [2]string{"dimensions: { DBClusterIdentifier: engine } }", "dimensions: { DBClusterIdentifier: engine }, r2_buckets: { a: assets } }"}, "metrics.r2_buckets is not allowed for aws sources"},

		{"tempo traces without service", [2]string{"{ source: tempo, service: engine-api }", "{ source: tempo }"}, "traces.service is required"},
		{"tempo traces with script", [2]string{"{ source: tempo, service: engine-api }", "{ source: tempo, service: a, script: a }"}, "traces.script is not allowed for tempo sources"},
		{"traces on aws", [2]string{"{ source: tempo, service: engine-api }", "{ source: aws, service: a }"}, "expected tempo, cloudflare or sentry"},

		{"string signal on cloudflare", [2]string{"{ metric: requests, by: [status] }", "sum(up)"}, "a string signal is PromQL"},
		{"unknown cloudflare metric", [2]string{"metric: requests", "metric: bytes"}, `unknown metric "bytes"`},
		{"dimension of another dataset", [2]string{"metric: d1_rows_read }", "metric: d1_rows_read, by: [status] }"}, `unknown dimension "status" of metric d1_rows_read`},
		{"signal of an unbound resource", [2]string{"metric: d1_rows_read }", "metric: r2_requests }"}, "signals.rows: metric r2_requests needs r2_buckets in the metrics binding of environment production"},
		{"unknown signal field", [2]string{"by: [status]", "groupBy: [status]"}, "unknown field"},
		{"invalid cloudwatch stat", [2]string{"stat: p99", "stat: median"}, `unknown stat "median"`},
		{"signal list", [2]string{"{ metric: CPUUtilization, stat: p99 }", "[a]"}, "must be a PromQL string or a mapping"},
		{"performance insights signal on a cluster", [2]string{"{ metric: CPUUtilization, stat: p99 }", "{ metric: db.load.avg }"}, "signals.cpu: Performance Insights metric db.load.avg needs a metrics binding of namespace AWS/RDS with only the DBInstanceIdentifier dimension in environment production"},
		{
			"grouped performance insights signal on several instances",
			[2]string{"{ DBClusterIdentifier: engine } }\n            traces: { source: tempo, service: engine-api }\n        signals:\n          cpu: { metric: CPUUtilization, stat: p99 }", "{ DBInstanceIdentifier: [engine-1, engine-2] } }\n        signals:\n          cpu: { metric: db.load.avg, by: db.wait_event }"},
			"signals.cpu: a grouped Performance Insights signal must name one DBInstanceIdentifier, environment production binds 2",
		},
		{
			"performance insights signal of an unbound instance",
			[2]string{"{ DBClusterIdentifier: engine } }\n            traces: { source: tempo, service: engine-api }\n        signals:\n          cpu: { metric: CPUUtilization, stat: p99 }", "{ DBInstanceIdentifier: engine-1 } }\n        signals:\n          cpu: { metric: db.load.avg, dimensions: { DBInstanceIdentifier: engine-2 } }"},
			`signals.cpu: DBInstanceIdentifier "engine-2" is not bound in environment production`,
		},
		{"performance insights metric with a stat on rds", [2]string{"{ metric: CPUUtilization, stat: p99 }", "{ metric: db.load.avg, stat: Average }"}, "signals.cpu: db.load.avg is a Performance Insights metric, which takes no stat; environment production binds AWS/RDS"},
		{
			"performance insights signal with another dimension",
			[2]string{"{ DBClusterIdentifier: engine } }\n            traces: { source: tempo, service: engine-api }\n        signals:\n          cpu: { metric: CPUUtilization, stat: p99 }", "{ DBInstanceIdentifier: engine-1 } }\n        signals:\n          cpu: { metric: db.load.avg, dimensions: { Role: WRITER } }"},
			"a Performance Insights signal takes only the dimension DBInstanceIdentifier",
		},
		{
			"mixed metrics backends",
			[2]string{"        signals:\n          requests:", "          staging:\n            metrics: { source: aws, namespace: AWS/RDS, dimensions: { A: b } }\n        signals:\n          requests:"},
			"one source type, got aws, cloudflare",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if !strings.Contains(backendsConfig, tt.replace[0]) {
				t.Fatalf("replacement %q not found", tt.replace[0])
			}
			input := strings.Replace(backendsConfig, tt.replace[0], tt.replace[1], 1)
			_, err := Parse([]byte(input), env(backendsEnv()))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want containing %q", err, tt.want)
			}
		})
	}
}

const vercelConfig = `
sources:
  vercel:
    type: vercel
    team_id: team_abc123
    auth: { type: bearer, token: "${VERCEL_TOKEN}" }
projects:
  web:
    services:
      web:
        environments:
          production:
            logs: { source: vercel, project: prj_abc123, environment: production }
`

func TestParseVercel(t *testing.T) {
	cfg, err := Parse([]byte(vercelConfig), env(map[string]string{"VERCEL_TOKEN": "secret"}))
	if err != nil {
		t.Fatal(err)
	}
	src := cfg.Sources["vercel"]
	if src.URL != "https://api.vercel.com" || src.VercelTeamID != "team_abc123" || src.Auth.Token != "secret" {
		t.Errorf("vercel source = %+v", src)
	}
	logs := cfg.Services["web"].Environments["production"].Logs
	if logs.Project != "prj_abc123" || logs.Environment != "production" || logs.Dialect() != api.DialectVercelKQL {
		t.Errorf("vercel logs = %+v", logs)
	}
}

func TestParseVercelErrors(t *testing.T) {
	tests := []struct {
		name    string
		replace [2]string
		want    string
	}{
		{"team slug", [2]string{"team_id: team_abc123", "team_id: acme"}, `sources.vercel.team_id must be a Vercel team ID like team_abc123, not the team slug, got "acme"`},
		{"without team", [2]string{"    team_id: team_abc123\n", ""}, "sources.vercel.team_id must be a Vercel team ID"},
		{"basic auth", [2]string{`{ type: bearer, token: "${VERCEL_TOKEN}" }`, "{ type: basic, username: u, password: p }"}, "sources.vercel.auth must be bearer"},
		{"team on another type", [2]string{"type: vercel\n", "type: loki\n    url: http://loki\n"}, "sources.vercel.team_id is allowed only for vercel or betterstack sources"},
		{"project name", [2]string{"project: prj_abc123", "project: web"}, `logs.project must be a Vercel project ID like prj_abc123, not the project name, got "web"`},
		{"without environment", [2]string{", environment: production", ""}, "logs.environment must be a Vercel environment"},
		{"environment with quote", [2]string{"environment: production", `environment: 'prod"'`}, "logs.environment must be a Vercel environment"},
		{"with script", [2]string{"environment: production }", "environment: production, script: w }"}, "logs.script is not allowed for vercel sources"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if !strings.Contains(vercelConfig, tt.replace[0]) {
				t.Fatalf("replacement %q not found", tt.replace[0])
			}
			input := strings.Replace(vercelConfig, tt.replace[0], tt.replace[1], 1)
			_, err := Parse([]byte(input), env(map[string]string{"VERCEL_TOKEN": "secret"}))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want containing %q", err, tt.want)
			}
		})
	}
}

const flyConfig = `
sources:
  fly:
    type: fly
    auth: { type: bearer, token: "${FLY_TOKEN}" }
  k8s: { type: kubernetes, url: "https://k8s.example", auth: { type: bearer, token: t } }
projects:
  web:
    services:
      web:
        environments:
          staging:
            workloads: { source: fly, app: web-staging }
`

func TestParseFly(t *testing.T) {
	cfg, err := Parse([]byte(flyConfig), env(map[string]string{"FLY_TOKEN": "FlyV1 secret"}))
	if err != nil {
		t.Fatal(err)
	}
	if src := cfg.Sources["fly"]; src.URL != "https://api.machines.dev" || src.Auth.Token != "FlyV1 secret" {
		t.Errorf("fly source = %+v", src)
	}
	if w := cfg.Services["web"].Environments["staging"].Workloads; w.FlyApp != "web-staging" || w.Namespace != "" || w.Cluster != "" {
		t.Errorf("fly workloads = %+v", w)
	}
}

func TestParseFlyErrors(t *testing.T) {
	tests := []struct {
		name    string
		replace [2]string
		want    string
	}{
		{"basic auth", [2]string{`{ type: bearer, token: "${FLY_TOKEN}" }`, "{ type: basic, username: u, password: p }"}, "sources.fly.auth must be bearer"},
		{"without app", [2]string{", app: web-staging", ""}, `workloads.app "" must be a Fly.io app name`},
		{"app with slash", [2]string{"app: web-staging", "app: web/other"}, `workloads.app "web/other" must be a Fly.io app name`},
		{"app with uppercase", [2]string{"app: web-staging", "app: Web"}, "must be a Fly.io app name"},
		{"with namespace", [2]string{"app: web-staging", "app: web-staging, namespace: web"}, "namespace, labels, nodes, cluster and service are not allowed for fly sources"},
		{"with nodes", [2]string{"app: web-staging", "app: web-staging, nodes: true"}, "not allowed for fly sources"},
		{"url with a query", [2]string{"type: fly\n", "type: fly\n    url: \"https://api.machines.dev/v1/apps/other/machines?x=\"\n"}, "sources.fly.url must not have a query"},
		{"app on kubernetes", [2]string{"source: fly, app: web-staging", "source: k8s, namespace: web, labels: { app: web }, app: web-staging"}, "app is allowed for fly sources only"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if !strings.Contains(flyConfig, tt.replace[0]) {
				t.Fatalf("replacement %q not found", tt.replace[0])
			}
			input := strings.Replace(flyConfig, tt.replace[0], tt.replace[1], 1)
			_, err := Parse([]byte(input), env(map[string]string{"FLY_TOKEN": "secret"}))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want containing %q", err, tt.want)
			}
		})
	}
}

const betterStackConfig = `
sources:
  betterstack:
    type: betterstack
    team_id: t123
    auth: { type: bearer, token: "${BETTERSTACK_TOKEN}" }
projects:
  shop:
    services:
      shop-web:
        environments:
          production:
            errors: { source: betterstack, application: "2001", environment: production }
`

func TestParseBetterStack(t *testing.T) {
	cfg, err := Parse([]byte(betterStackConfig), env(map[string]string{"BETTERSTACK_TOKEN": "secret"}))
	if err != nil {
		t.Fatal(err)
	}
	src := cfg.Sources["betterstack"]
	if src.URL != "https://errors.betterstack.com" || src.BetterStackTelemetryURL != "https://telemetry.betterstack.com" ||
		src.BetterStackTeamID != "t123" || src.VercelTeamID != "" || src.Auth.Token != "secret" {
		t.Errorf("betterstack source = %+v", src)
	}
	if got := src.Origins(); !slices.Equal(got, []string{"https://errors.betterstack.com", "https://telemetry.betterstack.com"}) {
		t.Errorf("origins = %v", got)
	}
	errs := cfg.Services["shop-web"].Environments["production"].Errors
	if errs.Application != "2001" || errs.Environment != "production" || errs.Project != "" || errs.Dialect() != api.DialectBetterStackSearch {
		t.Errorf("betterstack errors = %+v", errs)
	}

	withoutTeam := strings.Replace(betterStackConfig, "    team_id: t123\n", "    url: http://errors.test\n    telemetry_url: http://telemetry.test\n", 1)
	cfg, err = Parse([]byte(withoutTeam), env(map[string]string{"BETTERSTACK_TOKEN": "secret"}))
	if err != nil {
		t.Fatal(err)
	}
	if src := cfg.Sources["betterstack"]; src.URL != "http://errors.test" || src.BetterStackTelemetryURL != "http://telemetry.test" || src.BetterStackTeamID != "" {
		t.Errorf("betterstack source with URLs = %+v", src)
	}
}

func TestParseBetterStackErrors(t *testing.T) {
	tests := []struct {
		name    string
		replace [2]string
		want    string
	}{
		{"team slug", [2]string{"team_id: t123", "team_id: acme"}, `sources.betterstack.team_id must be a Better Stack team ID like t123, got "acme"`},
		{"team zero", [2]string{"team_id: t123", "team_id: t0"}, "sources.betterstack.team_id must be a Better Stack team ID"},
		{"basic auth", [2]string{`{ type: bearer, token: "${BETTERSTACK_TOKEN}" }`, "{ type: basic, username: u, password: p }"}, "sources.betterstack.auth must be bearer"},
		{"invalid telemetry url", [2]string{"team_id: t123", "team_id: t123\n    telemetry_url: ftp://telemetry"}, "sources.betterstack.telemetry_url: invalid URL"},
		{"telemetry url on another type", [2]string{"type: betterstack\n    team_id: t123\n", "type: loki\n    url: http://loki\n    telemetry_url: http://t\n"}, "sources.betterstack.telemetry_url is allowed only for betterstack sources"},
		{"application name", [2]string{`application: "2001"`, "application: shop-web"}, `errors.application must be a Better Stack application ID (digits), got "shop-web"`},
		{"without application", [2]string{`application: "2001", `, ""}, "errors.application must be a Better Stack application ID"},
		{"without environment", [2]string{", environment: production", ""}, "errors.environment is required"},
		{"with project", [2]string{`application: "2001"`, `application: "2001", project: shop`}, "errors.project is not allowed for betterstack sources"},
		{"with query", [2]string{"environment: production }", "environment: production, query: checkout }"}, "errors.query is not allowed for betterstack sources"},
		{"as logs source", [2]string{`errors: { source: betterstack, application: "2001",`, "logs: { source: betterstack,"}, `source "betterstack" has type betterstack, expected loki, cloudflare, aws or vercel`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if !strings.Contains(betterStackConfig, tt.replace[0]) {
				t.Fatalf("replacement %q not found", tt.replace[0])
			}
			input := strings.Replace(betterStackConfig, tt.replace[0], tt.replace[1], 1)
			_, err := Parse([]byte(input), env(map[string]string{"BETTERSTACK_TOKEN": "secret"}))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want containing %q", err, tt.want)
			}
		})
	}
}

func TestParseSentryErrorsRefuseApplication(t *testing.T) {
	input := strings.Replace(validConfig, "errors: { source: sentry, project: api, environment: production }", "errors: { source: sentry, project: api, application: \"1\", environment: production }", 1)
	if input == validConfig {
		t.Fatal("errors binding not found in validConfig")
	}
	_, err := Parse([]byte(input), env(validEnv()))
	if err == nil || !strings.Contains(err.Error(), "errors.application is not allowed for sentry sources") {
		t.Fatalf("error = %v", err)
	}
}

func TestParseExistingSourceRules(t *testing.T) {
	tests := []struct {
		name    string
		replace [2]string
		want    string
	}{
		{"unknown log source and invalid selector", [2]string{`logs: { source: loki, selector: '{app="api"}' }`, `logs: { source: nope, selector: '{app=}' }`}, "logs.selector"},
		{"unknown metric source and invalid selector", [2]string{`metrics: { source: prom, selector: '{job="api"}' }`, `metrics: { source: nope, selector: '{job=}' }`}, "metrics.selector"},
		{"mapping signal on prometheus", [2]string{"rps: sum(rate(http_requests_total[5m]))", "rps: { metric: requests }"}, "a mapping signal needs cloudflare or aws metrics"},
		{"signals without metrics", [2]string{"            metrics: { source: prom, selector: '{job=\"api\"}' }\n", ""}, "signals require an environment with metrics"},
		{"prometheus with account", [2]string{"type: prometheus\n", "type: prometheus\n    account_id: acc\n"}, "sources.prom.account_id is allowed only for cloudflare sources"},
		{"loki with region", [2]string{"type: loki\n", "type: loki\n    region: eu-west-1\n"}, "sources.loki.region is allowed only for aws sources"},
		{"loki logs with script", [2]string{`logs: { source: loki, selector: '{app="api"}' }`, `logs: { source: loki, selector: '{app="api"}', script: w }`}, "logs.script is not allowed for loki sources"},
		{"empty environment", [2]string{"            errors: { source: sentry, project: api, environment: production }\n            logs: { source: loki, selector: '{app=\"api\"}' }\n            metrics: { source: prom, selector: '{job=\"api\"}' }\n", "            {}\n"}, "at least one of errors, logs, metrics, traces, workloads, images, resources, alerts, workflows, data, audit or costs is required"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if !strings.Contains(validConfig, tt.replace[0]) {
				t.Fatalf("replacement %q not found", tt.replace[0])
			}
			input := strings.Replace(validConfig, tt.replace[0], tt.replace[1], 1)
			_, err := Parse([]byte(input), env(validEnv()))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want containing %q", err, tt.want)
			}
		})
	}
}

func TestParseProjects(t *testing.T) {
	cfg, err := Parse([]byte(validConfig), env(validEnv()))
	if err != nil {
		t.Fatal(err)
	}
	if svc := cfg.Services["api"]; svc.Project != cfg.Projects["api"] || cfg.Projects["api"].Services["api"] != svc {
		t.Errorf("service api is not linked to project api")
	}

	tests := []struct {
		name string
		yaml string
		want string
	}{
		{"service name in two projects", `
sources:
  loki: { type: loki, url: http://loki:3100 }
projects:
  a:
    services:
      web: { environments: { production: { logs: { source: loki, selector: '{app="a"}' } } } }
  b:
    services:
      web: { environments: { production: { logs: { source: loki, selector: '{app="b"}' } } } }
`, "projects.b.services.web: service name is already used in project a"},
		{"project without services", `
projects:
  a:
    description: empty
`, "projects.a.services: at least one service is required"},
		{"top-level services", `
services:
  web: {}
`, "field services not found"},
		{"wildcard project name", `
sources:
  loki: { type: loki, url: http://loki:3100 }
projects:
  "*":
    services:
      web: { environments: { production: { logs: { source: loki, selector: '{app="a"}' } } } }
`, `projects.*: "*" is reserved`},
		{"wildcard environment name", `
sources:
  loki: { type: loki, url: http://loki:3100 }
projects:
  a:
    services:
      web: { environments: { "*": { logs: { source: loki, selector: '{app="a"}' } } } }
`, `projects.a.services.web.environments.*: "*" is reserved`},
		{"wildcard service name", `
sources:
  loki: { type: loki, url: http://loki:3100 }
projects:
  a:
    services:
      "*": { environments: { production: { logs: { source: loki, selector: '{app="a"}' } } } }
`, `projects.a.services.*: "*" is reserved`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse([]byte(tt.yaml), env(nil))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want containing %q", err, tt.want)
			}
		})
	}
}

const kubernetesConfig = `
sources:
  k8s:
    type: kubernetes
    url: https://k8s.example:6443
    auth: { type: bearer, token: "${K8S_TOKEN}" }
    ca_file: CA_FILE
projects:
  engine:
    services:
      engine:
        environments:
          production:
            workloads: { source: k8s, namespace: engine, labels: { app.kubernetes.io/name: engine-api } }
`

func writeCA(t *testing.T) string {
	t.Helper()
	server := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(server.Close)
	file := filepath.Join(t.TempDir(), "ca.crt")
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := os.WriteFile(file, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

func TestParseKubernetes(t *testing.T) {
	input := strings.Replace(kubernetesConfig, "CA_FILE", writeCA(t), 1)
	cfg, err := Parse([]byte(input), env(map[string]string{"K8S_TOKEN": "k8s-secret"}))
	if err != nil {
		t.Fatal(err)
	}
	src := cfg.Sources["k8s"]
	if src.Auth.Token != "k8s-secret" || src.RootCAs == nil {
		t.Errorf("kubernetes source = %+v", src)
	}
	env := cfg.Services["engine"].Environments["production"]
	if got := env.Capabilities(); len(got) != 1 || got[0] != api.CapabilityWorkloads {
		t.Errorf("capabilities = %v", got)
	}
	if env.Workloads.Namespace != "engine" || env.Workloads.Labels["app.kubernetes.io/name"] != "engine-api" {
		t.Errorf("workloads = %+v", env.Workloads)
	}
}

func TestParseKubernetesNodesAndArgoCD(t *testing.T) {
	input := strings.Replace(kubernetesConfig, "CA_FILE", writeCA(t), 1)
	input = strings.Replace(input, "type: kubernetes\n", "type: kubernetes\n    argocd_namespace: argocd\n", 1)
	input = strings.Replace(input, "{ source: k8s, namespace: engine, labels: { app.kubernetes.io/name: engine-api } }", "{ source: k8s, nodes: true }", 1)
	cfg, err := Parse([]byte(input), env(map[string]string{"K8S_TOKEN": "k8s-secret"}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Sources["k8s"].ArgoCDNamespace != "argocd" {
		t.Errorf("argocd namespace = %q", cfg.Sources["k8s"].ArgoCDNamespace)
	}
	if w := cfg.Services["engine"].Environments["production"].Workloads; !w.Nodes || w.Namespace != "" || w.Labels != nil {
		t.Errorf("workloads = %+v", w)
	}
}

func TestParseCAFileOnHTTPSource(t *testing.T) {
	input := fmt.Sprintf(`
sources:
  tempo:
    type: tempo
    url: https://tempo.example
    ca_file: %s
projects:
  api:
    services:
      api:
        environments:
          production:
            traces: { source: tempo, service: api }
`, writeCA(t))
	cfg, err := Parse([]byte(input), env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Sources["tempo"].RootCAs == nil {
		t.Error("tempo source has no RootCAs")
	}
}

func TestParseKubernetesErrors(t *testing.T) {
	ca := writeCA(t)
	notPEM := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(notPEM, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		replace [2]string
		env     map[string]string
		want    string
	}{
		{"missing ca file", [2]string{ca, "/nonexistent/ca.crt"}, nil, "sources.k8s.ca_file: open /nonexistent/ca.crt"},
		{"ca file without certificate", [2]string{ca, notPEM}, nil, "contains no PEM certificate"},
		{"basic auth", [2]string{`{ type: bearer, token: "${K8S_TOKEN}" }`, "{ type: basic, username: u, password: p }"}, nil, "auth must be bearer or eks for kubernetes sources with a url"},
		{"in cluster outside a pod", [2]string{"    url: https://k8s.example:6443\n    auth: { type: bearer, token: \"${K8S_TOKEN}\" }\n    ca_file: " + ca + "\n", ""}, nil, "url is required outside a Kubernetes pod"},
		{"in cluster with auth", [2]string{"    url: https://k8s.example:6443\n", ""}, nil, "auth and ca_file require a url"},
		{
			"in cluster without service account", [2]string{"    url: https://k8s.example:6443\n    auth: { type: bearer, token: \"${K8S_TOKEN}\" }\n    ca_file: " + ca + "\n", ""},
			map[string]string{"KUBERNETES_SERVICE_HOST": "10.0.0.1", "KUBERNETES_SERVICE_PORT": "443"},
			"serviceaccount/ca.crt",
		},
		{"ca file on an aws source", [2]string{"type: kubernetes", "type: aws\n    region: eu-west-1"}, nil, "sources.k8s.ca_file is not allowed for aws sources"},
		{"invalid namespace", [2]string{"namespace: engine", "namespace: Engine_Prod"}, nil, `namespace "Engine_Prod" must be a Kubernetes namespace name`},
		{"no labels", [2]string{"labels: { app.kubernetes.io/name: engine-api }", "labels: {}"}, nil, "labels must have at least one label"},
		{"empty label value", [2]string{"engine-api }", `"" }`}, nil, `must be a non-empty label value`},
		{"selector syntax in value", [2]string{"engine-api }", `"a,b!=c" }`}, nil, `must be a non-empty label value`},
		{"invalid label key", [2]string{"app.kubernetes.io/name:", `"app name":`}, nil, `"app name" is not a valid label key`},
		{"ecs fields on kubernetes", [2]string{"namespace: engine,", "cluster: shop, namespace: engine,"}, nil, "cluster and service are not allowed for kubernetes sources"},
		{"nodes with a namespace", [2]string{"namespace: engine,", "nodes: true, namespace: engine,"}, nil, "namespace and labels are not allowed with it"},
		{"invalid argocd namespace", [2]string{"type: kubernetes\n", "type: kubernetes\n    argocd_namespace: Argo_CD\n"}, nil, `argocd_namespace "Argo_CD" must be a Kubernetes namespace name`},
		{"argocd namespace on another source", [2]string{"type: kubernetes\n    url: https://k8s.example:6443\n    auth: { type: bearer, token: \"${K8S_TOKEN}\" }\n    ca_file: " + ca, "type: tempo\n    argocd_namespace: argocd\n    url: https://k8s.example:6443"}, nil, "argocd_namespace is allowed only for kubernetes sources"},
		{"workloads on another source", [2]string{"type: kubernetes\n    url: https://k8s.example:6443\n    auth: { type: bearer, token: \"${K8S_TOKEN}\" }\n    ca_file: " + ca, "type: tempo\n    url: https://k8s.example:6443"}, nil, "expected kubernetes"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			base := strings.Replace(kubernetesConfig, "CA_FILE", ca, 1)
			if !strings.Contains(base, tt.replace[0]) {
				t.Fatalf("replacement %q not found", tt.replace[0])
			}
			vars := map[string]string{"K8S_TOKEN": "k8s-secret"}
			maps.Copy(vars, tt.env)
			_, err := Parse([]byte(strings.Replace(base, tt.replace[0], tt.replace[1], 1)), env(vars))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want containing %q", err, tt.want)
			}
		})
	}
}

const ecsConfig = `
sources:
  aws: { type: aws, region: eu-central-1 }
projects:
  shop:
    services:
      web:
        environments:
          production:
            workloads: { source: aws, cluster: shop-prod, service: web }
`

func TestParseECSWorkloads(t *testing.T) {
	cfg, err := Parse([]byte(ecsConfig), env(nil))
	if err != nil {
		t.Fatal(err)
	}
	w := cfg.Services["web"].Environments["production"].Workloads
	if w.Cluster != "shop-prod" || w.ECSService != "web" || w.Namespace != "" || w.Labels != nil {
		t.Errorf("workloads = %+v", w)
	}
}

func TestParseECSWorkloadsErrors(t *testing.T) {
	tests := []struct {
		name    string
		replace [2]string
		want    string
	}{
		{"no cluster", [2]string{"cluster: shop-prod, ", ""}, `cluster "" must be an ECS cluster name`},
		{"cluster ARN", [2]string{"cluster: shop-prod", "cluster: 'arn:aws:ecs:eu-central-1:123456789012:cluster/shop-prod'"}, "must be an ECS cluster name (not an ARN)"},
		{"no service", [2]string{", service: web", ""}, `service "" must be an ECS service name`},
		{"kubernetes fields", [2]string{"service: web", "service: web, namespace: shop"}, "namespace, labels and nodes are not allowed for aws sources"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if !strings.Contains(ecsConfig, tt.replace[0]) {
				t.Fatalf("replacement %q not found", tt.replace[0])
			}
			_, err := Parse([]byte(strings.Replace(ecsConfig, tt.replace[0], tt.replace[1], 1)), env(nil))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want containing %q", err, tt.want)
			}
		})
	}
}

const imagesConfig = `
sources:
  aws: { type: aws, region: eu-central-1 }
projects:
  shop:
    services:
      web:
        environments:
          production:
            images: { source: aws, repositories: [shop/web, shop-worker] }
`

func TestParseImages(t *testing.T) {
	cfg, err := Parse([]byte(imagesConfig), env(nil))
	if err != nil {
		t.Fatal(err)
	}
	env := cfg.Services["web"].Environments["production"]
	if got := env.Capabilities(); len(got) != 1 || got[0] != api.CapabilityImages {
		t.Errorf("capabilities = %v", got)
	}
	if !slices.Equal(env.Images.Repositories, []string{"shop/web", "shop-worker"}) {
		t.Errorf("repositories = %v", env.Images.Repositories)
	}
}

func TestParseImagesErrors(t *testing.T) {
	tests := []struct {
		name    string
		replace [2]string
		want    string
	}{
		{"no repositories", [2]string{"[shop/web, shop-worker]", "[]"}, "repositories must list 1 to 20 repositories"},
		{"uppercase", [2]string{"shop-worker", "Shop"}, `"Shop" must be an ECR repository name`},
		{"URI", [2]string{"shop-worker", "123456789012.dkr.ecr.eu-central-1.amazonaws.com/shop"}, "must be an ECR repository name (not an ARN or URI)"},
		{"pattern", [2]string{"shop-worker", "'shop/*'"}, "must be an ECR repository name"},
		{"duplicate", [2]string{"shop-worker", "shop/web"}, `"shop/web" is listed twice`},
		{"another source type", [2]string{"aws: { type: aws, region: eu-central-1 }", "aws: { type: tempo, url: https://tempo.example }"}, "expected aws"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if !strings.Contains(imagesConfig, tt.replace[0]) {
				t.Fatalf("replacement %q not found", tt.replace[0])
			}
			_, err := Parse([]byte(strings.Replace(imagesConfig, tt.replace[0], tt.replace[1], 1)), env(nil))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want containing %q", err, tt.want)
			}
		})
	}
}

const resourcesConfig = `
sources:
  aws: { type: aws, region: eu-central-1 }
projects:
  shop:
    services:
      db:
        environments:
          production:
            resources:
              source: aws
              rds_clusters: [shop-db]
              rds_instances: [shop-legacy]
              elasticache: [shop-cache]
              certificates: [arn:aws:acm:eu-central-1:123456789012:certificate/0f6a2b1c-3d4e-4f50-8a6b-7c8d9e0f1a2b]
              lambdas: [shop-resize]
              eks_clusters: [shop-prod]
              load_balancers: [arn:aws:elasticloadbalancing:eu-central-1:123456789012:loadbalancer/app/shop/50dc6c495c0c9188]
              rds_cluster_parameter_groups: [shop-db-params]
              rds_parameter_groups: [default.postgres16]
              eks_access_entries: [shop-prod]
              secrets: [shop/db-password]
              security_groups: [sg-0123456789abcdef0]
              vpcs: [vpc-0123456789abcdef0]
              ecr_repositories: [shop/api]
              alarms: ['shop-prod order sync lag']
              autoscaling_groups: [shop-ci-runners, "shop ci spot"]
              log_groups: [/aws/eks/shop-prod/cluster, /aws/lambda/shop-resize]
              s3_buckets: [shop-prod-logs]
              backup_vaults: [shop-prod-daily]
`

func TestParseResources(t *testing.T) {
	cfg, err := Parse([]byte(resourcesConfig), env(nil))
	if err != nil {
		t.Fatal(err)
	}
	env := cfg.Services["db"].Environments["production"]
	if got := env.Capabilities(); len(got) != 1 || got[0] != api.CapabilityResources {
		t.Errorf("capabilities = %v", got)
	}
	b := env.Resources
	if !slices.Equal(b.RDSClusters, []string{"shop-db"}) || !slices.Equal(b.RDSInstances, []string{"shop-legacy"}) ||
		!slices.Equal(b.ElastiCache, []string{"shop-cache"}) || len(b.Certificates) != 1 ||
		!slices.Equal(b.Lambdas, []string{"shop-resize"}) || !slices.Equal(b.EKSClusters, []string{"shop-prod"}) {
		t.Errorf("binding = %+v", b)
	}
	if len(b.LoadBalancers) != 1 || !slices.Equal(b.RDSClusterParameterGroups, []string{"shop-db-params"}) ||
		!slices.Equal(b.RDSParameterGroups, []string{"default.postgres16"}) || !slices.Equal(b.EKSAccessEntries, []string{"shop-prod"}) ||
		!slices.Equal(b.Secrets, []string{"shop/db-password"}) || !slices.Equal(b.SecurityGroups, []string{"sg-0123456789abcdef0"}) ||
		!slices.Equal(b.VPCs, []string{"vpc-0123456789abcdef0"}) || !slices.Equal(b.ECRRepositories, []string{"shop/api"}) ||
		!slices.Equal(b.Alarms, []string{"shop-prod order sync lag"}) || !slices.Equal(b.AutoScalingGroups, []string{"shop-ci-runners", "shop ci spot"}) ||
		!slices.Equal(b.LogGroups, []string{"/aws/eks/shop-prod/cluster", "/aws/lambda/shop-resize"}) ||
		!slices.Equal(b.S3Buckets, []string{"shop-prod-logs"}) || !slices.Equal(b.BackupVaults, []string{"shop-prod-daily"}) {
		t.Errorf("binding = %+v", b)
	}
}

func TestParseResourcesErrors(t *testing.T) {
	certificate := "arn:aws:acm:eu-central-1:123456789012:certificate/0f6a2b1c-3d4e-4f50-8a6b-7c8d9e0f1a2b"
	tests := []struct {
		name    string
		replace [2]string
		want    string
	}{
		{"cluster ARN", [2]string{"[shop-db]", "[arn:aws:rds:eu-central-1:123456789012:cluster:shop-db]"}, "must be a lowercase DB cluster identifier (not an ARN)"},
		{"uppercase cluster", [2]string{"[shop-db]", "[Shop-DB]"}, "must be a lowercase DB cluster identifier"},
		{"uppercase cache", [2]string{"[shop-cache]", "[Shop-Cache]"}, "must be a lowercase ElastiCache replication group ID"},
		{"duplicate instance", [2]string{"[shop-legacy]", "[shop-legacy, shop-legacy]"}, `"shop-legacy" is listed twice`},
		{"cache pattern", [2]string{"[shop-cache]", "['shop-*']"}, "must be a lowercase ElastiCache replication group ID"},
		{"certificate ID", [2]string{certificate, "0f6a2b1c-3d4e-4f50-8a6b-7c8d9e0f1a2b"}, "must be an ACM certificate ARN"},
		{"certificate region", [2]string{"acm:eu-central-1", "acm:us-east-1"}, "is not in the region of source aws (eu-central-1)"},
		{"lambda ARN", [2]string{"[shop-resize]", "[arn:aws:lambda:eu-central-1:123456789012:function:shop-resize]"}, "must be a Lambda function name"},
		{"lambda alias", [2]string{"[shop-resize]", "['shop-resize:live']"}, "must be a Lambda function name"},
		{"eks ARN", [2]string{"[shop-prod]", "[arn:aws:eks:eu-central-1:123456789012:cluster/shop-prod]"}, "must be an EKS cluster name"},
		{"load balancer name", [2]string{"[arn:aws:elasticloadbalancing:eu-central-1:123456789012:loadbalancer/app/shop/50dc6c495c0c9188]", "[shop]"}, "must be the ARN of an Application or Network Load Balancer"},
		{"load balancer region", [2]string{"elasticloadbalancing:eu-central-1", "elasticloadbalancing:us-east-1"}, "load_balancers: \"arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/shop/50dc6c495c0c9188\" is not in the region"},
		{"uppercase parameter group", [2]string{"[shop-db-params]", "[Shop-DB-Params]"}, "must be a lowercase DB cluster parameter group name"},
		{"secret ARN", [2]string{"[shop/db-password]", "['arn:aws:secretsmanager:eu-central-1:123456789012:secret:shop/db-password-AbCdEf']"}, "must be a Secrets Manager secret name"},
		{"backup vault ARN", [2]string{"[shop-prod-daily]", "['arn:aws:backup:eu-central-1:123456789012:backup-vault:shop-prod-daily']"}, "must be an AWS Backup vault name (not an ARN)"},
		{"security group name", [2]string{"[sg-0123456789abcdef0]", "[shop-web]"}, "must be a security group ID"},
		{"vpc name", [2]string{"[vpc-0123456789abcdef0]", "[shop-vpc]"}, "must be a VPC ID"},
		{"ecr URI", [2]string{"[shop/api]", "[123456789012.dkr.ecr.eu-central-1.amazonaws.com/shop/api]"}, "must be an ECR repository name"},
		{"alarm ARN", [2]string{"['shop-prod order sync lag']", "['arn:aws:cloudwatch:eu-central-1:123456789012:alarm:lag']"}, "must be a CloudWatch alarm name"},
		{"alarm with newline", [2]string{"['shop-prod order sync lag']", "[\"lag\\nother\"]"}, "must be a CloudWatch alarm name"},
		{"autoscaling group with newline", [2]string{"[shop-ci-runners, \"shop ci spot\"]", "[\"ci\\nrunners\"]"}, "must be an Auto Scaling group name"},
		{"log group ARN", [2]string{"[/aws/eks/shop-prod/cluster, /aws/lambda/shop-resize]", "['arn:aws:logs:eu-central-1:123456789012:log-group:/aws/eks/shop-prod/cluster']"}, "must be a CloudWatch Logs log group name (not an ARN or pattern)"},
		{"log group pattern", [2]string{"[/aws/eks/shop-prod/cluster, /aws/lambda/shop-resize]", "['/aws/eks/*']"}, "must be a CloudWatch Logs log group name"},
		{"duplicate log group", [2]string{"[/aws/eks/shop-prod/cluster, /aws/lambda/shop-resize]", "[/aws/eks/shop-prod/cluster, /aws/eks/shop-prod/cluster]"}, `"/aws/eks/shop-prod/cluster" is listed twice`},
		{"bucket ARN", [2]string{"[shop-prod-logs]", "['arn:aws:s3:::shop-prod-logs']"}, "must be an S3 bucket name (not an ARN)"},
		{"bucket pattern", [2]string{"[shop-prod-logs]", "['shop-*']"}, "must be an S3 bucket name"},
		{"another source type", [2]string{"aws: { type: aws, region: eu-central-1 }", "aws: { type: tempo, url: https://tempo.example }"}, "expected aws"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if !strings.Contains(resourcesConfig, tt.replace[0]) {
				t.Fatalf("replacement %q not found", tt.replace[0])
			}
			_, err := Parse([]byte(strings.Replace(resourcesConfig, tt.replace[0], tt.replace[1], 1)), env(nil))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want containing %q", err, tt.want)
			}
		})
	}
}

func TestParseResourcesEmpty(t *testing.T) {
	config := `
sources:
  aws: { type: aws, region: eu-central-1 }
projects:
  shop:
    services:
      db:
        environments:
          production:
            resources: { source: aws }
`
	_, err := Parse([]byte(config), env(nil))
	if err == nil || !strings.Contains(err.Error(), "at least one of rds_clusters, rds_instances, elasticache, certificates, lambdas, eks_clusters, load_balancers") {
		t.Fatalf("error = %v", err)
	}
}

func TestParseResourcesCertificateLimit(t *testing.T) {
	const arn = "arn:aws:acm:eu-central-1:123456789012:certificate/0f6a2b1c-3d4e-4f50-8a6b-7c8d9e0f1a2b"
	arns := func(n int) string {
		list := make([]string, n)
		for i := range list {
			list[i] = fmt.Sprintf("%s%02d", arn[:len(arn)-2], i)
		}
		return "[" + strings.Join(list, ", ") + "]"
	}
	if _, err := Parse([]byte(strings.Replace(resourcesConfig, "["+arn+"]", arns(50), 1)), env(nil)); err != nil {
		t.Fatalf("50 certificates: %v", err)
	}
	_, err := Parse([]byte(strings.Replace(resourcesConfig, "["+arn+"]", arns(51), 1)), env(nil))
	if err == nil || !strings.Contains(err.Error(), "certificates must list at most 50 entries") {
		t.Fatalf("51 certificates: error = %v", err)
	}
}

func TestParseResourcesTooMany(t *testing.T) {
	names := make([]string, 21)
	for i := range names {
		names[i] = fmt.Sprintf("fn-%d", i)
	}
	config := strings.Replace(resourcesConfig, "[shop-resize]", "["+strings.Join(names, ", ")+"]", 1)
	_, err := Parse([]byte(config), env(nil))
	if err == nil || !strings.Contains(err.Error(), "lambdas must list at most 20 entries") {
		t.Fatalf("error = %v", err)
	}
}

const identityConfig = `
identity:
  issuer: https://sonda.example.com/
sources:
  aws:
    type: aws
    region: eu-west-1
    credentials: identity
    role_arn: arn:aws:iam::1:role/sonda
  loki:
    type: loki
    url: https://eks.example/api/v1/namespaces/logging/services/http:loki:3100/proxy
    auth: { type: eks, cluster: prod, aws_source: aws }
projects:
  api:
    services:
      api:
        environments:
          production:
            logs: { source: loki, selector: '{app="api"}' }
`

func TestParseIdentityAndEKS(t *testing.T) {
	cfg, err := Parse([]byte(identityConfig), env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Identity == nil || cfg.Identity.Issuer != "https://sonda.example.com" {
		t.Errorf("identity = %+v", cfg.Identity)
	}
	if aws := cfg.Sources["aws"].AWS; aws.Credentials != AWSIdentity || aws.RoleARN != "arn:aws:iam::1:role/sonda" {
		t.Errorf("aws source = %+v", aws)
	}
	auth := cfg.Sources["loki"].Auth
	if auth.Type != AuthEKS || auth.EKS == nil || auth.EKS.Cluster != "prod" || auth.EKS.AWS != cfg.Sources["aws"] {
		t.Errorf("loki auth = %+v", auth)
	}
}

func TestParseIdentityAndEKSErrors(t *testing.T) {
	tests := []struct {
		name    string
		replace [2]string
		want    string
	}{
		{"http issuer", [2]string{"https://sonda.example.com/", "http://sonda.example.com"}, "identity.issuer must be an https URL"},
		{"issuer with query", [2]string{"https://sonda.example.com/", "https://sonda.example.com/?a=b"}, "identity.issuer must be an https URL"},
		{"identity credentials without identity", [2]string{"identity:\n  issuer: https://sonda.example.com/\n", ""}, "sources.aws.credentials: identity requires the identity section"},
		{"identity credentials without role", [2]string{"    role_arn: arn:aws:iam::1:role/sonda\n", ""}, "sources.aws.role_arn is required with credentials: identity"},
		{"identity credentials with external id", [2]string{"    role_arn:", "    external_id: x\n    role_arn:"}, "external_id is not allowed with credentials: identity"},
		{"unknown credentials", [2]string{"credentials: identity", "credentials: static"}, "credentials must be default or identity"},
		{"credentials on loki", [2]string{"type: loki\n", "type: loki\n    credentials: identity\n"}, "sources.loki.credentials is allowed only for aws sources"},
		{"eks with token", [2]string{"type: eks,", "type: eks, token: t,"}, "eks auth takes no token"},
		{"eks without cluster", [2]string{"cluster: prod, ", ""}, "sources.loki.auth.cluster must be an EKS cluster name"},
		{"eks with invalid cluster", [2]string{"cluster: prod", "cluster: prod/x"}, "must be an EKS cluster name"},
		{"eks without aws source", [2]string{", aws_source: aws", ""}, `sources.loki.auth.aws_source: "" is not an aws source`},
		{"eks with another source type", [2]string{"aws_source: aws", "aws_source: loki"}, `"loki" is not an aws source`},
		{"cluster on bearer auth", [2]string{"type: eks, cluster: prod, aws_source: aws", "type: bearer, token: t, cluster: prod"}, "cluster and aws_source are allowed only for eks auth"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if !strings.Contains(identityConfig, tt.replace[0]) {
				t.Fatalf("replacement %q not found", tt.replace[0])
			}
			_, err := Parse([]byte(strings.Replace(identityConfig, tt.replace[0], tt.replace[1], 1)), env(nil))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want containing %q", err, tt.want)
			}
		})
	}
}

const alertsConfig = `
sources:
  grafana:
    type: grafana
    url: https://grafana.example
    auth: { type: bearer, token: "${GRAFANA_TOKEN}" }
  prom:
    type: prometheus
    url: http://prometheus:9090
  loki:
    type: loki
    url: http://loki:3100
projects:
  api:
    services:
      api:
        environments:
          production:
            alerts: { source: grafana, selector: '{service="api"}' }
          staging:
            alerts: { source: prom, selector: '{job=~"api-.+"}', loki_source: loki }
`

func TestParseAlerts(t *testing.T) {
	cfg, err := Parse([]byte(alertsConfig), env(map[string]string{"GRAFANA_TOKEN": "g"}))
	if err != nil {
		t.Fatal(err)
	}
	envs := cfg.Services["api"].Environments
	if b := envs["production"].Alerts; b.Source.Type != SourceGrafana || b.Selector.Text != `{service="api"}` {
		t.Errorf("grafana alerts = %+v", b)
	}
	if b := envs["production"].Alerts; b.LokiRuler != nil {
		t.Errorf("grafana alerts with a Loki ruler: %+v", b.LokiRuler)
	}
	if b := envs["staging"].Alerts; b.Source.Type != SourcePrometheus || len(b.Selector.Matchers) != 1 || b.LokiRuler != cfg.Sources["loki"] {
		t.Errorf("prometheus alerts = %+v", b)
	}
	if caps := envs["production"].Capabilities(); len(caps) != 1 || caps[0] != api.CapabilityAlerts {
		t.Errorf("capabilities = %v", caps)
	}
}

func TestParseAlertErrors(t *testing.T) {
	tests := []struct {
		name    string
		replace [2]string
		want    string
	}{
		{"unscoped selector", [2]string{`'{service="api"}'`, `'{service!="billing"}'`}, "must contain an = or =~ matcher that rejects the empty value"},
		{"selector that matches empty", [2]string{`'{job=~"api-.+"}'`, `'{job=~".*"}'`}, "must contain an = or =~ matcher"},
		{"missing selector", [2]string{`alerts: { source: grafana, selector: '{service="api"}' }`, `alerts: { source: grafana }`}, "production.alerts.selector"},
		{"metric name matcher", [2]string{`'{job=~"api-.+"}'`, `'{job=~"api-.+", __name__="ALERTS"}'`}, "alerts.selector: must not match the metric name"},
		{"extra field", [2]string{`alerts: { source: grafana, selector: '{service="api"}' }`, `alerts: { source: grafana, selector: '{service="api"}', script: w }`}, "alerts.script is not allowed for grafana sources"},
		{"grafana as metrics source", [2]string{`alerts: { source: prom, selector: '{job=~"api-.+"}', loki_source: loki }`, `metrics: { source: grafana, selector: '{job="api"}' }`}, "expected prometheus, cloudflare or aws"},
		{"grafana without url", [2]string{"    url: https://grafana.example\n", ""}, "sources.grafana.url"},
		{"loki_source of another type", [2]string{"loki_source: loki", "loki_source: prom"}, `staging.alerts.loki_source: source "prom" has type prometheus, expected loki`},
		{"unknown loki_source", [2]string{"loki_source: loki", "loki_source: logs"}, `staging.alerts.loki_source: unknown source "logs"`},
		{"loki_source on logs", [2]string{`alerts: { source: grafana, selector: '{service="api"}' }`, `logs: { source: loki, selector: '{app="api"}', loki_source: loki }`}, "logs.loki_source is not allowed for loki sources"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if !strings.Contains(alertsConfig, tt.replace[0]) {
				t.Fatalf("replacement %q not found", tt.replace[0])
			}
			_, err := Parse([]byte(strings.Replace(alertsConfig, tt.replace[0], tt.replace[1], 1)), env(map[string]string{"GRAFANA_TOKEN": "g"}))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want containing %q", err, tt.want)
			}
		})
	}
}

func TestParseSentryTraces(t *testing.T) {
	input := strings.Replace(validConfig, "        signals:\n", "            traces: { source: sentry, project: api, environment: production }\n        signals:\n", 1)
	cfg, err := Parse([]byte(input), env(validEnv()))
	if err != nil {
		t.Fatal(err)
	}
	b := cfg.Services["api"].Environments["production"].Traces
	if b.Project != "api" || b.Environment != "production" || b.Dialect() != api.DialectSentrySearch {
		t.Errorf("sentry traces = %+v", b)
	}

	tests := []struct {
		binding string
		want    string
	}{
		{"{ source: sentry, project: api }", "traces.environment is required for sentry sources"},
		{"{ source: sentry, environment: production }", "traces.project is required for sentry sources"},
		{"{ source: sentry, project: api, environment: production, service: api }", "traces.service is not allowed for sentry sources"},
		{"{ source: loki, project: api, environment: production }", "expected tempo, cloudflare or sentry"},
	}
	for _, tt := range tests {
		t.Run(tt.binding, func(t *testing.T) {
			input := strings.Replace(validConfig, "        signals:\n", "            traces: "+tt.binding+"\n        signals:\n", 1)
			_, err := Parse([]byte(input), env(validEnv()))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want containing %q", err, tt.want)
			}
		})
	}
}

const dataConfig = `
sources:
  content:
    type: contember
    url: https://api.example.com
    auth: { type: bearer, token: "${CONTEMBER_TOKEN}" }
projects:
  shop:
    services:
      shop:
        environments:
          production:
            data:
              source: content
              project: shop
              entities: [Order, Customer]
              allow_fields: { Order: [id, total] }
              deny_fields: ["*.email", Customer.phone]
limits:
  data_max_rows: 100
`

func TestParseData(t *testing.T) {
	cfg, err := Parse([]byte(dataConfig), env(map[string]string{"CONTEMBER_TOKEN": "key"}))
	if err != nil {
		t.Fatal(err)
	}
	data := cfg.Services["shop"].Environments["production"].Data
	if data.Project != "shop" || data.Stage != "live" || len(data.Entities) != 2 || !slices.Equal(data.AllowFields["Order"], []string{"id", "total"}) || len(data.DenyFields) != 2 || data.Source.Auth.Token != "key" {
		t.Errorf("data binding = %+v", data)
	}
	if data.Dialect() != api.DialectContemberGraphQL {
		t.Errorf("dialect = %s", data.Dialect())
	}
	if caps := cfg.Services["shop"].Environments["production"].Capabilities(); len(caps) != 1 || caps[0] != api.CapabilityData {
		t.Errorf("capabilities = %v", caps)
	}
	if cfg.Limits.DataMaxRows != 100 || cfg.Limits.DataMaxDepth != DefaultLimits.DataMaxDepth {
		t.Errorf("limits = %+v", cfg.Limits)
	}
}

func TestParseDataErrors(t *testing.T) {
	tests := []struct {
		name    string
		replace [2]string
		want    string
	}{
		{"auth not bearer", [2]string{`auth: { type: bearer, token: "${CONTEMBER_TOKEN}" }`, `auth: { type: none }`}, "auth must be bearer for contember sources"},
		{"missing url", [2]string{"url: https://api.example.com", ""}, "invalid URL"},
		{"missing project", [2]string{"project: shop", ""}, "project must be a Contember project slug"},
		{"bad stage", [2]string{"project: shop", "project: shop\n              stage: Live!"}, "stage must be a Contember stage slug"},
		{"bad entity", [2]string{"[Order, Customer]", "[Order, Order]"}, "must be a unique entity name"},
		{"allow_fields of an unlisted entity", [2]string{"[Order, Customer]", "[Customer]"}, `allow_fields: "Order" must be listed in entities`},
		{"allow_fields without entities", [2]string{"entities: [Order, Customer]", ""}, `allow_fields: "Order" must be listed in entities`},
		{"empty allow_fields", [2]string{"{ Order: [id, total] }", "{}"}, "allow_fields must map at least one entity"},
		{"blank allow_fields", [2]string{"{ Order: [id, total] }", ""}, "allow_fields must map at least one entity"},
		{"allow_fields as a list", [2]string{"{ Order: [id, total] }", "[Order.id]"}, "allow_fields must map at least one entity"},
		{"empty field allow list", [2]string{"[id, total]", "[]"}, "allow_fields.Order must list at least one field"},
		{"missing field allow list", [2]string{"Order: [id, total]", "Order:"}, "allow_fields.Order must list at least one field"},
		{"bad allowed field", [2]string{"[id, total]", "[Order.id]"}, "must be a unique field name"},
		{"duplicate allowed field", [2]string{"[id, total]", "[id, id]"}, "must be a unique field name"},
		{"bad deny field", [2]string{"Customer.phone", "phone"}, "must be Entity.field or *.field"},
		{"wrong source type", [2]string{"type: contember", "type: loki"}, "expected contember"},
		{"data limit", [2]string{"data_max_rows: 100", "data_max_rows: 0"}, "data_max_rows must be positive"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			input := strings.Replace(dataConfig, tt.replace[0], tt.replace[1], 1)
			_, err := Parse([]byte(input), env(map[string]string{"CONTEMBER_TOKEN": "key"}))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want containing %q", err, tt.want)
			}
		})
	}
}

const sqlDataConfig = `
identity: { issuer: https://sonda.example.com }
sources:
  aws: { type: aws, region: eu-west-1 }
projects:
  shop:
    services:
      shop-db:
        environments:
          production:
            data: { source: aws, sql_function: shop-sql-relay, database: shop }
`

func TestParseSQLData(t *testing.T) {
	cfg, err := Parse([]byte(sqlDataConfig), env(nil))
	if err != nil {
		t.Fatal(err)
	}
	data := cfg.Services["shop-db"].Environments["production"].Data
	if data.SQLFunction != "shop-sql-relay" || data.Database != "shop" || data.Dialect() != api.DialectPostgresSQL {
		t.Errorf("data binding = %+v, dialect %s", data, data.Dialect())
	}
}

func TestParseSQLDataErrors(t *testing.T) {
	tests := []struct {
		name    string
		replace [2]string
		want    string
	}{
		{"no identity", [2]string{"identity: { issuer: https://sonda.example.com }", ""}, "needs the identity section"},
		{"function ARN", [2]string{"sql_function: shop-sql-relay", "sql_function: arn:aws:lambda:eu-west-1:123456789012:function:shop"}, "must be a Lambda function name"},
		{"no function", [2]string{"sql_function: shop-sql-relay, ", ""}, "must be a Lambda function name"},
		{"no database", [2]string{", database: shop", ""}, "database must be a database name"},
		{"contember fields", [2]string{"database: shop", "database: shop, project: shop"}, "belong to a contember source"},
		{"sql fields on contember", [2]string{"aws: { type: aws, region: eu-west-1 }", "aws: { type: contember, url: https://api.example.com, auth: { type: bearer, token: x } }"}, "belong to an aws source"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			input := strings.Replace(sqlDataConfig, tt.replace[0], tt.replace[1], 1)
			_, err := Parse([]byte(input), env(nil))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want containing %q", err, tt.want)
			}
		})
	}
}

func TestParseSignalsNamedLikePerformanceInsights(t *testing.T) {
	custom := strings.Replace(backendsConfig, "namespace: AWS/RDS, dimensions: { DBClusterIdentifier: engine } }", "namespace: MyApp, dimensions: { Service: api } }", 1)
	custom = strings.Replace(custom, "{ metric: CPUUtilization, stat: p99 }", "{ metric: db.client.operation.duration, stat: p99 }", 1)
	cfg, err := Parse([]byte(custom), env(backendsEnv()))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Services["db"].Signals["cpu"].Query; got != `{"metric":"db.client.operation.duration","stat":"p99"}` {
		t.Errorf("custom signal = %s", got)
	}

	instances := strings.Replace(backendsConfig, "{ DBClusterIdentifier: engine }", "{ DBInstanceIdentifier: [engine-1, engine-2] }", 1)
	instances = strings.Replace(instances, "{ metric: CPUUtilization, stat: p99 }", "{ metric: db.load.avg, by: db.wait_event, dimensions: { DBInstanceIdentifier: engine-1 } }", 1)
	if _, err := Parse([]byte(instances), env(backendsEnv())); err != nil {
		t.Errorf("grouped signal of one instance: %v", err)
	}
}

const r2Config = `
sources:
  cf:
    type: cloudflare
    account_id: 0123456789abcdef0123456789abcdef
    auth: { type: bearer, token: "${CF_TOKEN}" }
    r2: { access_key_id: key-id, secret_access_key: "${R2_SECRET}" }
projects:
  deploy:
    services:
      run-logs:
        environments:
          production:
            logs: { source: cf, bucket: example-run-logs, prefix: runs/ }
      deploy-runner:
        environments:
          production:
            workflows: { source: cf, script: deploy-runner }
`

func r2Env() map[string]string {
	return map[string]string{"CF_TOKEN": "cf-secret", "R2_SECRET": "r2-secret"}
}

func TestParseR2LogsAndWorkflows(t *testing.T) {
	cfg, err := Parse([]byte(r2Config), env(r2Env()))
	if err != nil {
		t.Fatal(err)
	}
	r2 := cfg.Sources["cf"].R2
	if r2 == nil || r2.AccessKeyID != "key-id" || r2.SecretAccessKey != "r2-secret" || r2.Endpoint != "https://0123456789abcdef0123456789abcdef.r2.cloudflarestorage.com" {
		t.Errorf("r2 = %+v", r2)
	}
	logs := cfg.Services["run-logs"].Environments["production"].Logs
	if logs.R2 == nil || *logs.R2 != (R2Logs{Bucket: "example-run-logs", Prefix: "runs/"}) || logs.Script != "" || logs.Dialect() != api.DialectR2Object {
		t.Errorf("logs = %+v, dialect %s", logs, logs.Dialect())
	}
	runner := cfg.Services["deploy-runner"].Environments["production"]
	if runner.Workflows == nil || runner.Workflows.Script != "deploy-runner" || !slices.Equal(runner.Capabilities(), []api.Capability{api.CapabilityWorkflows}) {
		t.Errorf("workflows = %+v, capabilities %v", runner.Workflows, runner.Capabilities())
	}
	if len(cfg.Warnings) != 0 {
		t.Errorf("warnings = %v", cfg.Warnings)
	}
}

func TestParseR2SecretFromFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "r2")
	if err := os.WriteFile(path, []byte("from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Parse([]byte(r2Config), env(map[string]string{"CF_TOKEN": "t", "R2_SECRET_FILE": path}))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Sources["cf"].R2.SecretAccessKey; got != "from-file" {
		t.Errorf("secret = %q", got)
	}
}

func TestParseR2SecretInFileWarns(t *testing.T) {
	text := strings.Replace(r2Config, `secret_access_key: "${R2_SECRET}"`, "secret_access_key: plain-secret", 1)
	cfg, err := Parse([]byte(text), env(r2Env()))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(cfg.Warnings, "\n"); !strings.Contains(got, "sources.cf.r2.secret_access_key is written in the config file") || strings.Contains(got, "plain-secret") {
		t.Errorf("warnings = %q", got)
	}
}

func TestParseR2AndWorkflowsRejections(t *testing.T) {
	r2Block := `    r2: { access_key_id: key-id, secret_access_key: "${R2_SECRET}" }` + "\n"
	logs := "logs: { source: cf, bucket: example-run-logs, prefix: runs/ }"
	tests := []struct {
		name    string
		replace [2]string
		want    string
	}{
		{"bucket without the r2 block", [2]string{r2Block, ""}, "logs.bucket requires the r2 block"},
		{"script and bucket", [2]string{logs, "logs: { source: cf, script: deploy-runner, bucket: example-run-logs, prefix: runs/ }"}, "set exactly one of script (Workers Observability) or bucket (R2 objects)"},
		{"missing prefix", [2]string{logs, "logs: { source: cf, bucket: example-run-logs }"}, `logs.prefix: "" must be a key prefix`},
		{"prefix without bucket", [2]string{logs, "logs: { source: cf, prefix: runs/ }"}, `logs.bucket: "" must be an R2 bucket name`},
		{"prefix without trailing slash", [2]string{"prefix: runs/", "prefix: runs"}, `logs.prefix: "runs" must be a key prefix`},
		{"prefix with leading slash", [2]string{"prefix: runs/", "prefix: /runs/"}, `logs.prefix: "/runs/" must be a key prefix`},
		{"prefix with ..", [2]string{"prefix: runs/", "prefix: runs/../"}, `logs.prefix: "runs/../" must be a key prefix`},
		{"prefix with dots in a name", [2]string{"prefix: runs/", "prefix: a..b/"}, `logs.prefix: "a..b/" must be a key prefix`},
		{"prefix with . segment", [2]string{"prefix: runs/", "prefix: runs/./"}, `logs.prefix: "runs/./" must be a key prefix`},
		{"prefix with *", [2]string{"prefix: runs/", "prefix: runs/*/"}, `logs.prefix: "runs/*/" must be a key prefix`},
		{"prefix with an empty segment", [2]string{"prefix: runs/", "prefix: runs//"}, `logs.prefix: "runs//" must be a key prefix`},
		{"invalid bucket", [2]string{"bucket: example-run-logs", "bucket: Example_Logs"}, `logs.bucket: "Example_Logs" must be an R2 bucket name`},
		{"r2 without a secret", [2]string{`secret_access_key: "${R2_SECRET}"`, `secret_access_key: ""`}, "sources.cf.r2: access_key_id and secret_access_key are required"},
		{"r2 with an account ID that is no hex ID", [2]string{"account_id: 0123456789abcdef0123456789abcdef", "account_id: acc.example.com"}, "sources.cf.r2 requires account_id to be a Cloudflare account ID"},
		{"r2 on another source type", [2]string{"projects:", "  loki: { type: loki, url: http://loki:3100, r2: { access_key_id: a, secret_access_key: b } }\nprojects:"}, "sources.loki.r2 is allowed only for cloudflare sources"},
		{"workflows without script", [2]string{"workflows: { source: cf, script: deploy-runner }", "workflows: { source: cf }"}, "workflows.script is required for cloudflare sources"},
		{"workflows with a bucket", [2]string{"workflows: { source: cf, script: deploy-runner }", "workflows: { source: cf, script: deploy-runner, bucket: example-run-logs }"}, "workflows.bucket is not allowed for cloudflare sources"},
		{"workflows on another source", [2]string{"workflows: { source: cf, script: deploy-runner }", "workflows: { source: loki, script: deploy-runner }\n            logs: { source: loki, selector: '{app=\"x\"}' }"}, "workflows.source: source \"loki\" has type loki, expected cloudflare"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			text := r2Config
			if tt.name == "workflows on another source" {
				text = strings.Replace(text, "projects:", "  loki: { type: loki, url: http://loki:3100 }\nprojects:", 1)
			}
			if !strings.Contains(text, tt.replace[0]) {
				t.Fatalf("replacement %q not found", tt.replace[0])
			}
			_, err := Parse([]byte(strings.Replace(text, tt.replace[0], tt.replace[1], 1)), env(r2Env()))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want containing %q", err, tt.want)
			}
		})
	}
}

func TestParseCosts(t *testing.T) {
	cfg, err := Parse([]byte(`
sources:
  aws: { type: aws, region: eu-central-1 }
projects:
  platform:
    services:
      account:
        environments:
          production:
            costs: { source: aws }
`), env(nil))
	if err != nil {
		t.Fatal(err)
	}
	e := cfg.Services["account"].Environments["production"]
	if got := e.Capabilities(); !slices.Equal(got, []api.Capability{api.CapabilityCosts}) || e.Costs.Source.Name != "aws" {
		t.Errorf("capabilities = %v", got)
	}
}

func TestParseAudit(t *testing.T) {
	const base = `
sources:
  aws: { type: aws, region: eu-central-1 }
  loki: { type: loki, url: "http://loki:3100" }
projects:
  platform:
    services:
      account:
        environments:
          production:
            audit: AUDIT
`
	cfg, err := Parse([]byte(strings.Replace(base, "AUDIT", "{ source: aws }", 1)), env(nil))
	if err != nil {
		t.Fatal(err)
	}
	e := cfg.Services["account"].Environments["production"]
	if got := e.Capabilities(); !slices.Equal(got, []api.Capability{api.CapabilityAudit}) || e.Audit.Source.Name != "aws" || e.Costs != nil {
		t.Errorf("capabilities = %v, binding = %+v", got, e.Audit)
	}
	for binding, want := range map[string]string{
		"{ source: loki }":                      "expected aws",
		"{ source: aws, log_groups: [/a] }":     "field log_groups not found",
		"{ source: aws, regions: [us-east-1] }": "field regions not found",
	} {
		if _, err := Parse([]byte(strings.Replace(base, "AUDIT", binding, 1)), env(nil)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error = %v, want containing %q", binding, err, want)
		}
	}
}
