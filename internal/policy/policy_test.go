package policy

import (
	"math"
	"strings"
	"testing"
	"time"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/config"
	"github.com/contember/sonda/internal/identities"
)

func scopes(t *testing.T) (logs, metrics authz.SelectorScope) {
	t.Helper()
	cfg, err := config.Parse([]byte(`
sources:
  loki: { type: loki, url: "http://loki" }
  prom: { type: prometheus, url: "http://prom" }
projects:
  api:
    services:
      api:
        environments:
          production:
            logs: { source: loki, selector: '{app="api"}' }
            metrics: { source: prom, selector: '{job="api"}' }
`), func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	// Scopes need no authentication, so no identity store.
	a := authz.New(cfg, nil)
	identity := &authz.Identity{Name: "agent", Grants: []identities.Grant{
		{Project: "api", Environment: "production", Capability: api.CapabilityLogs},
		{Project: "api", Environment: "production", Capability: api.CapabilityMetrics},
	}}
	logScope, err := a.LogScope(identity, "api", "production")
	if err != nil {
		t.Fatal(err)
	}
	metricScope, err := a.MetricScope(identity, "api", "production")
	if err != nil {
		t.Fatal(err)
	}
	logs, _ = logScope.Loki()
	metrics, _ = metricScope.Prometheus()
	return logs, metrics
}

func TestScopePromQL(t *testing.T) {
	_, scope := scopes(t)
	tests := []struct{ in, want string }{
		{`up`, `up{job="api"}`},
		{`{__name__=~".+"}`, `{__name__=~".+",job="api"}`},
		{`up{job="billing"}`, `up{job="api",job="billing"}`},
		{`up{job=~".*"}`, `up{job="api",job=~".*"}`},
		{
			`sum(rate(x{job="api"}[5m])) or on() sum(rate(x{job="billing"}[5m]))`,
			`sum(rate(x{job="api"}[5m])) or on () sum(rate(x{job="api",job="billing"}[5m]))`,
		},
		{`max_over_time(rate(x[5m])[1h:1m])`, `max_over_time(rate(x{job="api"}[5m])[1h:1m])`},
		{`absent(x offset 1h)`, `absent(x{job="api"} offset 1h)`},
		{`label_replace(x, "job", "billing", "job", ".*")`, `label_replace(x{job="api"}, "job", "billing", "job", ".*")`},
		{`vector(1)`, `vector(1)`},
	}
	for _, tt := range tests {
		got, err := ScopePromQL(scope, tt.in)
		if err != nil {
			t.Errorf("%s: %v", tt.in, err)
			continue
		}
		if got.String() != tt.want {
			t.Errorf("%s:\n got  %s\n want %s", tt.in, got, tt.want)
		}
	}
}

func TestScopeLogQL(t *testing.T) {
	scope, _ := scopes(t)
	tests := []struct {
		in, want string
		metric   bool
	}{
		{`{level="error"}`, `{level="error", app="api"}`, false},
		{`{app=~".+"} | json | level="error"`, `{app=~".+", app="api"} | json | level="error"`, false},
		{
			`sum(count_over_time({app="api"}[5m])) / sum(count_over_time({app="billing"} |= "password" [5m]))`,
			`sum(count_over_time({app="api"}[5m])) / sum(count_over_time({app="billing", app="api"} |= "password" [5m]))`,
			true,
		},
		{`sum by (level) (rate({ns="x"} |= "timeout" [1m]))`, `sum by (level) (rate({ns="x", app="api"} |= "timeout" [1m]))`, true},
	}
	for _, tt := range tests {
		got, err := ScopeLogQL(scope, tt.in)
		if err != nil {
			t.Errorf("%s: %v", tt.in, err)
			continue
		}
		if got.String() != tt.want || got.IsMetric() != tt.metric {
			t.Errorf("%s:\n got  %s (metric=%v)\n want %s (metric=%v)", tt.in, got, got.IsMetric(), tt.want, tt.metric)
		}
	}
}

func TestInvalidQueries(t *testing.T) {
	logs, metrics := scopes(t)
	if _, err := ScopePromQL(metrics, `sum(`); !isCode(err, api.CodeInvalidQuery) {
		t.Errorf("PromQL: %v", err)
	}
	if _, err := ScopeLogQL(logs, `{app=}`); !isCode(err, api.CodeInvalidQuery) {
		t.Errorf("LogQL: %v", err)
	}
}

func TestLogSearchQuery(t *testing.T) {
	scope, _ := scopes(t)
	q, err := LogSearchQuery(scope, []string{`timeout "db"`}, `| json | level="error"`, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{app="api"} |= "timeout \"db\"" | json | level="error"`; q.String() != want {
		t.Errorf("got %s", q)
	}

	// A pipeline that smuggles in a second selector is still scoped.
	q, err = LogSearchQuery(scope, nil, `[5m])) or count_over_time({app="billing"}[5m]`, nil)
	if err == nil && !strings.Contains(q.String(), `{app="billing", app="api"}`) {
		t.Errorf("smuggled selector not scoped: %s", q)
	}

	where := []Where{{Field: "level", Value: "error"}, {Field: "user", Value: `x" or {app="billing"}`, Negate: true}}
	q, err = LogSearchQuery(scope, []string{"timeout"}, "| logfmt", where)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{app="api"} |= "timeout" | logfmt | level="error" | user!="x\" or {app=\"billing\"}"`; q.String() != want {
		t.Errorf("where query = %s", q)
	}
	for _, field := range []string{"@message", "$metadata.service", "http.method", "trace-id"} {
		if _, err := LogSearchQuery(scope, nil, "", []Where{{Field: field, Value: "x"}}); !isCode(err, api.CodeInvalidRequest) {
			t.Errorf("where field %q: %v", field, err)
		}
	}

	count, err := LogCountQuery(scope, mustLogQL(t, scope, `{level="error"}`), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if want := `sum(count_over_time({level="error", app="api"} [3600s]))`; count.String() != want {
		t.Errorf("count query = %s", count)
	}
}

func mustLogQL(t *testing.T, scope authz.SelectorScope, q string) LogQL {
	t.Helper()
	l, err := ScopeLogQL(scope, q)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestReadSpan(t *testing.T) {
	scope, _ := scopes(t)
	to := time.Date(2026, 10, 16, 12, 0, 0, 0, time.UTC)
	hour := api.TimeRange{From: to.Add(-time.Hour), To: to}
	unaligned := api.TimeRange{From: to.Add(-50 * time.Minute), To: to.Add(10 * time.Minute)}
	tests := []struct {
		query string
		want  time.Duration
	}{
		{`{level="error"} |= "[24h]"`, time.Hour},
		{`sum(count_over_time({level="error"} | json [24h]))`, 25 * time.Hour},
		{`sum(count_over_time({level="error"} /* [7d] */ [5m] offset 7d))`, time.Hour + 5*time.Minute},
		{`sum(rate({level="error"}[5m])) / sum(rate({}[1h]))`, 3*time.Hour + 5*time.Minute},
		{`vector(1)`, 0},
		{`rate({a="b"}[290y]) + rate({a="b"}[290y])`, math.MaxInt64},
	}
	for _, tt := range tests {
		if got := mustLogQL(t, scope, tt.query).ReadSpan(hour, 0); got != tt.want {
			t.Errorf("%s: reads %s, want %s", tt.query, got, tt.want)
		}
	}
	count := mustLogQL(t, scope, `count_over_time({a="b"}[1h])`)
	for _, tt := range []struct {
		name string
		r    api.TimeRange
		step time.Duration
		want time.Duration
	}{
		{"whole steps", hour, time.Hour, 2 * time.Hour},
		{"off whole steps", unaligned, time.Hour, 3 * time.Hour},
		{"huge step", unaligned, math.MaxInt64, math.MaxInt64},
	} {
		if got := count.ReadSpan(tt.r, tt.step); got != tt.want {
			t.Errorf("%s: reads %s, want %s", tt.name, got, tt.want)
		}
	}
}

func TestRange(t *testing.T) {
	now := time.Date(2026, 10, 16, 12, 0, 0, 0, time.UTC)
	future := now.Add(time.Hour)
	from := now.Add(-2 * time.Hour)

	r, err := Range(api.Window{Since: "1h"}, now, 24*time.Hour, time.Hour)
	if err != nil || r.From != now.Add(-time.Hour) || r.To != now {
		t.Errorf("since: %v %v", r, err)
	}
	r, err = Range(api.Window{From: &from, To: &future}, now, 24*time.Hour, time.Hour)
	if err != nil || r.To != now {
		t.Errorf("future to not capped: %v %v", r, err)
	}
	if _, err := Range(api.Window{Since: "2d"}, now, 24*time.Hour, time.Hour); !isCode(err, api.CodeLimitExceeded) {
		t.Errorf("max range: %v", err)
	}
	if _, err := Range(api.Window{Since: "soon"}, now, 24*time.Hour, time.Hour); !isCode(err, api.CodeInvalidRequest) {
		t.Errorf("invalid since: %v", err)
	}
}

func TestParseStep(t *testing.T) {
	r := api.TimeRange{From: time.Unix(0, 0), To: time.Unix(0, 0).Add(24 * time.Hour)}
	hour := api.TimeRange{From: r.From, To: r.From.Add(time.Hour)}
	// Without a step, the first round step within DefaultPoints points, also when the limit
	// allows more: 1m over an hour would give 61.
	for _, tt := range []struct {
		r         api.TimeRange
		maxPoints int
		want      time.Duration
	}{
		{r, 60, 30 * time.Minute},
		{r, 11000, 30 * time.Minute},
		{r, 10, 3 * time.Hour},
		{hour, 60, 2 * time.Minute},
	} {
		step, err := ParseStep("", tt.r, tt.maxPoints)
		if err != nil || step != tt.want || Points(tt.r.To.Sub(tt.r.From), step) > int64(min(DefaultPoints, tt.maxPoints)) {
			t.Errorf("auto step over %s with limit %d = %v, %v; want %v", tt.r.To.Sub(tt.r.From), tt.maxPoints, step, err, tt.want)
		}
	}
	if step, err := ParseStep("1h", r, 60); err != nil || step != time.Hour {
		t.Errorf("explicit step = %v, %v", step, err)
	}
	// A day at 1m gives 1441 samples: exactly at a limit of 1441, one over 1440.
	if step, err := ParseStep("1m", r, 1441); err != nil || step != time.Minute {
		t.Errorf("step at the limit = %v, %v", step, err)
	}
	_, err := ParseStep("1m", r, 1440)
	if !isCode(err, api.CodeLimitExceeded) || !strings.Contains(err.Error(), "step 1m over 1d gives 1441 points per series, more than the limit of 1440; use a step of at least 1m1s or a shorter range") {
		t.Errorf("one point over the limit: %v", err)
	}
	// The suggested step is the finest that passes, without rounding: 24m gives 61 points.
	_, err = ParseStep("1m", r, 60)
	if !strings.Contains(err.Error(), "gives 1441 points per series, more than the limit of 60; use a step of at least 24m1s") {
		t.Errorf("too fine step: %v", err)
	}
	if _, err := ParseStep("24m", r, 60); !isCode(err, api.CodeLimitExceeded) {
		t.Errorf("24m over a day with limit 60: %v", err)
	}
	if step, err := ParseStep("24m1s", r, 60); err != nil || step != 24*time.Minute+time.Second {
		t.Errorf("suggested step = %v, %v", step, err)
	}
	for _, raw := range []string{"soon", "0s", "500ms"} {
		if _, err := ParseStep(raw, r, 11000); !isCode(err, api.CodeInvalidRequest) {
			t.Errorf("step %q: %v", raw, err)
		}
	}
}

func TestMinStep(t *testing.T) {
	from := time.Unix(0, 0)
	for _, tt := range []struct {
		span      time.Duration
		maxPoints int
		want      time.Duration
	}{
		{24 * time.Hour, 60, 24*time.Minute + time.Second},
		{24 * time.Hour, 1441, time.Minute},
		{time.Hour + 500*time.Millisecond, 60, 61 * time.Second},
		{time.Minute, 11000, time.Second},
		{time.Hour, 1, time.Hour + time.Second},
	} {
		got := MinStep(api.TimeRange{From: from, To: from.Add(tt.span)}, tt.maxPoints)
		// The step passes and one second less does not.
		if got != tt.want || Points(tt.span, got) > int64(tt.maxPoints) || (got > time.Second && Points(tt.span, got-time.Second) <= int64(tt.maxPoints)) {
			t.Errorf("MinStep(%s, %d) = %v, want %v", tt.span, tt.maxPoints, got, tt.want)
		}
	}
}

func isCode(err error, code api.ErrorCode) bool {
	e, ok := apierr.As(err)
	return ok && e.Code == code
}
