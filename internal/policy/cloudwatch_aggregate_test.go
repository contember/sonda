package policy

import (
	"slices"
	"strings"
	"testing"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/config"
	"github.com/contember/sonda/internal/identities"
)

// aggregateScope is a binding of web firewall logs, whose events hold end users' IP addresses
// and request headers, opened for statistics over a few fields.
func aggregateScope(t *testing.T) authz.LogGroupScope {
	t.Helper()
	cfg, err := config.Parse([]byte(`
sources:
  aws: { type: aws, region: eu-west-1 }
projects:
  edge:
    services:
      firewall:
        environments:
          production:
            logs:
              source: aws
              log_groups: [aws-waf-logs-example]
              aggregate_fields: [action, httpRequest.country, terminatingRuleId, labels.*.name, ruleGroupList.*.terminatingRule.ruleId]
`), func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	a := authz.New(cfg, nil)
	identity := &authz.Identity{Name: "agent", Grants: []identities.Grant{
		{Project: "edge", Environment: "production", Capability: api.CapabilityLogs},
	}}
	logScope, err := a.LogScope(identity, "firewall", "production")
	if err != nil {
		t.Fatal(err)
	}
	scope, ok := logScope.CloudWatch()
	if !ok {
		t.Fatal("not a CloudWatch scope")
	}
	return scope
}

func TestScopeInsightsAggregateAllows(t *testing.T) {
	scope := aggregateScope(t)
	for _, in := range []string{
		`stats count(*) by action`,
		`stats count(*) by bin(5m), action`,
		"filter action = \"BLOCK\" | stats count(*) as hits by `httpRequest.country` | sort hits desc | limit 20",
		`filter labels.0.name like /bot/ | stats count(*) by labels.0.name, ruleGroupList.12.terminatingRule.ruleId`,
		`filter @timestamp > 0 and not ispresent(terminatingRuleId) | stats count_distinct(action) as n, latest(@timestamp) as last by httpRequest.country | display httpRequest.country, n, last`,
		`stats count(*) as hits by action | filter hits > 10 | sort hits desc`,
		`sort @timestamp desc | limit 100 | stats count(*) by action`,
		"stats count(*) as `blocked requests` by action | sort `blocked requests` desc",
		`stats COUNT(*) as n, sum(httpRequest.country * 2) by action, isValidIpV4(action)`,
	} {
		q, err := ScopeInsights(scope, in)
		if err != nil {
			t.Errorf("%q: %v", in, err)
			continue
		}
		if !q.Aggregates() {
			t.Errorf("%q: not an aggregate", in)
		}
	}
}

func TestScopeInsightsAggregateRefuses(t *testing.T) {
	scope := aggregateScope(t)
	tests := []struct{ in, reason string }{
		{`fields @timestamp, @message | limit 10`, "command fields"},
		{`fields @message | stats count(*) by action`, "command fields"},
		{`filter action = "BLOCK"`, "needs a stats stage"},
		{`filter action = "BLOCK" | sort @timestamp desc | display action, @timestamp`, "needs a stats stage"},
		{`stats count(*) by @message`, "field @message"},
		{"stats count(*) by @`message`", "field @message"},
		{`stats latest(@message) by action`, "field @message"},
		{`stats count(*) by action | display @logStream`, "field @logStream"},
		// A filter on another field answers whether some event holds a value.
		{`filter httpRequest.clientIp = "192.0.2.1" | stats count(*) by action`, "field httpRequest.clientIp"},
		{`filter httpRequest.headers.0.value like /secret/ | stats count(*)`, "field httpRequest.headers.0.value"},
		{`filter @message like /192\.0\.2\.1/ | stats count(*)`, "field @message"},
		{"filter `httpRequest.clientIp` = \"192.0.2.1\" | stats count(*)", "field httpRequest.clientIp"},
		{"stats count(*) by `httpRequest.clientIp`", "field httpRequest.clientIp"},
		{`stats count(*) by action, httpRequest.clientIp`, "field httpRequest.clientIp"},
		{`stats count_distinct(httpRequest.clientIp) by action`, "field httpRequest.clientIp"},
		{`stats count(*) by substr(httpRequest.clientIp, 0, 3)`, "field httpRequest.clientIp"},
		// An alias stands for the stats result only after its stats stage.
		{`filter clientIp = "192.0.2.1" | stats count(*) as clientIp by action`, "field clientIp"},
		{`stats count(*) as clientIp, count_distinct(clientIp) by action`, "field clientIp"},
		{`stats count(*) as clientIp by clientIp`, "field clientIp"},
		{`stats count(*) as @message by action | display @message`, "alias @message"},
		// Matching is exact: case, array index and nesting.
		{`stats count(*) by Action`, "field Action"},
		{`stats count(*) by ACTION`, "field ACTION"},
		{`stats count(*) by labels.x.name`, "field labels.x.name"},
		{`stats count(*) by labels.name`, "field labels.name"},
		{`stats count(*) by labels.0.name.extra`, "field labels.0.name.extra"},
		{`stats count(*) by httpRequest`, "field httpRequest"},
		// Keywords out of their place are fields.
		{`filter desc = "x" | stats count(*)`, "field desc"},
		{`filter in = "x" | stats count(*)`, "field in"},
		{`stats count(*) by action | sort by`, "field by"},
		// A word with a leading digit that is not a number or duration.
		{`filter 5xx = 1 | stats count(*)`, "field 5xx"},
		// Commands that return, extract or reshape raw events.
		{`parse @message /ip=(?<ip>\S+)/ | stats count(*) by ip`, "command parse"},
		{`stats count(*) by action | fields action`, "command fields"},
		{`dedup action | stats count(*)`, "command dedup"},
		{`pattern @message | stats count(*)`, "command pattern"},
		{`unnest labels into l | stats count(*)`, "command unnest"},
		{`filterindex action = "BLOCK" | stats count(*)`, "command filterindex"},
		{`stats count(*) by action | diff`, "command diff"},
		{`stats count(*) by action | anomaly`, "command anomaly"},
		// '*' may stand for every field.
		{`stats latest(*) by action`, "* is allowed only"},
		{`stats earliest(*) by action`, "* is allowed only"},
		{`stats sortsFirst(*), count_distinct(*) by action`, "* is allowed only"},
		{`display * | stats count(*) by action`, "* is allowed only"},
		{`stats count(*) by *`, "* is allowed only"},
		{`filter * | stats count(*)`, "* is allowed only"},
		{"stats count(* # x\n) by action", "* is allowed only"},
		// Only documented functions; an identifier before '(' may be a field.
		{`stats count(*) by clientIp (1)`, "function clientip"},
		{`stats count(*) by action, clientIp(action)`, "function clientip"},
		{`stats count(*) by jsonParse(action)`, "function jsonparse"},
		{`stats sum(action) as jsonParse(action) by action`, "function jsonparse"},
		// A "*" segment matches only an array index.
		{"stats count(*) by `labels.*.name`", "field labels.*.name"},
		// Subqueries.
		{`filter action in (filter httpRequest.clientIp = "192.0.2.1" | fields action) | stats count(*)`, "subqueries"},
		{`filter action in (fields action) | stats count(*)`, "subqueries"},
	}
	for _, tt := range tests {
		_, err := ScopeInsights(scope, tt.in)
		e, ok := apierr.As(err)
		if !ok || e.Code != api.CodeInvalidQuery {
			t.Errorf("%q: error = %v, want invalid_query", tt.in, err)
			continue
		}
		if !strings.Contains(e.Message, "aggregate-only") || !strings.Contains(e.Message, tt.reason) {
			t.Errorf("%q: error %q does not say %q", tt.in, e.Message, tt.reason)
		}
	}
}

func TestScopeInsightsAggregateKeepsQueryChecks(t *testing.T) {
	scope := aggregateScope(t)
	for _, in := range []string{
		`SOURCE logGroups() | stats count(*) by action`,
		`stats count(*) by action | join left=a right=b where a.id=b.id (SOURCE 'other')`,
		`filter action = unmask(action) | stats count(*)`,
	} {
		_, err := ScopeInsights(scope, in)
		wantCloudWatchCode(t, in, err, api.CodeInvalidQuery)
	}
}

func TestInsightsSearchRefusesAggregateScope(t *testing.T) {
	scope := aggregateScope(t)
	_, err := InsightsSearch(scope, LogFilter{Contains: []string{"x"}}, 10)
	e, ok := apierr.As(err)
	if !ok || e.Code != api.CodeInvalidRequest || !strings.Contains(e.Message, "aggregate-only") || !strings.Contains(e.Message, "logs query") {
		t.Errorf("error = %v", err)
	}
}

func TestInsightsFieldAllowed(t *testing.T) {
	scope := aggregateScope(t)
	var allowed []string
	for _, name := range []string{"@timestamp", "@message", "@logStream", "action", "Action", "httpRequest.country", "httpRequest.clientIp", "labels.0.name", "labels.17.name", "labels.x.name", "labels..name", "ruleGroupList.3.terminatingRule.ruleId"} {
		if InsightsFieldAllowed(scope, name) {
			allowed = append(allowed, name)
		}
	}
	want := []string{"@timestamp", "action", "httpRequest.country", "labels.0.name", "labels.17.name", "ruleGroupList.3.terminatingRule.ruleId"}
	if !slices.Equal(allowed, want) {
		t.Errorf("allowed = %q, want %q", allowed, want)
	}
	events, _ := cloudWatchScopes(t)
	if !InsightsFieldAllowed(events, "@message") {
		t.Error("a binding that returns events hides @message")
	}
}
