package policy

import (
	"strings"
	"testing"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/config"
	"github.com/contember/sonda/internal/identities"
)

// instanceScope binds the metrics of two DB instances.
func instanceScope(t *testing.T, dimensions string) authz.CloudWatchMetricScope {
	t.Helper()
	cfg, err := config.Parse([]byte(`
sources:
  aws: { type: aws, region: eu-west-1 }
projects:
  db:
    services:
      db:
        environments:
          production:
            metrics: { source: aws, namespace: AWS/RDS, dimensions: `+dimensions+` }
`), func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	identity := &authz.Identity{Name: "agent", Grants: []identities.Grant{{Project: "db", Environment: "production", Capability: api.CapabilityMetrics}}}
	scope, err := authz.New(cfg, nil).MetricScope(identity, "db", "production")
	if err != nil {
		t.Fatal(err)
	}
	cw, _ := scope.CloudWatch()
	return cw
}

func TestCloudWatchMetricOneSeriesPerInstance(t *testing.T) {
	scope := instanceScope(t, `{ DBInstanceIdentifier: [db-2, db-1] }`)
	m, err := ScopeCloudWatchMetric(scope, `{"metric":"DBLoad","stat":"Average"}`)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"namespace":"AWS/RDS","metric":"DBLoad","stat":"Average","series":[{"DBInstanceIdentifier":"db-2"},{"DBInstanceIdentifier":"db-1"}]}`; m.String() != want {
		t.Errorf("String() = %s, want %s", m, want)
	}

	m, err = ScopeCloudWatchMetric(scope, `{"metric":"DBLoad","stat":"Average","dimensions":{"DBInstanceIdentifier":"db-1"}}`)
	if err != nil || len(m.Series()) != 1 || m.Series()[0]["DBInstanceIdentifier"] != "db-1" {
		t.Errorf("narrowed = %v, %v", m, err)
	}

	_, err = ScopeCloudWatchMetric(scope, `{"metric":"DBLoad","stat":"Average","dimensions":{"DBInstanceIdentifier":"db-3"}}`)
	if e, ok := apierr.As(err); !ok || e.Code != api.CodeInvalidQuery || !strings.Contains(e.Message, `must be one of ["db-2" "db-1"]`) {
		t.Errorf("other instance: err = %v", err)
	}
	_, err = ScopeCloudWatchMetric(scope, `{"metric":"db.load.avg"}`)
	if e, ok := apierr.As(err); !ok || e.Code != api.CodeInvalidQuery {
		t.Errorf("Performance Insights metric as CloudWatch: err = %v", err)
	}
	if got := CloudWatchSeries(scope); len(got) != 2 {
		t.Errorf("series = %v", got)
	}
}

func TestScopePerformanceInsights(t *testing.T) {
	scope := instanceScope(t, `{ DBInstanceIdentifier: [db-1, db-2] }`)
	text := `{"metric":"db.load.avg","by":"db.sql_tokenized"}`
	if !IsPerformanceInsightsQuery(text) || IsPerformanceInsightsQuery(`{"metric":"DBLoad","stat":"Average"}`) {
		t.Error("IsPerformanceInsightsQuery")
	}
	q, err := ScopePerformanceInsights(scope, text)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"metric":"db.load.avg","by":"db.sql_tokenized","limit":10,"instances":["db-1","db-2"]}`; q.String() != want {
		t.Errorf("String() = %s, want %s", q, want)
	}
	q, err = ScopePerformanceInsights(scope, `{"metric":"db.load.avg","by":"db.wait_event","limit":3,"dimensions":{"DBInstanceIdentifier":"db-2"}}`)
	if err != nil || q.Limit() != 3 || q.Group() != "db.wait_event" || len(q.Instances()) != 1 || q.Instances()[0] != "db-2" {
		t.Errorf("narrowed = %v, %v", q, err)
	}

	for text, want := range map[string]string{
		`{"metric":"db.load.avg","by":"db.sql"}`:                             "unknown group",
		`{"metric":"db.load.avg","by":"db.host"}`:                            "unknown group",
		`{"metric":"db.load.avg","stat":"Average"}`:                          "has no stat",
		`{"metric":"db.load.avg","by":"db.user","limit":26}`:                 "limit must be 1 to 25",
		`{"metric":"os.cpuUtilization.total.avg","by":"db.user"}`:            "only to db.load",
		`{"metric":"db.load.avg","dimensions":{"Role":"WRITER"}}`:            "only the dimension DBInstanceIdentifier",
		`{"metric":"db.load.avg","dimensions":{"DBInstanceIdentifier":"x"}}`: "must be one of",
		`{"metric":"CPUUtilization","stat":"Average","by":"db.user"}`:        "only to Performance Insights",
	} {
		_, err := ScopePerformanceInsights(scope, text)
		if e, ok := apierr.As(err); !ok || e.Code != api.CodeInvalidQuery || !strings.Contains(e.Message, want) {
			t.Errorf("%s: err = %v, want containing %q", text, err, want)
		}
	}

	cluster := instanceScope(t, `{ DBClusterIdentifier: engine }`)
	if _, err := ScopePerformanceInsights(cluster, `{"metric":"db.load.avg"}`); err == nil || !strings.Contains(err.Error(), "only the DBInstanceIdentifier dimension") {
		t.Errorf("cluster binding: err = %v", err)
	}
}
