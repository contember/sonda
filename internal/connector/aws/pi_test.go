package aws

import (
	"context"
	"slices"
	"testing"
	"time"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch"
	cwtypes "github.com/aws/aws-sdk-go-v2/service/cloudwatch/types"
	"github.com/aws/aws-sdk-go-v2/service/pi"
	pitypes "github.com/aws/aws-sdk-go-v2/service/pi/types"
	rdstypes "github.com/aws/aws-sdk-go-v2/service/rds/types"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/config"
	"github.com/contember/sonda/internal/identities"
	"github.com/contember/sonda/internal/policy"
)

func instancesScope(t *testing.T) (*config.Config, authz.CloudWatchMetricScope) {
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
            metrics: { source: aws, namespace: AWS/RDS, dimensions: { DBInstanceIdentifier: [db-1, db-2] } }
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
	return cfg, cw
}

func TestMetricDataOneSeriesPerInstance(t *testing.T) {
	cfg, scope := instancesScope(t)
	metrics := &fakeMetrics{dataPages: []*cloudwatch.GetMetricDataOutput{{MetricDataResults: []cwtypes.MetricDataResult{
		{Id: sdkaws.String("m1"), StatusCode: cwtypes.StatusCodeComplete, Timestamps: []time.Time{at(0)}, Values: []float64{2}},
		{Id: sdkaws.String("m0"), StatusCode: cwtypes.StatusCodeComplete, Timestamps: []time.Time{at(0)}, Values: []float64{1}},
	}}}}
	c := testClient(cfg, nil, metrics)
	matrix, _, err := c.MetricData(context.Background(), mustMetric(t, scope, `{"metric":"DBLoad","stat":"Average"}`), testRange, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	queries := metrics.dataInputs[0].MetricDataQueries
	if len(queries) != 2 || *queries[0].Id != "m0" || *queries[0].MetricStat.Metric.Dimensions[0].Value != "db-1" || *queries[1].MetricStat.Metric.Dimensions[0].Value != "db-2" {
		t.Fatalf("queries = %+v", queries)
	}
	if len(matrix) != 2 || matrix[0].Metric["DBInstanceIdentifier"] != "db-1" || matrix[0].Values[0].Value != 1 || matrix[1].Metric["DBInstanceIdentifier"] != "db-2" || matrix[1].Values[0].Value != 2 {
		t.Errorf("matrix = %v", matrix)
	}

	metrics = &fakeMetrics{dataPages: []*cloudwatch.GetMetricDataOutput{{MetricDataResults: []cwtypes.MetricDataResult{{Id: sdkaws.String("m7"), StatusCode: cwtypes.StatusCodeComplete}}}}}
	_, _, err = testClient(cfg, nil, metrics).MetricData(context.Background(), mustMetric(t, scope, `{"metric":"DBLoad","stat":"Average"}`), testRange, time.Minute)
	if e, ok := apierr.As(err); !ok || e.Code != api.CodeUpstreamError {
		t.Errorf("unknown result ID: err = %v", err)
	}
}

func TestMetricNamesOfEveryInstance(t *testing.T) {
	cfg, scope := instancesScope(t)
	metric := func(name string) cwtypes.Metric { return cwtypes.Metric{MetricName: sdkaws.String(name)} }
	metrics := &fakeMetrics{listPages: []*cloudwatch.ListMetricsOutput{
		{Metrics: []cwtypes.Metric{metric("DBLoad")}},
		{Metrics: []cwtypes.Metric{metric("AuroraReplicaLag"), metric("DBLoad")}},
	}}
	names, err := testClient(cfg, nil, metrics).MetricNames(context.Background(), scope)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(names, []string{"AuroraReplicaLag", "DBLoad"}) || len(metrics.listInputs) != 2 || *metrics.listInputs[1].Dimensions[0].Value != "db-2" {
		t.Errorf("names = %v, inputs = %+v", names, metrics.listInputs)
	}
}

type fakePI struct {
	inputs []pi.GetResourceMetricsInput
	out    map[string]*pi.GetResourceMetricsOutput
}

func (f *fakePI) GetResourceMetrics(_ context.Context, in *pi.GetResourceMetricsInput, _ ...func(*pi.Options)) (*pi.GetResourceMetricsOutput, error) {
	f.inputs = append(f.inputs, *in)
	return f.out[*in.Identifier], nil
}

func TestPerformanceInsightsTopSQL(t *testing.T) {
	cfg, scope := instancesScope(t)
	point := func(minute int, v float64) pitypes.DataPoint {
		return pitypes.DataPoint{Timestamp: sdkaws.Time(at(minute)), Value: sdkaws.Float64(v)}
	}
	fake := &fakePI{out: map[string]*pi.GetResourceMetricsOutput{
		"db-RES1": {MetricList: []pitypes.MetricKeyDataPoints{
			{Key: &pitypes.ResponseResourceMetricKey{Metric: sdkaws.String("db.load.avg")}, DataPoints: []pitypes.DataPoint{point(0, 3)}},
			{Key: &pitypes.ResponseResourceMetricKey{Metric: sdkaws.String("db.load.avg"), Dimensions: map[string]string{"db.sql_tokenized.statement": "SELECT ? FROM t", "db.sql_tokenized.id": "A1"}},
				DataPoints: []pitypes.DataPoint{point(0, 2), {Timestamp: sdkaws.Time(at(5))}}},
		}},
	}}
	c := testClient(cfg, nil, nil)
	c.pi = fake
	c.rds = &fakeResources{instances: []rdstypes.DBInstance{
		{DBInstanceIdentifier: sdkaws.String("db-2"), DbiResourceId: sdkaws.String("db-RES2"), PerformanceInsightsEnabled: sdkaws.Bool(true)},
		{DBInstanceIdentifier: sdkaws.String("db-1"), DbiResourceId: sdkaws.String("db-RES1"), PerformanceInsightsEnabled: sdkaws.Bool(true)},
	}}
	q, err := policy.ScopePerformanceInsights(scope, `{"metric":"db.load.avg","by":"db.sql_tokenized","limit":5,"dimensions":{"DBInstanceIdentifier":"db-1"}}`)
	if err != nil {
		t.Fatal(err)
	}
	matrix, used, err := c.PerformanceInsights(context.Background(), q, testRange, 90*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if used != 5*time.Minute || len(fake.inputs) != 1 {
		t.Fatalf("period = %s, inputs = %d", used, len(fake.inputs))
	}
	in := fake.inputs[0]
	group := in.MetricQueries[0].GroupBy
	if *in.Identifier != "db-RES1" || in.ServiceType != pitypes.ServiceTypeRds || *in.PeriodInSeconds != 300 || *group.Group != "db.sql_tokenized" || *group.Limit != 5 ||
		!slices.Equal(group.Dimensions, []string{"db.sql_tokenized.id", "db.sql_tokenized.statement"}) {
		t.Errorf("input = %+v, group = %+v", in, group)
	}
	if len(matrix) != 2 || matrix[0].Metric["DBInstanceIdentifier"] != "db-1" || matrix[1].Metric["db.sql_tokenized.statement"] != "SELECT ? FROM t" || len(matrix[1].Values) != 1 {
		t.Errorf("matrix = %v", matrix)
	}

	c.rds = &fakeResources{instances: []rdstypes.DBInstance{{DBInstanceIdentifier: sdkaws.String("db-1"), PerformanceInsightsEnabled: sdkaws.Bool(false)}}}
	_, _, err = c.PerformanceInsights(context.Background(), q, testRange, time.Minute)
	if e, ok := apierr.As(err); !ok || e.Code != api.CodeInvalidQuery {
		t.Errorf("disabled: err = %v", err)
	}
}
