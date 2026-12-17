package aws

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch"
	cwtypes "github.com/aws/aws-sdk-go-v2/service/cloudwatch/types"
	"github.com/aws/aws-sdk-go-v2/service/pi"
	pitypes "github.com/aws/aws-sdk-go-v2/service/pi/types"
	rdstypes "github.com/aws/aws-sdk-go-v2/service/rds/types"
	"github.com/aws/smithy-go"
	"github.com/prometheus/common/model"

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
	// pages are the responses by resource ID, chained with NextToken.
	pages     map[string][]pi.GetResourceMetricsOutput
	keyInputs []pi.DescribeDimensionKeysInput
	keyPages  []pi.DescribeDimensionKeysOutput
	err       error
}

func (f *fakePI) DescribeDimensionKeys(_ context.Context, in *pi.DescribeDimensionKeysInput, _ ...func(*pi.Options)) (*pi.DescribeDimensionKeysOutput, error) {
	f.keyInputs = append(f.keyInputs, *in)
	if f.err != nil {
		return nil, f.err
	}
	page := 0
	if in.NextToken != nil {
		page, _ = strconv.Atoi(*in.NextToken)
	}
	if page >= len(f.keyPages) {
		return &pi.DescribeDimensionKeysOutput{}, nil
	}
	out := f.keyPages[page]
	if page+1 < len(f.keyPages) {
		out.NextToken = sdkaws.String(strconv.Itoa(page + 1))
	}
	return &out, nil
}

func (f *fakePI) GetResourceMetrics(_ context.Context, in *pi.GetResourceMetricsInput, _ ...func(*pi.Options)) (*pi.GetResourceMetricsOutput, error) {
	f.inputs = append(f.inputs, *in)
	if f.err != nil {
		return nil, f.err
	}
	page := 0
	if in.NextToken != nil {
		page, _ = strconv.Atoi(*in.NextToken)
	}
	pages := f.pages[*in.Identifier]
	if page >= len(pages) {
		return &pi.GetResourceMetricsOutput{}, nil
	}
	out := pages[page]
	if page+1 < len(pages) {
		out.NextToken = sdkaws.String(strconv.Itoa(page + 1))
	}
	return &out, nil
}

func piPoint(minute int, v float64) pitypes.DataPoint {
	return pitypes.DataPoint{Timestamp: sdkaws.Time(at(minute)), Value: sdkaws.Float64(v)}
}

func TestPerformanceInsightsTopSQL(t *testing.T) {
	cfg, scope := instancesScope(t)
	fake := &fakePI{pages: map[string][]pi.GetResourceMetricsOutput{
		"db-RES1": {{MetricList: []pitypes.MetricKeyDataPoints{
			{Key: &pitypes.ResponseResourceMetricKey{Metric: sdkaws.String("db.load.avg")}, DataPoints: []pitypes.DataPoint{piPoint(0, 3)}},
			{Key: &pitypes.ResponseResourceMetricKey{Metric: sdkaws.String("db.load.avg"), Dimensions: map[string]string{"db.sql_tokenized.statement": "SELECT ? FROM t", "db.sql_tokenized.id": "A1"}},
				DataPoints: []pitypes.DataPoint{piPoint(0, 2), {Timestamp: sdkaws.Time(at(5))}}},
		}}},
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

// The group of database names is "db" with the dimension "db.name" in the Performance Insights
// API; a request must name them so, or AWS rejects it and IAM's pi:Dimensions cannot match.
func TestPerformanceInsightsByDatabase(t *testing.T) {
	cfg, scope := instancesScope(t)
	fake := &fakePI{pages: map[string][]pi.GetResourceMetricsOutput{
		"db-RES1": {{MetricList: []pitypes.MetricKeyDataPoints{
			{Key: &pitypes.ResponseResourceMetricKey{Metric: sdkaws.String("db.load.avg"), Dimensions: map[string]string{"db.name": "app_prod"}}, DataPoints: []pitypes.DataPoint{piPoint(0, 2)}},
		}}},
	}}
	c := testClient(cfg, nil, nil)
	c.pi = fake
	c.rds = &fakeResources{instances: []rdstypes.DBInstance{
		{DBInstanceIdentifier: sdkaws.String("db-1"), DbiResourceId: sdkaws.String("db-RES1"), PerformanceInsightsEnabled: sdkaws.Bool(true)},
	}}
	q, err := policy.ScopePerformanceInsights(scope, `{"metric":"db.load.avg","by":"db","dimensions":{"DBInstanceIdentifier":"db-1"}}`)
	if err != nil {
		t.Fatal(err)
	}
	matrix, _, err := c.PerformanceInsights(context.Background(), q, testRange, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	group := fake.inputs[0].MetricQueries[0].GroupBy
	if *group.Group != "db" || !slices.Equal(group.Dimensions, []string{"db.name"}) || *group.Limit != 10 {
		t.Errorf("group = %+v", group)
	}
	if len(matrix) != 1 || matrix[0].Metric["db.name"] != "app_prod" {
		t.Errorf("matrix = %v", matrix)
	}
}

func TestPerformanceInsightsInstancesAndPages(t *testing.T) {
	cfg, scope := instancesScope(t)
	load := &pitypes.ResponseResourceMetricKey{Metric: sdkaws.String("db.load.avg")}
	fake := &fakePI{pages: map[string][]pi.GetResourceMetricsOutput{
		// One key split across two pages is merged into one series.
		"db-RES1": {
			{MetricList: []pitypes.MetricKeyDataPoints{{Key: load, DataPoints: []pitypes.DataPoint{piPoint(5, 2)}}}},
			{MetricList: []pitypes.MetricKeyDataPoints{{Key: load, DataPoints: []pitypes.DataPoint{piPoint(0, 1)}}}},
		},
		"db-RES2": {{MetricList: []pitypes.MetricKeyDataPoints{{Key: load, DataPoints: []pitypes.DataPoint{piPoint(0, 4)}}}}},
	}}
	c := testClient(cfg, nil, nil)
	c.pi = fake
	c.rds = &fakeResources{instances: []rdstypes.DBInstance{
		{DBInstanceIdentifier: sdkaws.String("db-1"), DbiResourceId: sdkaws.String("db-RES1"), PerformanceInsightsEnabled: sdkaws.Bool(true)},
		{DBInstanceIdentifier: sdkaws.String("db-2"), DbiResourceId: sdkaws.String("db-RES2"), PerformanceInsightsEnabled: sdkaws.Bool(true)},
	}}
	q, err := policy.ScopePerformanceInsights(scope, `{"metric":"db.load.avg"}`)
	if err != nil {
		t.Fatal(err)
	}
	matrix, used, err := c.PerformanceInsights(context.Background(), q, testRange, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if used != time.Minute || len(fake.inputs) != 3 || fake.inputs[0].MetricQueries[0].GroupBy != nil {
		t.Errorf("period = %s, inputs = %+v", used, fake.inputs)
	}
	if len(matrix) != 2 || matrix[0].Metric["DBInstanceIdentifier"] != "db-1" || len(matrix[0].Values) != 2 || matrix[0].Values[0].Value != 1 ||
		matrix[1].Metric["DBInstanceIdentifier"] != "db-2" || matrix[1].Values[0].Value != 4 {
		t.Errorf("matrix = %v", matrix)
	}

	if _, used, _ := c.PerformanceInsights(context.Background(), q, testRange, 48*time.Hour); used != 24*time.Hour {
		t.Errorf("period for a 2-day step = %s, want the largest, 1 day", used)
	}

	fake.err = &smithy.GenericAPIError{Code: "AccessDeniedException", Message: "denied"}
	_, _, err = c.PerformanceInsights(context.Background(), q, testRange, time.Minute)
	if e, ok := apierr.As(err); !ok || e.Code != api.CodeUpstreamError || !strings.Contains(e.Message, "GetResourceMetrics") {
		t.Errorf("API error: err = %v", err)
	}

	fake.err = nil
	c.rds = &fakeResources{instances: []rdstypes.DBInstance{
		{DBInstanceIdentifier: sdkaws.String("db-1"), DbiResourceId: sdkaws.String("db-RES1"), PerformanceInsightsEnabled: sdkaws.Bool(true)},
	}}
	_, _, err = c.PerformanceInsights(context.Background(), q, testRange, time.Minute)
	if e, ok := apierr.As(err); !ok || e.Code != api.CodeUpstreamError || !strings.Contains(e.Message, "db-2 not found") {
		t.Errorf("missing instance: err = %v", err)
	}
}

// Statistics per statement come from DescribeDimensionKeys as averages over the range: one
// series per statement with one point, capped at the limit across pages.
func TestPerformanceInsightsSQLStats(t *testing.T) {
	cfg, scope := instancesScope(t)
	stat := "db.sql_tokenized.stats.rows_per_sec.avg"
	key := func(id string, v float64) pitypes.DimensionKeyDescription {
		return pitypes.DimensionKeyDescription{
			Dimensions:        map[string]string{"db.sql_tokenized.id": id, "db.sql_tokenized.statement": "INSERT INTO t VALUES (?)"},
			AdditionalMetrics: map[string]float64{stat: v},
		}
	}
	fake := &fakePI{keyPages: []pi.DescribeDimensionKeysOutput{
		{AlignedStartTime: sdkaws.Time(at(0)), AlignedEndTime: sdkaws.Time(at(60)), Keys: []pitypes.DimensionKeyDescription{key("A1", 4.5), {Dimensions: map[string]string{"db.sql_tokenized.id": "NONE"}}}},
		{AlignedStartTime: sdkaws.Time(at(0)), AlignedEndTime: sdkaws.Time(at(60)), Keys: []pitypes.DimensionKeyDescription{key("A2", 1), key("A3", 0.5)}},
	}}
	c := testClient(cfg, nil, nil)
	c.pi = fake
	c.rds = &fakeResources{instances: []rdstypes.DBInstance{
		{DBInstanceIdentifier: sdkaws.String("db-1"), DbiResourceId: sdkaws.String("db-RES1"), PerformanceInsightsEnabled: sdkaws.Bool(true)},
	}}
	q, err := policy.ScopePerformanceInsights(scope, `{"metric":"`+stat+`","by":"db.sql_tokenized","limit":2,"dimensions":{"DBInstanceIdentifier":"db-1"}}`)
	if err != nil {
		t.Fatal(err)
	}
	matrix, period, err := c.PerformanceInsights(context.Background(), q, testRange, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if len(fake.inputs) != 0 || len(fake.keyInputs) != 2 {
		t.Fatalf("GetResourceMetrics calls = %d, DescribeDimensionKeys calls = %d", len(fake.inputs), len(fake.keyInputs))
	}
	in := fake.keyInputs[0]
	if *in.Identifier != "db-RES1" || *in.Metric != "db.load.avg" || *in.GroupBy.Group != "db.sql_tokenized" || *in.GroupBy.Limit != 2 || *in.MaxResults != 2 ||
		!in.StartTime.Equal(testRange.From) || !in.EndTime.Equal(testRange.To) ||
		!slices.Equal(in.GroupBy.Dimensions, []string{"db.sql_tokenized.id", "db.sql_tokenized.statement"}) || !slices.Equal(in.AdditionalMetrics, []string{stat}) {
		t.Errorf("input = %+v", in)
	}
	if period != time.Hour || len(matrix) != 2 || matrix[0].Metric["db.sql_tokenized.id"] != "A1" || matrix[0].Metric["metric"] != model.LabelValue(stat) ||
		matrix[0].Metric["DBInstanceIdentifier"] != "db-1" || len(matrix[0].Values) != 1 || matrix[0].Values[0].Value != 4.5 ||
		matrix[0].Values[0].Timestamp != model.TimeFromUnixNano(at(0).UnixNano()) || matrix[1].Metric["db.sql_tokenized.id"] != "A2" {
		t.Errorf("period = %s, matrix = %v", period, matrix)
	}

	fake.keyPages = []pi.DescribeDimensionKeysOutput{{Keys: []pitypes.DimensionKeyDescription{{Dimensions: map[string]string{"db.sql_tokenized.id": "A1"}}}}}
	_, _, err = c.PerformanceInsights(context.Background(), q, testRange, time.Minute)
	if e, ok := apierr.As(err); !ok || e.Code != api.CodeInvalidQuery || !strings.Contains(e.Message, "no "+stat) {
		t.Errorf("no statistic: err = %v", err)
	}

	fake.err = &smithy.GenericAPIError{Code: "AccessDeniedException", Message: "denied"}
	_, _, err = c.PerformanceInsights(context.Background(), q, testRange, time.Minute)
	if e, ok := apierr.As(err); !ok || e.Code != api.CodeUpstreamError || !strings.Contains(e.Message, "DescribeDimensionKeys") {
		t.Errorf("API error: err = %v", err)
	}
}
