package aws

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/pi"
	pitypes "github.com/aws/aws-sdk-go-v2/service/pi/types"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	rdstypes "github.com/aws/aws-sdk-go-v2/service/rds/types"
	"github.com/prometheus/common/model"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/policy"
	"github.com/contember/sonda/internal/telemetry"
)

// piAPI is the part of the Performance Insights client the connector uses.
type piAPI interface {
	GetResourceMetrics(ctx context.Context, in *pi.GetResourceMetricsInput, opts ...func(*pi.Options)) (*pi.GetResourceMetricsOutput, error)
	DescribeDimensionKeys(ctx context.Context, in *pi.DescribeDimensionKeysInput, opts ...func(*pi.Options)) (*pi.DescribeDimensionKeysOutput, error)
}

// piPeriods are the periods Performance Insights accepts besides one second.
var piPeriods = []time.Duration{time.Minute, 5 * time.Minute, time.Hour, 24 * time.Hour}

// PerformanceInsights reads a Performance Insights metric of each DB instance of the query, one
// series per instance and group, labeled with the instance and the group's dimensions, and
// returns the period it used. Instances are resolved to their resource IDs with
// DescribeDBInstances.
func (c *Client) PerformanceInsights(ctx context.Context, q policy.PerformanceInsightsQuery, r api.TimeRange, step time.Duration) (model.Matrix, time.Duration, error) {
	if telemetry.IsPerformanceInsightsSQLStat(q.Metric()) {
		return c.sqlStats(ctx, q, r)
	}
	used := piPeriods[len(piPeriods)-1]
	for _, p := range piPeriods {
		if p >= step {
			used = p
			break
		}
	}
	query := pitypes.MetricQuery{Metric: sdkaws.String(q.Metric())}
	if q.Group() != "" {
		query.GroupBy = &pitypes.DimensionGroup{
			Group:      sdkaws.String(q.Group()),
			Dimensions: slices.Clone(telemetry.PerformanceInsightsGroups[q.Group()]),
			Limit:      sdkaws.Int32(int32(q.Limit())),
		}
	}
	matrix := model.Matrix{}
	for _, instance := range q.Instances() {
		// A key is merged across pages in case one spans them.
		streams := map[model.Fingerprint]*model.SampleStream{}
		resourceID, err := c.piResourceID(ctx, instance)
		if err != nil {
			return nil, 0, err
		}
		input := &pi.GetResourceMetricsInput{
			ServiceType:     pitypes.ServiceTypeRds,
			Identifier:      sdkaws.String(resourceID),
			StartTime:       sdkaws.Time(r.From),
			EndTime:         sdkaws.Time(r.To),
			PeriodInSeconds: sdkaws.Int32(int32(used / time.Second)),
			MetricQueries:   []pitypes.MetricQuery{query},
		}
		paginator := pi.NewGetResourceMetricsPaginator(c.pi, input)
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, 0, c.apiError("GetResourceMetrics", err)
			}
			for _, item := range page.MetricList {
				stream := piStream(instance, item)
				if len(stream.Values) == 0 {
					continue
				}
				if seen, ok := streams[stream.Metric.Fingerprint()]; ok {
					seen.Values = append(seen.Values, stream.Values...)
					slices.SortFunc(seen.Values, func(a, b model.SamplePair) int { return cmp.Compare(a.Timestamp, b.Timestamp) })
					continue
				}
				streams[stream.Metric.Fingerprint()] = stream
				matrix = append(matrix, stream)
			}
		}
	}
	return matrix, used, nil
}

// sqlStats reads a statistic of the top statements by load with DescribeDimensionKeys, the only
// call that serves them without Database Insights' advanced mode. Each statement is one series
// with one point: the average over the range, at its aligned start; the period is the range.
func (c *Client) sqlStats(ctx context.Context, q policy.PerformanceInsightsQuery, r api.TimeRange) (model.Matrix, time.Duration, error) {
	matrix := model.Matrix{}
	var period time.Duration
	for _, instance := range q.Instances() {
		resourceID, err := c.piResourceID(ctx, instance)
		if err != nil {
			return nil, 0, err
		}
		input := &pi.DescribeDimensionKeysInput{
			ServiceType: pitypes.ServiceTypeRds,
			Identifier:  sdkaws.String(resourceID),
			StartTime:   sdkaws.Time(r.From),
			EndTime:     sdkaws.Time(r.To),
			Metric:      sdkaws.String("db.load.avg"),
			GroupBy: &pitypes.DimensionGroup{
				Group:      sdkaws.String(q.Group()),
				Dimensions: slices.Clone(telemetry.PerformanceInsightsGroups[q.Group()]),
				Limit:      sdkaws.Int32(int32(q.Limit())),
			},
			AdditionalMetrics: []string{q.Metric()},
			MaxResults:        sdkaws.Int32(int32(q.Limit())),
		}
		paginator := pi.NewDescribeDimensionKeysPaginator(c.pi, input)
		returned, keys := 0, 0
		for paginator.HasMorePages() && keys < q.Limit() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, 0, c.apiError("DescribeDimensionKeys", err)
			}
			start := r.From
			if page.AlignedStartTime != nil && page.AlignedEndTime != nil {
				start, period = *page.AlignedStartTime, page.AlignedEndTime.Sub(*page.AlignedStartTime)
			}
			returned += len(page.Keys)
			for _, key := range page.Keys {
				value, ok := key.AdditionalMetrics[q.Metric()]
				if !ok || keys >= q.Limit() {
					continue
				}
				keys++
				metric := model.Metric{"DBInstanceIdentifier": model.LabelValue(instance), "metric": model.LabelValue(q.Metric())}
				for name, v := range key.Dimensions {
					metric[model.LabelName(name)] = model.LabelValue(v)
				}
				matrix = append(matrix, &model.SampleStream{Metric: metric, Values: []model.SamplePair{{Timestamp: model.TimeFromUnixNano(start.UnixNano()), Value: model.SampleValue(value)}}})
			}
		}
		// Statements without the statistic still count toward the limit; none with it means the
		// engine serves no statistics per statement, which an empty result would hide.
		if returned > 0 && keys == 0 {
			return nil, 0, apierr.InvalidQuery("DB instance %s returned no %s for its top statements; its engine may not serve statistics per statement", instance, q.Metric())
		}
	}
	if period == 0 {
		period = r.To.Sub(r.From)
	}
	return matrix, period, nil
}

func piStream(instance string, item pitypes.MetricKeyDataPoints) *model.SampleStream {
	metric := model.Metric{"DBInstanceIdentifier": model.LabelValue(instance)}
	if item.Key != nil {
		metric["metric"] = model.LabelValue(sdkaws.ToString(item.Key.Metric))
		for name, value := range item.Key.Dimensions {
			metric[model.LabelName(name)] = model.LabelValue(value)
		}
	}
	stream := &model.SampleStream{Metric: metric}
	for _, point := range item.DataPoints {
		if point.Timestamp == nil || point.Value == nil {
			continue
		}
		stream.Values = append(stream.Values, model.SamplePair{Timestamp: model.TimeFromUnixNano(point.Timestamp.UnixNano()), Value: model.SampleValue(*point.Value)})
	}
	return stream
}

// piResourceID returns the DbiResourceId that Performance Insights names an instance by.
func (c *Client) piResourceID(ctx context.Context, instance string) (string, error) {
	out, err := c.rds.DescribeDBInstances(ctx, &rds.DescribeDBInstancesInput{DBInstanceIdentifier: sdkaws.String(instance)})
	var notFound *rdstypes.DBInstanceNotFoundFault
	if errors.As(err, &notFound) {
		return "", apierr.Upstream("source %s: DB instance %s not found", c.source.Name, instance)
	}
	if err != nil {
		return "", c.apiError("DescribeDBInstances", err)
	}
	for _, db := range out.DBInstances {
		if !strings.EqualFold(sdkaws.ToString(db.DBInstanceIdentifier), instance) {
			continue
		}
		if !sdkaws.ToBool(db.PerformanceInsightsEnabled) {
			return "", apierr.InvalidQuery("Performance Insights is not enabled on DB instance %s", instance)
		}
		return sdkaws.ToString(db.DbiResourceId), nil
	}
	return "", apierr.Upstream("source %s: DB instance %s not found", c.source.Name, instance)
}
