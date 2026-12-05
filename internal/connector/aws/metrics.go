package aws

import (
	"context"
	"fmt"
	"maps"
	"math"
	"slices"
	"sort"
	"time"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch/types"
	"github.com/prometheus/common/model"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/policy"
)

// MetricData fetches one statistic of one metric, one series per combination of dimensions,
// each labeled with its dimensions and the statistic, and returns the period it used. It never
// sends an Expression: metric math, SEARCH and Metrics Insights can read other namespaces.
func (c *Client) MetricData(ctx context.Context, q policy.CloudWatchMetric, r api.TimeRange, step time.Duration) (model.Matrix, time.Duration, error) {
	used := period(step, r.To.Sub(r.From))
	input := &cloudwatch.GetMetricDataInput{
		StartTime: sdkaws.Time(r.From),
		EndTime:   sdkaws.Time(r.To),
		ScanBy:    types.ScanByTimestampAscending,
	}
	streams := map[string]*model.SampleStream{}
	var order []string
	for i, dimensions := range q.Series() {
		id := fmt.Sprintf("m%d", i)
		input.MetricDataQueries = append(input.MetricDataQueries, types.MetricDataQuery{
			Id: sdkaws.String(id),
			MetricStat: &types.MetricStat{
				Metric: &types.Metric{
					Namespace:  sdkaws.String(q.Namespace()),
					MetricName: sdkaws.String(q.Metric()),
					Dimensions: metricDimensions(dimensions),
				},
				Period: sdkaws.Int32(int32(used / time.Second)),
				Stat:   sdkaws.String(q.Stat()),
			},
			ReturnData: sdkaws.Bool(true),
		})
		metric := model.Metric{"stat": model.LabelValue(q.Stat())}
		for name, value := range dimensions {
			metric[model.LabelName(name)] = model.LabelValue(value)
		}
		streams[id] = &model.SampleStream{Metric: metric}
		order = append(order, id)
	}
	paginator := cloudwatch.NewGetMetricDataPaginator(c.metrics, input)
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return nil, 0, c.apiError("GetMetricData", err)
		}
		for _, result := range page.MetricDataResults {
			stream, ok := streams[sdkaws.ToString(result.Id)]
			if !ok {
				return nil, 0, apierr.Upstream("source %s returned a result for an unknown query %q", c.source.Name, sdkaws.ToString(result.Id))
			}
			if err := c.appendResult(stream, result); err != nil {
				return nil, 0, err
			}
		}
	}
	matrix := model.Matrix{}
	for _, id := range order {
		stream := streams[id]
		if len(stream.Values) == 0 {
			continue
		}
		sort.Slice(stream.Values, func(i, j int) bool { return stream.Values[i].Timestamp < stream.Values[j].Timestamp })
		matrix = append(matrix, stream)
	}
	return matrix, used, nil
}

func (c *Client) appendResult(stream *model.SampleStream, result types.MetricDataResult) error {
	switch result.StatusCode {
	case types.StatusCodeForbidden:
		return apierr.Upstream("source %s: AWS denied GetMetricData; check the permissions of Sonda's AWS credentials", c.source.Name)
	case types.StatusCodeInternalError:
		return apierr.Upstream("source %s: GetMetricData failed with an internal error", c.source.Name)
	}
	if len(result.Timestamps) != len(result.Values) {
		return apierr.Upstream("source %s returned %d timestamps for %d values", c.source.Name, len(result.Timestamps), len(result.Values))
	}
	for i, t := range result.Timestamps {
		stream.Values = append(stream.Values, model.SamplePair{Timestamp: model.TimeFromUnixNano(t.UnixNano()), Value: model.SampleValue(result.Values[i])})
	}
	return nil
}

// maxPeriod is the longest period in whole minutes that GetMetricData's int32 seconds hold.
const maxPeriod = math.MaxInt32 / 60 * 60 * time.Second

// period rounds the step up to whole minutes, the resolution every metric supports. It is at
// most the range rounded down to whole minutes, and at least one minute.
func period(step, rangeLength time.Duration) time.Duration {
	rounded := (min(step, maxPeriod) + time.Minute - 1) / time.Minute * time.Minute
	return max(min(rounded, rangeLength.Truncate(time.Minute)), time.Minute)
}

func metricDimensions(dimensions map[string]string) []types.Dimension {
	out := make([]types.Dimension, 0, len(dimensions))
	for _, name := range slices.Sorted(maps.Keys(dimensions)) {
		out = append(out, types.Dimension{Name: sdkaws.String(name), Value: sdkaws.String(dimensions[name])})
	}
	return out
}

// MetricNames lists the names of the namespace's metrics that have the scope dimensions, for
// any combination of their allowed values.
func (c *Client) MetricNames(ctx context.Context, scope authz.CloudWatchMetricScope) ([]string, error) {
	seen := map[string]bool{}
	for _, dimensions := range policy.CloudWatchSeries(scope) {
		filters := make([]types.DimensionFilter, 0, len(dimensions))
		for _, name := range slices.Sorted(maps.Keys(dimensions)) {
			filters = append(filters, types.DimensionFilter{Name: sdkaws.String(name), Value: sdkaws.String(dimensions[name])})
		}
		paginator := cloudwatch.NewListMetricsPaginator(c.metrics, &cloudwatch.ListMetricsInput{
			Namespace:  sdkaws.String(scope.Namespace()),
			Dimensions: filters,
		})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, c.apiError("ListMetrics", err)
			}
			for _, metric := range page.Metrics {
				if metric.MetricName != nil {
					seen[*metric.MetricName] = true
				}
			}
		}
	}
	return slices.Sorted(maps.Keys(seen)), nil
}
