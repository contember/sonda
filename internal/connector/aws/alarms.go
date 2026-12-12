package aws

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch"
	cwtypes "github.com/aws/aws-sdk-go-v2/service/cloudwatch/types"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/authz"
)

// alarmAPI is the part of the CloudWatch client that reads alarms: describe calls only.
type alarmAPI interface {
	DescribeAlarms(ctx context.Context, in *cloudwatch.DescribeAlarmsInput, opts ...func(*cloudwatch.Options)) (*cloudwatch.DescribeAlarmsOutput, error)
	DescribeAlarmHistory(ctx context.Context, in *cloudwatch.DescribeAlarmHistoryInput, opts ...func(*cloudwatch.Options)) (*cloudwatch.DescribeAlarmHistoryOutput, error)
}

// maxAlarmHistory stops the state changes of one alarm read in the range.
const maxAlarmHistory = 20

var comparisons = map[cwtypes.ComparisonOperator]string{
	cwtypes.ComparisonOperatorGreaterThanOrEqualToThreshold: ">=",
	cwtypes.ComparisonOperatorGreaterThanThreshold:          ">",
	cwtypes.ComparisonOperatorLessThanThreshold:             "<",
	cwtypes.ComparisonOperatorLessThanOrEqualToThreshold:    "<=",
}

// Alarm describes a bound metric or composite alarm and its state changes between from and to,
// newest first. It reports whether the history was cut.
func (c *Client) Alarm(ctx context.Context, scope authz.ResourceScope, name string, from, to time.Time) (api.Alarm, bool, error) {
	if !scope.HasAlarm(name) {
		return api.Alarm{}, false, c.outsideScope()
	}
	out, err := c.alarms.DescribeAlarms(ctx, &cloudwatch.DescribeAlarmsInput{
		AlarmNames: []string{name},
		AlarmTypes: []cwtypes.AlarmType{cwtypes.AlarmTypeMetricAlarm, cwtypes.AlarmTypeCompositeAlarm},
	})
	if err != nil {
		return api.Alarm{}, false, c.apiError("DescribeAlarms", err)
	}
	var alarm api.Alarm
	switch {
	case len(out.MetricAlarms)+len(out.CompositeAlarms) == 0:
		return api.Alarm{}, false, apierr.Upstream("source %s: alarm %q not found", c.source.Name, name)
	case len(out.MetricAlarms)+len(out.CompositeAlarms) > 1:
		return api.Alarm{}, false, c.outsideScope()
	case len(out.MetricAlarms) == 1:
		alarm = metricAlarm(out.MetricAlarms[0])
	default:
		alarm = compositeAlarm(out.CompositeAlarms[0])
	}
	if alarm.Name != name {
		return api.Alarm{}, false, c.outsideScope()
	}
	history, err := c.alarms.DescribeAlarmHistory(ctx, &cloudwatch.DescribeAlarmHistoryInput{
		AlarmName:       sdkaws.String(name),
		AlarmTypes:      []cwtypes.AlarmType{cwtypes.AlarmTypeMetricAlarm, cwtypes.AlarmTypeCompositeAlarm},
		HistoryItemType: cwtypes.HistoryItemTypeStateUpdate,
		StartDate:       sdkaws.Time(from),
		EndDate:         sdkaws.Time(to),
		ScanBy:          cwtypes.ScanByTimestampDescending,
		MaxRecords:      sdkaws.Int32(maxAlarmHistory),
	})
	if err != nil {
		return api.Alarm{}, false, c.apiError("DescribeAlarmHistory", err)
	}
	alarm.History = []api.AlarmHistoryItem{}
	for _, item := range history.AlarmHistoryItems {
		if sdkaws.ToString(item.AlarmName) != name {
			return api.Alarm{}, false, c.outsideScope()
		}
		alarm.History = append(alarm.History, api.AlarmHistoryItem{Time: sdkaws.ToTime(item.Timestamp), Summary: sdkaws.ToString(item.HistorySummary)})
	}
	return alarm, history.NextToken != nil, nil
}

func metricAlarm(a cwtypes.MetricAlarm) api.Alarm {
	alarm := api.Alarm{
		Name:           sdkaws.ToString(a.AlarmName),
		Type:           "metric",
		State:          string(a.StateValue),
		StateReason:    sdkaws.ToString(a.StateReason),
		StateUpdated:   a.StateUpdatedTimestamp,
		MissingData:    sdkaws.ToString(a.TreatMissingData),
		ActionsEnabled: sdkaws.ToBool(a.ActionsEnabled),
		Actions:        a.AlarmActions,
	}
	statistic := string(a.Statistic)
	if statistic == "" {
		statistic = sdkaws.ToString(a.ExtendedStatistic)
	}
	metric := sdkaws.ToString(a.Namespace) + " " + sdkaws.ToString(a.MetricName)
	if a.MetricName == nil {
		// A metric math alarm names its expression's result instead of one metric.
		metric = "metrics " + sdkaws.ToString(a.ThresholdMetricId)
		for _, m := range a.Metrics {
			if sdkaws.ToBool(m.ReturnData) {
				metric = "expression " + sdkaws.ToString(m.Id)
			}
		}
	}
	comparison := comparisons[a.ComparisonOperator]
	if comparison == "" {
		comparison = string(a.ComparisonOperator)
	}
	threshold := "-"
	if a.Threshold != nil {
		threshold = strconv.FormatFloat(*a.Threshold, 'g', -1, 64)
	}
	periods := sdkaws.ToInt32(a.EvaluationPeriods)
	alarm.Condition = strings.TrimSpace(fmt.Sprintf("%s %s %s %s for %d of %d x %ds",
		metric, statistic, comparison, threshold, valueOrInt(sdkaws.ToInt32(a.DatapointsToAlarm), periods), periods, sdkaws.ToInt32(a.Period)))
	if len(a.Dimensions) > 0 {
		alarm.Dimensions = map[string]string{}
		for _, d := range a.Dimensions {
			alarm.Dimensions[sdkaws.ToString(d.Name)] = sdkaws.ToString(d.Value)
		}
	}
	return alarm
}

func compositeAlarm(a cwtypes.CompositeAlarm) api.Alarm {
	return api.Alarm{
		Name:           sdkaws.ToString(a.AlarmName),
		Type:           "composite",
		State:          string(a.StateValue),
		StateReason:    sdkaws.ToString(a.StateReason),
		StateUpdated:   a.StateUpdatedTimestamp,
		Rule:           sdkaws.ToString(a.AlarmRule),
		ActionsEnabled: sdkaws.ToBool(a.ActionsEnabled),
		Actions:        slices.Clone(a.AlarmActions),
	}
}

func valueOrInt(value, fallback int32) int32 {
	if value == 0 {
		return fallback
	}
	return value
}
