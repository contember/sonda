package query

import (
	"context"
	"testing"
	"time"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	budgettypes "github.com/aws/aws-sdk-go-v2/service/budgets/types"
	cetypes "github.com/aws/aws-sdk-go-v2/service/costexplorer/types"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/connector/aws"
)

func TestPlanCostsDefaultsToTheMonthToDate(t *testing.T) {
	now := time.Date(2026, 12, 12, 18, 30, 0, 0, time.UTC)
	plan, err := planCosts(api.CostsRequest{}, now)
	if err != nil || plan.start != "2026-12-01" || plan.end != "2026-12-13" || plan.granularity != cetypes.GranularityDaily || plan.dimensions[0] != cetypes.DimensionService {
		t.Errorf("plan = %+v, err = %v", plan, err)
	}
	plan, err = planCosts(api.CostsRequest{Start: "2026-01-01", End: "2027-01-01", Monthly: true, GroupBy: []string{"service", "usage_type"}}, now)
	if err != nil || plan.granularity != cetypes.GranularityMonthly || len(plan.dimensions) != 2 {
		t.Errorf("monthly plan = %+v, err = %v", plan, err)
	}
	for name, req := range map[string]api.CostsRequest{
		"daily year":      {Start: "2026-01-01", End: "2027-01-01"},
		"end before":      {Start: "2026-12-10", End: "2026-12-01"},
		"bad date":        {Start: "12/01/2026"},
		"unknown group":   {GroupBy: []string{"linked_account"}},
		"duplicate group": {GroupBy: []string{"service", "service"}},
	} {
		if _, err := planCosts(req, now); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

type fakeCostReader struct {
	results []cetypes.ResultByTime
	budgets aws.BudgetList
}

func (f fakeCostReader) CostAndUsage(context.Context, authz.AccountScope, string, string, cetypes.Granularity, []cetypes.Dimension) (string, []cetypes.ResultByTime, bool, error) {
	return "123456789012", f.results, true, nil
}

func (f fakeCostReader) Budgets(context.Context, authz.AccountScope) (aws.BudgetList, error) {
	return f.budgets, nil
}

func group(key, amount string) cetypes.Group {
	return cetypes.Group{Keys: []string{key}, Metrics: map[string]cetypes.MetricValue{aws.CostMetric: {Amount: sdkaws.String(amount), Unit: sdkaws.String("USD")}}}
}

func TestReadCostsTopGroupsAndBudgets(t *testing.T) {
	var groups []cetypes.Group
	for i := range 12 {
		groups = append(groups, group(string(rune('a'+i)), "1.004"))
	}
	groups = append(groups, group("big", "10"), group("zero", "0.0001"))
	reader := fakeCostReader{
		results: []cetypes.ResultByTime{{TimePeriod: &cetypes.DateInterval{Start: sdkaws.String("2026-12-01")}, Groups: groups, Estimated: true}},
		budgets: aws.BudgetList{Budgets: []budgettypes.Budget{{BudgetName: sdkaws.String("monthly"), BudgetLimit: &budgettypes.Spend{Amount: sdkaws.String("100.0"), Unit: sdkaws.String("USD")},
			CalculatedSpend: &budgettypes.CalculatedSpend{ActualSpend: &budgettypes.Spend{Amount: sdkaws.String("42.123")}}}}, Withheld: 2, Truncated: true},
	}
	plan, err := planCosts(api.CostsRequest{}, time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	costs, truncated, err := readCosts(context.Background(), reader, authz.AccountScope{}, plan)
	if err != nil {
		t.Fatal(err)
	}
	if costs.BudgetsWithheld != 2 || !truncated {
		t.Errorf("withheld = %d, truncated = %t", costs.BudgetsWithheld, truncated)
	}
	period := costs.Periods[0]
	if costs.Total != 22.05 || period.Total != 22.05 || !period.Estimated || costs.Currency != "USD" || !costs.Cached {
		t.Errorf("costs = %+v", costs)
	}
	if len(period.Groups) != 11 || period.Groups[0].Keys[0] != "big" || period.Groups[10].Keys[0] != "other" || period.Groups[10].Amount != 3.01 {
		t.Errorf("period groups = %+v", period.Groups)
	}
	if b := costs.Budgets[0]; *b.Limit != 100 || *b.Actual != 42.12 || b.Forecast != nil {
		t.Errorf("budget = %+v", b)
	}
	reader.results[0].Groups = []cetypes.Group{group("x", "NaN")}
	_, _, err = readCosts(context.Background(), reader, authz.AccountScope{}, plan)
	if e, ok := apierr.As(err); !ok || e.Code != api.CodeUpstreamError {
		t.Errorf("a bad amount: %v", err)
	}
}
