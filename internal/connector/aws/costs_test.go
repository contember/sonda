package aws

import (
	"context"
	"testing"
	"time"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/budgets"
	budgettypes "github.com/aws/aws-sdk-go-v2/service/budgets/types"
	"github.com/aws/aws-sdk-go-v2/service/costexplorer"
	cetypes "github.com/aws/aws-sdk-go-v2/service/costexplorer/types"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/config"
	"github.com/contember/sonda/internal/identities"
)

func costScope(t *testing.T) (*config.Config, authz.AccountScope) {
	t.Helper()
	cfg, err := config.Parse([]byte(`
sources:
  aws: { type: aws, region: eu-central-1 }
projects:
  platform:
    services:
      account:
        environments:
          production:
            costs: { source: aws }
`), func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	identity := &authz.Identity{Name: "agent", Grants: []identities.Grant{
		{Project: "platform", Environment: "production", Capability: api.CapabilityCosts},
	}}
	scope, err := authz.New(cfg, nil).CostScope(identity, "account", "production")
	if err != nil {
		t.Fatal(err)
	}
	return cfg, scope
}

type fakeCosts struct {
	inputs    []costexplorer.GetCostAndUsageInput
	pages     []costexplorer.GetCostAndUsageOutput
	budgets   []budgettypes.Budget
	budgetErr error
}

func (f *fakeCosts) GetCostAndUsage(_ context.Context, in *costexplorer.GetCostAndUsageInput, _ ...func(*costexplorer.Options)) (*costexplorer.GetCostAndUsageOutput, error) {
	f.inputs = append(f.inputs, *in)
	page := 0
	if in.NextPageToken != nil {
		page = 1
	}
	if page < len(f.pages) {
		out := f.pages[page]
		return &out, nil
	}
	return &costexplorer.GetCostAndUsageOutput{}, nil
}

func (f *fakeCosts) DescribeBudgets(_ context.Context, in *budgets.DescribeBudgetsInput, _ ...func(*budgets.Options)) (*budgets.DescribeBudgetsOutput, error) {
	if sdkaws.ToString(in.AccountId) != account {
		return nil, &budgettypes.AccessDeniedException{}
	}
	return &budgets.DescribeBudgetsOutput{Budgets: f.budgets}, f.budgetErr
}

func costClient(cfg *config.Config, fake *fakeCosts, now func() time.Time) *Client {
	c := newClient(cfg.Sources["aws"], nil, nil, &fakeIdentity{})
	c.costExplorer, c.budgets = fake, fake
	c.costCache = newCostCache(now)
	return c
}

func costResult(start string, groups ...cetypes.Group) cetypes.ResultByTime {
	return cetypes.ResultByTime{TimePeriod: &cetypes.DateInterval{Start: sdkaws.String(start)}, Groups: groups}
}

func costGroup(key, amount string) cetypes.Group {
	return cetypes.Group{Keys: []string{key}, Metrics: map[string]cetypes.MetricValue{CostMetric: {Amount: sdkaws.String(amount), Unit: sdkaws.String("USD")}}}
}

func TestCostAndUsageForcesTheAccountAndCaches(t *testing.T) {
	cfg, scope := costScope(t)
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	fake := &fakeCosts{pages: []costexplorer.GetCostAndUsageOutput{
		{ResultsByTime: []cetypes.ResultByTime{costResult("2026-12-01", costGroup("Amazon RDS", "3.5"))}, NextPageToken: sdkaws.String("p2")},
		{ResultsByTime: []cetypes.ResultByTime{costResult("2026-12-01", costGroup("Amazon EC2", "1.25")), costResult("2026-12-02")}},
	}}
	c := costClient(cfg, fake, func() time.Time { return now })
	gotAccount, results, cached, err := c.CostAndUsage(context.Background(), scope, "2026-12-01", "2026-12-13", cetypes.GranularityDaily, []cetypes.Dimension{cetypes.DimensionService})
	if err != nil || cached || gotAccount != account {
		t.Fatalf("account = %q, cached = %t, err = %v", gotAccount, cached, err)
	}
	if len(results) != 2 || len(results[0].Groups) != 2 {
		t.Errorf("pages were not merged: %+v", results)
	}
	filter := fake.inputs[0].Filter.Dimensions
	if filter == nil || filter.Key != cetypes.DimensionLinkedAccount || len(filter.Values) != 1 || filter.Values[0] != account {
		t.Errorf("filter = %+v", fake.inputs[0].Filter)
	}
	if _, _, cached, err = c.CostAndUsage(context.Background(), scope, "2026-12-01", "2026-12-13", cetypes.GranularityDaily, []cetypes.Dimension{cetypes.DimensionService}); err != nil || !cached || len(fake.inputs) != 2 {
		t.Errorf("second read: cached = %t, requests = %d, err = %v", cached, len(fake.inputs), err)
	}
	now = now.Add(costCacheTTL)
	if _, _, cached, _ = c.CostAndUsage(context.Background(), scope, "2026-12-01", "2026-12-13", cetypes.GranularityDaily, []cetypes.Dimension{cetypes.DimensionService}); cached {
		t.Error("an expired result was reused")
	}
}

func TestCostRequestsCappedPerDay(t *testing.T) {
	cfg, scope := costScope(t)
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	fake := &fakeCosts{}
	c := costClient(cfg, fake, func() time.Time { return now })
	read := func(day int) error {
		start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).AddDate(0, 0, day).Format(time.DateOnly)
		_, _, _, err := c.CostAndUsage(context.Background(), scope, start, "2027-01-01", cetypes.GranularityMonthly, nil)
		return err
	}
	for i := range costRequestsPerDay {
		if err := read(i); err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
	}
	wantCode(t, "request over the cap", read(costRequestsPerDay), api.CodeRateLimited)
	now = now.Add(24 * time.Hour)
	if err := read(costRequestsPerDay + 1); err != nil {
		t.Errorf("next day: %v", err)
	}
}

func TestBudgetsOfTheAccount(t *testing.T) {
	cfg, scope := costScope(t)
	fake := &fakeCosts{budgets: []budgettypes.Budget{{BudgetName: sdkaws.String("monthly")}}}
	list, err := costClient(cfg, fake, time.Now).Budgets(context.Background(), scope)
	if err != nil || len(list) != 1 {
		t.Errorf("budgets = %+v, err = %v", list, err)
	}
	fake.budgetErr = &budgettypes.NotFoundException{}
	if list, err := costClient(cfg, fake, time.Now).Budgets(context.Background(), scope); err != nil || len(list) != 0 {
		t.Errorf("no budgets: %+v, err = %v", list, err)
	}
}
