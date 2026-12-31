package aws

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/budgets"
	budgettypes "github.com/aws/aws-sdk-go-v2/service/budgets/types"
	"github.com/aws/aws-sdk-go-v2/service/costexplorer"
	cetypes "github.com/aws/aws-sdk-go-v2/service/costexplorer/types"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	orgtypes "github.com/aws/aws-sdk-go-v2/service/organizations/types"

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
	// started gets a value when a cost request arrives; it then waits for release or its context.
	started, release chan struct{}
	inputs           []costexplorer.GetCostAndUsageInput
	// pages are served in order; a page's NextPageToken is the index of the next one.
	pages []costexplorer.GetCostAndUsageOutput
	// endless answers every request with another page.
	endless     bool
	budgets     []budgettypes.Budget
	budgetNext  bool
	budgetErr   error
	budgetInput budgets.DescribeBudgetsInput
	// organization answers DescribeOrganization; nil with no orgErr means no organization.
	organization *orgtypes.Organization
	orgErr       error
}

func (f *fakeCosts) GetCostAndUsage(ctx context.Context, in *costexplorer.GetCostAndUsageInput, _ ...func(*costexplorer.Options)) (*costexplorer.GetCostAndUsageOutput, error) {
	f.inputs = append(f.inputs, *in)
	if f.started != nil {
		f.started <- struct{}{}
		select {
		case <-f.release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if f.endless {
		return &costexplorer.GetCostAndUsageOutput{NextPageToken: sdkaws.String("more")}, nil
	}
	page := 0
	if in.NextPageToken != nil {
		page, _ = strconv.Atoi(*in.NextPageToken)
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
	f.budgetInput = *in
	out := &budgets.DescribeBudgetsOutput{Budgets: f.budgets}
	if f.budgetNext {
		out.NextToken = sdkaws.String("next")
	}
	return out, f.budgetErr
}

func (f *fakeCosts) DescribeOrganization(context.Context, *organizations.DescribeOrganizationInput, ...func(*organizations.Options)) (*organizations.DescribeOrganizationOutput, error) {
	if f.orgErr != nil {
		return nil, f.orgErr
	}
	if f.organization == nil {
		return nil, &orgtypes.AWSOrganizationsNotInUseException{}
	}
	return &organizations.DescribeOrganizationOutput{Organization: f.organization}, nil
}

func costClient(cfg *config.Config, fake *fakeCosts, now func() time.Time) *Client {
	c := newClient(cfg.Sources["aws"], nil, nil, &fakeIdentity{})
	c.costExplorer, c.budgets, c.organization = fake, fake, fake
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
		{ResultsByTime: []cetypes.ResultByTime{costResult("2026-12-01", costGroup("Amazon RDS", "3.5"))}, NextPageToken: sdkaws.String("1")},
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

func TestCostReadOutlivesItsFirstCaller(t *testing.T) {
	cfg, scope := costScope(t)
	fake := &fakeCosts{
		pages:   []costexplorer.GetCostAndUsageOutput{{ResultsByTime: []cetypes.ResultByTime{costResult("2026-12-01")}}},
		started: make(chan struct{}, 2), release: make(chan struct{}),
	}
	c := costClient(cfg, fake, time.Now)
	read := func(ctx context.Context) error {
		_, _, _, err := c.CostAndUsage(ctx, scope, "2026-12-01", "2026-12-02", cetypes.GranularityDaily, nil)
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	first := make(chan error, 1)
	go func() { first <- read(ctx) }()
	<-fake.started
	cancel()
	if err := <-first; !errors.Is(err, context.Canceled) {
		t.Errorf("first caller: %v, want canceled", err)
	}
	close(fake.release)
	if err := read(context.Background()); err != nil {
		t.Errorf("second caller: %v", err)
	}
	if len(fake.inputs) != 1 {
		t.Errorf("billed requests = %d, want 1", len(fake.inputs))
	}
}

func TestCostReadUsesAResultCachedMeanwhile(t *testing.T) {
	cfg, _ := costScope(t)
	fake := &fakeCosts{}
	c := costClient(cfg, fake, time.Now)
	c.costCache.put("key", costEntry{results: []cetypes.ResultByTime{costResult("2026-12-01")}})
	results, cached, err := c.readCosts(context.Background(), "key", &costexplorer.GetCostAndUsageInput{})
	if err != nil || !cached || len(results) != 1 || len(fake.inputs) != 0 {
		t.Errorf("results = %+v, cached = %t, err = %v, billed requests = %d", results, cached, err, len(fake.inputs))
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

func TestCostPagesMergedByPeriod(t *testing.T) {
	cfg, scope := costScope(t)
	fake := &fakeCosts{pages: []costexplorer.GetCostAndUsageOutput{
		{ResultsByTime: []cetypes.ResultByTime{costResult("2026-12-01", costGroup("a", "1")), costResult("2026-12-02", costGroup("a", "1"))}, NextPageToken: sdkaws.String("1")},
		{ResultsByTime: []cetypes.ResultByTime{costResult("2026-12-02", costGroup("b", "1")), costResult("2026-12-01", costGroup("b", "1"))}},
	}}
	_, results, _, err := costClient(cfg, fake, time.Now).CostAndUsage(context.Background(), scope, "2026-12-01", "2026-12-03", cetypes.GranularityDaily, []cetypes.Dimension{cetypes.DimensionService})
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 2 || *results[0].TimePeriod.Start != "2026-12-01" || len(results[0].Groups) != 2 || len(results[1].Groups) != 2 {
		t.Errorf("results = %+v", results)
	}
	fake = &fakeCosts{pages: []costexplorer.GetCostAndUsageOutput{{ResultsByTime: []cetypes.ResultByTime{{}}}}}
	_, _, _, err = costClient(cfg, fake, time.Now).CostAndUsage(context.Background(), scope, "2026-12-01", "2026-12-03", cetypes.GranularityDaily, nil)
	wantCode(t, "a period without a start", err, api.CodeUpstreamError)
}

func TestCostQueryOverPageLimitIsNotBilledAgain(t *testing.T) {
	cfg, scope := costScope(t)
	fake := &fakeCosts{endless: true}
	c := costClient(cfg, fake, time.Now)
	read := func() error {
		_, _, _, err := c.CostAndUsage(context.Background(), scope, "2026-12-01", "2026-12-03", cetypes.GranularityDaily, nil)
		return err
	}
	wantCode(t, "first read", read(), api.CodeLimitExceeded)
	wantCode(t, "retry", read(), api.CodeLimitExceeded)
	if len(fake.inputs) != maxCostPages {
		t.Errorf("billed requests = %d, want %d", len(fake.inputs), maxCostPages)
	}
}

func TestBudgetsOfTheAccount(t *testing.T) {
	cfg, scope := costScope(t)
	fake := &fakeCosts{budgets: []budgettypes.Budget{{BudgetName: sdkaws.String("monthly")}}}
	list, err := costClient(cfg, fake, time.Now).Budgets(context.Background(), scope)
	if err != nil || len(list.Budgets) != 1 || list.Withheld != 0 || list.Truncated {
		t.Errorf("budgets = %+v, err = %v", list, err)
	}
	if !sdkaws.ToBool(fake.budgetInput.ShowFilterExpression) {
		t.Error("filter expressions were not requested")
	}
	fake.budgetNext = true
	if list, err := costClient(cfg, fake, time.Now).Budgets(context.Background(), scope); err != nil || !list.Truncated {
		t.Errorf("more budgets than read: %+v, err = %v", list, err)
	}
	fake.budgetNext, fake.budgetErr = false, &budgettypes.NotFoundException{}
	if list, err := costClient(cfg, fake, time.Now).Budgets(context.Background(), scope); err != nil || len(list.Budgets) != 0 {
		t.Errorf("no budgets: %+v, err = %v", list, err)
	}
}

func TestBudgetsOfAManagementAccountStayInTheAccount(t *testing.T) {
	cfg, scope := costScope(t)
	linked := func(values ...string) *budgettypes.Expression {
		return &budgettypes.Expression{Dimensions: &budgettypes.ExpressionDimensionValues{Key: budgettypes.DimensionLinkedAccount, Values: values}}
	}
	service := budgettypes.Expression{Dimensions: &budgettypes.ExpressionDimensionValues{Key: budgettypes.DimensionService, Values: []string{"Amazon RDS"}}}
	all := []budgettypes.Budget{
		{BudgetName: sdkaws.String("organization")},
		{BudgetName: sdkaws.String("legacy-own"), CostFilters: map[string][]string{"LinkedAccount": {account}}},
		{BudgetName: sdkaws.String("own"), FilterExpression: linked(account)},
		{BudgetName: sdkaws.String("own-rds"), FilterExpression: &budgettypes.Expression{And: []budgettypes.Expression{*linked(account), service}}},
		{BudgetName: sdkaws.String("member"), FilterExpression: linked("999999999999")},
		{BudgetName: sdkaws.String("both"), FilterExpression: linked(account, "999999999999")},
		{BudgetName: sdkaws.String("not-own"), FilterExpression: &budgettypes.Expression{Not: linked(account)}},
		{BudgetName: sdkaws.String("own-or-rds"), FilterExpression: &budgettypes.Expression{Or: []budgettypes.Expression{*linked(account), service}}},
	}
	names := func(list BudgetList) []string {
		var out []string
		for _, b := range list.Budgets {
			out = append(out, *b.BudgetName)
		}
		return out
	}
	for _, tc := range []struct {
		name         string
		organization *orgtypes.Organization
		orgErr       error
		kept         int
	}{
		{"management account", &orgtypes.Organization{MasterAccountId: sdkaws.String(account)}, nil, 3},
		{"organizations denied", nil, &orgtypes.AccessDeniedException{}, 3},
		{"member account", &orgtypes.Organization{MasterAccountId: sdkaws.String("999999999999")}, nil, len(all)},
		{"no organization", nil, nil, len(all)},
	} {
		fake := &fakeCosts{budgets: all, organization: tc.organization, orgErr: tc.orgErr}
		list, err := costClient(cfg, fake, time.Now).Budgets(context.Background(), scope)
		if err != nil || len(list.Budgets) != tc.kept || list.Withheld != len(all)-tc.kept {
			t.Errorf("%s: budgets = %v, withheld = %d, err = %v", tc.name, names(list), list.Withheld, err)
		}
	}
}
