package query

import (
	"context"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	budgettypes "github.com/aws/aws-sdk-go-v2/service/budgets/types"
	cetypes "github.com/aws/aws-sdk-go-v2/service/costexplorer/types"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/connector/aws"
)

const (
	// maxDailyCostDays and maxMonthlyCostDays bound the range of one cost read.
	maxDailyCostDays   = 92
	maxMonthlyCostDays = 366
	// topCostGroups per period and topCostTotals over the range keep the response small; the
	// rest is summed as "other".
	topCostGroups = 10
	topCostTotals = 25
)

// costDimensions maps the group names a request may use to Cost Explorer dimensions.
var costDimensions = map[string]cetypes.Dimension{
	"service":    cetypes.DimensionService,
	"usage_type": cetypes.DimensionUsageType,
}

// costReader is the part of the AWS connector the costs use case reads through. Every method
// limits its read to the account of the scope's source.
type costReader interface {
	CostAndUsage(ctx context.Context, scope authz.AccountScope, start, end string, granularity cetypes.Granularity, groupBy []cetypes.Dimension) (string, []cetypes.ResultByTime, bool, error)
	Budgets(ctx context.Context, scope authz.AccountScope) (aws.BudgetList, error)
}

// Costs returns the account's costs in the range (default: the current month to date), per
// day or month, grouped by service and/or usage type, with its budgets.
func (s *Service) Costs(ctx context.Context, identity *authz.Identity, service string, req api.CostsRequest) (api.Response[api.Costs], error) {
	plan, err := planCosts(req, s.now())
	if err != nil {
		return api.Response[api.Costs]{}, err
	}
	scope, err := s.authz.CostScope(identity, service, req.Environment)
	if err != nil {
		return api.Response[api.Costs]{}, err
	}
	client, ok := s.connectors.AWS[scope.Source().Name]
	if !ok {
		return api.Response[api.Costs]{}, unsupported("costs", scope.Source())
	}
	query := "cost_and_usage " + plan.start + ".." + plan.end + " " + strings.ToLower(string(plan.granularity)) + " by " + strings.Join(plan.groupBy, ",")
	recordQuery(ctx, scope.Target, query)
	data, truncated, err := readCosts(ctx, client, scope, plan)
	if err != nil {
		return api.Response[api.Costs]{}, err
	}
	meta := api.Meta{
		Service:     service,
		Environment: scope.Environment(),
		Sources:     []api.SourceRef{{Kind: "aws", Query: query, URL: "https://us-east-1.console.aws.amazon.com/costmanagement/home#/cost-explorer"}},
		Truncated:   truncated,
	}
	return api.Response[api.Costs]{Data: data, Meta: meta}, nil
}

type costPlan struct {
	start, end  string
	granularity cetypes.Granularity
	groupBy     []string
	dimensions  []cetypes.Dimension
}

func planCosts(req api.CostsRequest, now time.Time) (costPlan, error) {
	today := now.UTC().Truncate(24 * time.Hour)
	start := time.Date(today.Year(), today.Month(), 1, 0, 0, 0, 0, time.UTC)
	end := today.AddDate(0, 0, 1)
	var err error
	if req.Start != "" {
		if start, err = time.Parse(time.DateOnly, req.Start); err != nil {
			return costPlan{}, apierr.InvalidRequest("start %q must be a date like 2026-12-01", req.Start)
		}
	}
	if req.End != "" {
		if end, err = time.Parse(time.DateOnly, req.End); err != nil {
			return costPlan{}, apierr.InvalidRequest("end %q must be a date like 2026-12-31 (exclusive)", req.End)
		}
	}
	plan := costPlan{start: start.Format(time.DateOnly), end: end.Format(time.DateOnly), granularity: cetypes.GranularityDaily}
	limit := maxDailyCostDays
	if req.Monthly {
		plan.granularity, limit = cetypes.GranularityMonthly, maxMonthlyCostDays
	}
	switch days := int(end.Sub(start).Hours() / 24); {
	case days <= 0:
		return costPlan{}, apierr.InvalidRequest("end must be after start")
	case days > limit:
		return costPlan{}, apierr.New(api.CodeLimitExceeded, "the range has %d days, the limit is %d for %s costs", days, limit, strings.ToLower(string(plan.granularity)))
	}
	groups := req.GroupBy
	if len(groups) == 0 {
		groups = []string{"service"}
	}
	for _, g := range groups {
		d, ok := costDimensions[g]
		if !ok {
			return costPlan{}, apierr.InvalidRequest("unknown cost group %q; groups are service and usage_type", g)
		}
		if slices.Contains(plan.groupBy, g) {
			return costPlan{}, apierr.InvalidRequest("cost group %q is listed twice", g)
		}
		plan.groupBy, plan.dimensions = append(plan.groupBy, g), append(plan.dimensions, d)
	}
	return plan, nil
}

// readCosts also reports whether the budgets were cut at the connector's limit.
func readCosts(ctx context.Context, reader costReader, scope authz.AccountScope, plan costPlan) (api.Costs, bool, error) {
	account, results, cached, err := reader.CostAndUsage(ctx, scope, plan.start, plan.end, plan.granularity, plan.dimensions)
	if err != nil {
		return api.Costs{}, false, err
	}
	list, err := reader.Budgets(ctx, scope)
	if err != nil {
		return api.Costs{}, false, err
	}
	costs := api.Costs{
		Account:     account,
		Start:       plan.start,
		End:         plan.end,
		Granularity: strings.ToLower(string(plan.granularity)),
		GroupBy:     plan.groupBy,
		Top:         []api.CostGroup{},
		Periods:     []api.CostPeriod{},
		Budgets:     []api.Budget{},
		Cached:      cached,

		BudgetsWithheld: list.Withheld,
	}
	totals := map[string]float64{}
	keysOf := map[string][]string{}
	for _, r := range results {
		period := api.CostPeriod{Estimated: r.Estimated, Groups: []api.CostGroup{}}
		if r.TimePeriod != nil {
			period.Start = sdkaws.ToString(r.TimePeriod.Start)
		}
		var groups []api.CostGroup
		for _, g := range r.Groups {
			metric := g.Metrics[aws.CostMetric]
			amount, err := parseAmount(metric.Amount)
			if err != nil {
				return api.Costs{}, false, err
			}
			if costs.Currency == "" {
				costs.Currency = sdkaws.ToString(metric.Unit)
			}
			period.Total += amount
			groups = append(groups, api.CostGroup{Keys: g.Keys, Amount: amount})
			key := strings.Join(g.Keys, "\x00")
			totals[key] += amount
			keysOf[key] = g.Keys
		}
		period.Groups = topGroups(groups, topCostGroups)
		costs.Total += period.Total
		period.Total = cents(period.Total)
		costs.Periods = append(costs.Periods, period)
	}
	var overall []api.CostGroup
	for key, amount := range totals {
		overall = append(overall, api.CostGroup{Keys: keysOf[key], Amount: amount})
	}
	costs.Top = topGroups(overall, topCostTotals)
	costs.Total = cents(costs.Total)
	for _, b := range list.Budgets {
		budget := api.Budget{Name: sdkaws.ToString(b.BudgetName), Type: string(b.BudgetType), TimeUnit: string(b.TimeUnit)}
		if b.BudgetLimit != nil {
			budget.Unit = sdkaws.ToString(b.BudgetLimit.Unit)
		}
		for _, field := range []struct {
			spend  *budgettypes.Spend
			target **float64
		}{{b.BudgetLimit, &budget.Limit}, {actualSpend(b), &budget.Actual}, {forecastSpend(b), &budget.Forecast}} {
			if field.spend == nil {
				continue
			}
			amount, err := parseAmount(field.spend.Amount)
			if err != nil {
				return api.Costs{}, false, err
			}
			amount = cents(amount)
			*field.target = &amount
		}
		costs.Budgets = append(costs.Budgets, budget)
	}
	slices.SortFunc(costs.Budgets, func(a, b api.Budget) int { return strings.Compare(a.Name, b.Name) })
	return costs, list.Truncated, nil
}

// topGroups keeps the n most costly groups, sums the rest as "other" and drops amounts that
// round to zero.
func topGroups(groups []api.CostGroup, n int) []api.CostGroup {
	slices.SortStableFunc(groups, func(a, b api.CostGroup) int {
		if a.Amount != b.Amount {
			return cmpDesc(a.Amount, b.Amount)
		}
		return strings.Compare(strings.Join(a.Keys, ","), strings.Join(b.Keys, ","))
	})
	result := []api.CostGroup{}
	other := 0.0
	for i, g := range groups {
		if i >= n {
			other += g.Amount
			continue
		}
		if g.Amount = cents(g.Amount); g.Amount != 0 {
			result = append(result, g)
		}
	}
	if other = cents(other); other != 0 {
		result = append(result, api.CostGroup{Keys: []string{"other"}, Amount: other})
	}
	return result
}

func actualSpend(b budgettypes.Budget) *budgettypes.Spend {
	if b.CalculatedSpend == nil {
		return nil
	}
	return b.CalculatedSpend.ActualSpend
}

func forecastSpend(b budgettypes.Budget) *budgettypes.Spend {
	if b.CalculatedSpend == nil {
		return nil
	}
	return b.CalculatedSpend.ForecastedSpend
}

// parseAmount parses an amount AWS returns as a decimal string; a missing one is zero.
func parseAmount(s *string) (float64, error) {
	if s == nil {
		return 0, nil
	}
	v, err := strconv.ParseFloat(*s, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
		return 0, apierr.Upstream("AWS returned an amount that is not a number: %q", *s)
	}
	return v, nil
}

func cents(v float64) float64 {
	return math.Round(v*100) / 100
}
