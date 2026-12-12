package aws

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/budgets"
	budgettypes "github.com/aws/aws-sdk-go-v2/service/budgets/types"
	"github.com/aws/aws-sdk-go-v2/service/costexplorer"
	cetypes "github.com/aws/aws-sdk-go-v2/service/costexplorer/types"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/authz"
)

// costExplorerAPI is the Cost Explorer call the connector uses.
type costExplorerAPI interface {
	GetCostAndUsage(ctx context.Context, in *costexplorer.GetCostAndUsageInput, opts ...func(*costexplorer.Options)) (*costexplorer.GetCostAndUsageOutput, error)
}

// budgetsAPI is the AWS Budgets call the connector uses.
type budgetsAPI interface {
	DescribeBudgets(ctx context.Context, in *budgets.DescribeBudgetsInput, opts ...func(*budgets.Options)) (*budgets.DescribeBudgetsOutput, error)
}

const (
	// billingRegion serves Cost Explorer and Budgets whatever the source's region.
	billingRegion = "us-east-1"
	// CostMetric is the cost Sonda reports: what the account is charged before credits.
	CostMetric = "UnblendedCost"
	// maxCostPages stops reading one cost query; each page is a billed request.
	maxCostPages = 5
	// costRequestsPerDay caps the billed Cost Explorer requests of one source per process and
	// UTC day; at 0.01 USD a request that is 1 USD.
	costRequestsPerDay = 100
	// costCacheTTL is how long a cost result is reused; Cost Explorer refreshes a few times a day.
	costCacheTTL = time.Hour
	maxBudgets   = 100
)

// costCache keeps cost results of one source and counts its billed requests per UTC day.
type costCache struct {
	mu       sync.Mutex
	now      func() time.Time
	entries  map[string]costEntry
	day      string
	requests int
}

type costEntry struct {
	results []cetypes.ResultByTime
	expires time.Time
}

func newCostCache(now func() time.Time) *costCache {
	return &costCache{now: now, entries: map[string]costEntry{}}
}

func (c *costCache) get(key string) ([]cetypes.ResultByTime, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[key]
	if !ok || !c.now().Before(entry.expires) {
		delete(c.entries, key)
		return nil, false
	}
	return entry.results, true
}

func (c *costCache) put(key string, results []cetypes.ResultByTime) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	for k, e := range c.entries {
		if !now.Before(e.expires) {
			delete(c.entries, k)
		}
	}
	c.entries[key] = costEntry{results: results, expires: now.Add(costCacheTTL)}
}

// reserve counts one billed request, or reports that today's requests are used up.
func (c *costCache) reserve() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if day := c.now().UTC().Format(time.DateOnly); day != c.day {
		c.day, c.requests = day, 0
	}
	if c.requests >= costRequestsPerDay {
		return false
	}
	c.requests++
	return true
}

// CostAndUsage reads the unblended cost of the source's account from start to end (dates, end
// exclusive) per period, grouped by the dimensions in groupBy. The request always filters on
// LINKED_ACCOUNT = the account of Sonda's credentials, so a management account never returns
// other accounts' costs. Results are cached for an hour; it reports whether they came from the
// cache.
func (c *Client) CostAndUsage(ctx context.Context, scope authz.AccountScope, start, end string, granularity cetypes.Granularity, groupBy []cetypes.Dimension) (string, []cetypes.ResultByTime, bool, error) {
	if scope.Source() != c.source {
		return "", nil, false, c.outsideScope()
	}
	account, err := c.account(ctx)
	if err != nil {
		return "", nil, false, err
	}
	keys := make([]string, len(groupBy))
	groups := make([]cetypes.GroupDefinition, len(groupBy))
	for i, d := range groupBy {
		keys[i] = string(d)
		groups[i] = cetypes.GroupDefinition{Type: cetypes.GroupDefinitionTypeDimension, Key: sdkaws.String(string(d))}
	}
	key := strings.Join([]string{account, start, end, string(granularity), strings.Join(keys, ",")}, "|")
	if results, ok := c.costCache.get(key); ok {
		return account, results, true, nil
	}
	in := &costexplorer.GetCostAndUsageInput{
		TimePeriod:  &cetypes.DateInterval{Start: sdkaws.String(start), End: sdkaws.String(end)},
		Granularity: granularity,
		Metrics:     []string{CostMetric},
		Filter:      &cetypes.Expression{Dimensions: &cetypes.DimensionValues{Key: cetypes.DimensionLinkedAccount, Values: []string{account}}},
		GroupBy:     groups,
	}
	var results []cetypes.ResultByTime
	for page := 0; ; page++ {
		if page == maxCostPages {
			return "", nil, false, apierr.New(api.CodeLimitExceeded, "the costs span more than %d pages; narrow the range or group by fewer dimensions", maxCostPages)
		}
		if !c.costCache.reserve() {
			return "", nil, false, apierr.New(api.CodeRateLimited, "source %s used its %d Cost Explorer requests for today (each is billed); retry tomorrow or repeat a cached query", c.source.Name, costRequestsPerDay)
		}
		out, err := c.costExplorer.GetCostAndUsage(ctx, in)
		if err != nil {
			return "", nil, false, c.apiError("GetCostAndUsage", err)
		}
		results = mergeCostPages(results, out.ResultsByTime)
		if sdkaws.ToString(out.NextPageToken) == "" {
			break
		}
		in.NextPageToken = out.NextPageToken
	}
	c.costCache.put(key, results)
	return account, results, false, nil
}

// mergeCostPages appends a page: a later page continues the groups of a period the previous
// page started.
func mergeCostPages(results, page []cetypes.ResultByTime) []cetypes.ResultByTime {
	for _, r := range page {
		if n := len(results); n > 0 && sdkaws.ToString(results[n-1].TimePeriod.Start) == sdkaws.ToString(r.TimePeriod.Start) {
			results[n-1].Groups = append(results[n-1].Groups, r.Groups...)
			continue
		}
		results = append(results, r)
	}
	return results
}

// Budgets describes the budgets of the source's account.
func (c *Client) Budgets(ctx context.Context, scope authz.AccountScope) ([]budgettypes.Budget, error) {
	if scope.Source() != c.source {
		return nil, c.outsideScope()
	}
	account, err := c.account(ctx)
	if err != nil {
		return nil, err
	}
	var (
		list []budgettypes.Budget
		next *string
	)
	for {
		out, err := c.budgets.DescribeBudgets(ctx, &budgets.DescribeBudgetsInput{AccountId: sdkaws.String(account), MaxResults: sdkaws.Int32(maxBudgets), NextToken: next})
		var notFound *budgettypes.NotFoundException
		// AWS Budgets answers an account without budgets with NotFoundException.
		if errors.As(err, &notFound) {
			return nil, nil
		}
		if err != nil {
			return nil, c.apiError("DescribeBudgets", err)
		}
		list = append(list, out.Budgets...)
		if sdkaws.ToString(out.NextToken) == "" || len(list) >= maxBudgets {
			return list[:min(len(list), maxBudgets)], nil
		}
		next = out.NextToken
	}
}
