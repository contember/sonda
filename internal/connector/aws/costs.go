package aws

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/budgets"
	budgettypes "github.com/aws/aws-sdk-go-v2/service/budgets/types"
	"github.com/aws/aws-sdk-go-v2/service/costexplorer"
	cetypes "github.com/aws/aws-sdk-go-v2/service/costexplorer/types"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	orgtypes "github.com/aws/aws-sdk-go-v2/service/organizations/types"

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

// organizationsAPI tells whether the account manages an organization.
type organizationsAPI interface {
	DescribeOrganization(ctx context.Context, in *organizations.DescribeOrganizationInput, opts ...func(*organizations.Options)) (*organizations.DescribeOrganizationOutput, error)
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
	// costReadTimeout bounds one shared read of all pages, whatever its callers' own timeouts.
	costReadTimeout = time.Minute
	maxBudgets      = 100
)

// costCache keeps cost results of one source and counts its billed requests per UTC day.
type costCache struct {
	mu       sync.Mutex
	now      func() time.Time
	entries  map[string]costEntry
	day      string
	requests int
	// flights are the reads in progress by key: an identical query waits for one instead of
	// paying for its own.
	flights map[string]*costFlight
}

type costFlight struct {
	done chan struct{}
	// cached is set when the read found its result in the cache and paid nothing.
	cached  bool
	results []cetypes.ResultByTime
	err     error
}

type costEntry struct {
	results []cetypes.ResultByTime
	// tooLarge remembers a query that spans more than maxCostPages, so a retry is not billed.
	tooLarge bool
	expires  time.Time
}

func newCostCache(now func() time.Time) *costCache {
	return &costCache{now: now, entries: map[string]costEntry{}, flights: map[string]*costFlight{}}
}

func (c *costCache) get(key string) (costEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[key]
	if !ok || !c.now().Before(entry.expires) {
		delete(c.entries, key)
		return costEntry{}, false
	}
	return entry, true
}

func (c *costCache) put(key string, entry costEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	for k, e := range c.entries {
		if !now.Before(e.expires) {
			delete(c.entries, k)
		}
	}
	entry.expires = now.Add(costCacheTTL)
	c.entries[key] = entry
}

// join returns the read in progress for key and false, or registers a new one and true; the
// caller of a new read must finish it.
func (c *costCache) join(key string) (*costFlight, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if f, ok := c.flights[key]; ok {
		return f, false
	}
	f := &costFlight{done: make(chan struct{})}
	c.flights[key] = f
	return f, true
}

func (c *costCache) finish(key string, f *costFlight, results []cetypes.ResultByTime, err error) {
	c.mu.Lock()
	delete(c.flights, key)
	c.mu.Unlock()
	f.results, f.err = results, err
	close(f.done)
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
	if entry, ok := c.costCache.get(key); ok {
		if entry.tooLarge {
			return "", nil, false, tooManyCostPages()
		}
		return account, entry.results, true, nil
	}
	in := &costexplorer.GetCostAndUsageInput{
		TimePeriod:  &cetypes.DateInterval{Start: sdkaws.String(start), End: sdkaws.String(end)},
		Granularity: granularity,
		Metrics:     []string{CostMetric},
		Filter:      &cetypes.Expression{Dimensions: &cetypes.DimensionValues{Key: cetypes.DimensionLinkedAccount, Values: []string{account}}},
		GroupBy:     groups,
	}
	flight, leader := c.costCache.join(key)
	if leader {
		// Other callers wait for this billed read, so it must not end when the first one's
		// request does.
		go func() {
			readCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), costReadTimeout)
			defer cancel()
			results, cached, err := c.readCosts(readCtx, key, in)
			flight.cached = cached
			c.costCache.finish(key, flight, results, err)
		}()
	}
	select {
	case <-flight.done:
	case <-ctx.Done():
		return "", nil, false, ctx.Err()
	}
	if flight.err != nil {
		return "", nil, false, flight.err
	}
	return account, flight.results, !leader || flight.cached, nil
}

// readCosts pages through one billed cost query and caches its result. It reports whether the
// result was cached already: a read of the same query may have ended before this one started.
func (c *Client) readCosts(ctx context.Context, key string, in *costexplorer.GetCostAndUsageInput) ([]cetypes.ResultByTime, bool, error) {
	if entry, ok := c.costCache.get(key); ok {
		if entry.tooLarge {
			return nil, false, tooManyCostPages()
		}
		return entry.results, true, nil
	}
	var results []cetypes.ResultByTime
	for page := 0; ; page++ {
		if page == maxCostPages {
			c.costCache.put(key, costEntry{tooLarge: true})
			return nil, false, tooManyCostPages()
		}
		if !c.costCache.reserve() {
			return nil, false, apierr.New(api.CodeRateLimited, "source %s used its %d Cost Explorer requests for today (each is billed); retry tomorrow or repeat a cached query", c.source.Name, costRequestsPerDay)
		}
		out, err := c.costExplorer.GetCostAndUsage(ctx, in)
		if err != nil {
			return nil, false, c.apiError("GetCostAndUsage", err)
		}
		if results, err = c.mergeCostPage(results, out.ResultsByTime); err != nil {
			return nil, false, err
		}
		if sdkaws.ToString(out.NextPageToken) == "" {
			break
		}
		in.NextPageToken = out.NextPageToken
	}
	slices.SortStableFunc(results, func(a, b cetypes.ResultByTime) int {
		return strings.Compare(*a.TimePeriod.Start, *b.TimePeriod.Start)
	})
	c.costCache.put(key, costEntry{results: results})
	return results, false, nil
}

func tooManyCostPages() error {
	return apierr.New(api.CodeLimitExceeded, "the costs span more than %d pages; narrow the range or group by fewer dimensions", maxCostPages)
}

// mergeCostPage adds a page to the periods read so far: a page may continue the groups of any
// period an earlier page started.
func (c *Client) mergeCostPage(results, page []cetypes.ResultByTime) ([]cetypes.ResultByTime, error) {
	for _, r := range page {
		if r.TimePeriod == nil || sdkaws.ToString(r.TimePeriod.Start) == "" {
			return nil, apierr.Upstream("source %s: Cost Explorer returned a period without a start", c.source.Name)
		}
		i := slices.IndexFunc(results, func(seen cetypes.ResultByTime) bool {
			return *seen.TimePeriod.Start == *r.TimePeriod.Start
		})
		if i < 0 {
			results = append(results, r)
			continue
		}
		results[i].Groups = append(results[i].Groups, r.Groups...)
	}
	return results, nil
}

// BudgetList is the part of the account's budgets Sonda may return.
type BudgetList struct {
	Budgets []budgettypes.Budget
	// Withheld counts budgets left out because they may track other accounts' spend.
	Withheld int
	// Truncated reports that the account has more than maxBudgets budgets.
	Truncated bool
}

// Budgets describes the budgets of the source's account. In an organization's management account
// a budget without a filter tracks every member account, so there only budgets whose filter
// names this account alone are returned.
func (c *Client) Budgets(ctx context.Context, scope authz.AccountScope) (BudgetList, error) {
	if scope.Source() != c.source {
		return BudgetList{}, c.outsideScope()
	}
	account, err := c.account(ctx)
	if err != nil {
		return BudgetList{}, err
	}
	management, err := c.managesOrganization(ctx, account)
	if err != nil {
		return BudgetList{}, err
	}
	var (
		list BudgetList
		read int
		next *string
	)
	for {
		out, err := c.budgets.DescribeBudgets(ctx, &budgets.DescribeBudgetsInput{
			AccountId:            sdkaws.String(account),
			MaxResults:           sdkaws.Int32(maxBudgets),
			NextToken:            next,
			ShowFilterExpression: sdkaws.Bool(true),
		})
		var notFound *budgettypes.NotFoundException
		// AWS Budgets answers an account without budgets with NotFoundException.
		if errors.As(err, &notFound) {
			return list, nil
		}
		if err != nil {
			return BudgetList{}, c.apiError("DescribeBudgets", err)
		}
		for _, b := range out.Budgets {
			if management && !confinedToAccount(b, account) {
				list.Withheld++
				continue
			}
			list.Budgets = append(list.Budgets, b)
		}
		read += len(out.Budgets)
		if sdkaws.ToString(out.NextToken) == "" {
			return list, nil
		}
		if read >= maxBudgets {
			list.Truncated = true
			return list, nil
		}
		next = out.NextToken
	}
}

// managesOrganization reports whether account is the management account of an organization.
// When Organizations denies the call, it answers yes, so budgets that may span the
// organization stay out.
func (c *Client) managesOrganization(ctx context.Context, account string) (bool, error) {
	out, err := c.organization.DescribeOrganization(ctx, &organizations.DescribeOrganizationInput{})
	var (
		notInUse *orgtypes.AWSOrganizationsNotInUseException
		denied   *orgtypes.AccessDeniedException
	)
	switch {
	case errors.As(err, &notInUse):
		return false, nil
	case errors.As(err, &denied):
		return true, nil
	case err != nil:
		return false, c.apiError("DescribeOrganization", err)
	case out.Organization == nil:
		return false, apierr.Upstream("source %s: DescribeOrganization returned no organization", c.source.Name)
	}
	return sdkaws.ToString(out.Organization.MasterAccountId) == account, nil
}

// confinedToAccount reports whether the budget's filter limits it to the account alone.
func confinedToAccount(b budgettypes.Budget, account string) bool {
	if b.FilterExpression != nil {
		return expressionNamesAccount(*b.FilterExpression, account)
	}
	return slices.Equal(b.CostFilters["LinkedAccount"], []string{account})
}

// expressionNamesAccount reports whether e requires LINKED_ACCOUNT to equal account, directly or
// as one operand of an And.
func expressionNamesAccount(e budgettypes.Expression, account string) bool {
	if d := e.Dimensions; d != nil {
		return d.Key == budgettypes.DimensionLinkedAccount &&
			slices.Equal(d.Values, []string{account}) &&
			(len(d.MatchOptions) == 0 || slices.Equal(d.MatchOptions, []budgettypes.MatchOption{budgettypes.MatchOptionEquals})) &&
			e.Or == nil && e.Not == nil && e.And == nil
	}
	return e.Or == nil && e.Not == nil &&
		slices.ContainsFunc(e.And, func(operand budgettypes.Expression) bool { return expressionNamesAccount(operand, account) })
}
