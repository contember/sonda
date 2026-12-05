package query

import (
	"cmp"
	"context"
	"encoding/json"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/prometheus/common/model"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/connector/aws"
	"github.com/contember/sonda/internal/policy"
	"github.com/contember/sonda/internal/shape"
	"github.com/contember/sonda/internal/telemetry"
)

const (
	// maxALBRetained bounds the requests the minutes and connections views keep in memory.
	maxALBRetained = 2_000_000
	// maxALBPoints allows minute steps over the longest access log range.
	maxALBPoints   = 360
	defaultALBStep = "1m"
)

type albLogs struct {
	scope  authz.ALBLogScope
	client *aws.Client
}

func newALBLogs(scope authz.ALBLogScope, client *aws.Client) logBackend {
	return &albLogs{scope: scope, client: client}
}

func (b *albLogs) dialect() api.Dialect { return api.DialectALBAccessLog }

func (b *albLogs) search(ctx context.Context, r api.TimeRange, f policy.LogFilter, limit int) (logSearch, error) {
	q, err := policy.ALBSearch(f)
	if err != nil {
		return logSearch{}, err
	}
	newest, total, err := b.requests(ctx, r, q, limit)
	if err != nil {
		return logSearch{}, err
	}
	return logSearch{query: q.String(), total: total, streams: b.streams(newest, albRequestLine), source: b.sourceRef(q, r)}, nil
}

func (b *albLogs) query(ctx context.Context, r api.TimeRange, text string, limit int, step string) (logQuery, error) {
	q, err := policy.ParseALBQuery(text)
	if err != nil {
		return logQuery{}, err
	}
	result := logQuery{query: q.String(), source: b.sourceRef(q, r)}
	switch q.View() {
	case policy.ALBMinutes:
		if step == "" {
			step = defaultALBStep
		}
		parsedStep, err := policy.ParseStep(step, r, maxALBPoints)
		if err != nil {
			return logQuery{}, err
		}
		result.series, err = b.minutes(ctx, r, q, parsedStep)
		if err != nil {
			return logQuery{}, err
		}
	case policy.ALBConnections:
		conns, err := b.connections(ctx, r, q)
		if err != nil {
			return logQuery{}, err
		}
		if len(conns) > limit {
			conns = conns[:limit]
		}
		entries := make([]telemetry.LogEntry, len(conns))
		for i, c := range conns {
			entries[i] = telemetry.LogEntry{Time: c.start, Line: c.line()}
		}
		result.streams = []telemetry.LogStream{{Labels: b.labels(), Entries: entries}}
	default:
		newest, _, err := b.requests(ctx, r, q, limit)
		if err != nil {
			return logQuery{}, err
		}
		result.streams = b.streams(newest, albRequestLine)
	}
	return result, nil
}

func (b *albLogs) fields(context.Context, api.TimeRange) (api.LogFields, error) {
	result := api.LogFields{Fields: make([]api.LogField, len(policy.ALBFields))}
	for i, name := range policy.ALBFields {
		result.Fields[i] = api.LogField{Name: name}
	}
	return result, nil
}

// requests returns the newest limit matching requests and the number of all of them.
func (b *albLogs) requests(ctx context.Context, r api.TimeRange, q policy.ALBQuery, limit int) ([]*telemetry.ALBRequest, int64, error) {
	newest := albNewest{limit: limit}
	var total int64
	err := b.read(ctx, r, q, func(entry *telemetry.ALBRequest) error {
		total++
		newest.add(entry)
		return nil
	})
	return newest.heap, total, err
}

// minutes returns per step the p50, p90 and p99 of the measure in milliseconds, the number of
// requests and the number of requests the load balancer answered with 460.
func (b *albLogs) minutes(ctx context.Context, r api.TimeRange, q policy.ALBQuery, step time.Duration) (model.Matrix, error) {
	type bucket struct {
		values   []float64
		requests int
		closed   int
	}
	buckets := map[int64]*bucket{}
	retained := 0
	err := b.read(ctx, r, q, func(entry *telemetry.ALBRequest) error {
		key := entry.Time.Truncate(step).Unix()
		bk := buckets[key]
		if bk == nil {
			bk = &bucket{}
			buckets[key] = bk
		}
		bk.requests++
		if entry.ELBStatus == 460 {
			bk.closed++
		}
		if d, ok := q.Measure().Of(entry); ok {
			if retained++; retained > maxALBRetained {
				return errALBTooMany
			}
			bk.values = append(bk.values, float64(d)/float64(time.Millisecond))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	measure := string(q.Measure())
	series := map[string]*model.SampleStream{}
	order := []string{"p50", "p90", "p99", "requests", "elb_460"}
	for _, stat := range order {
		labels := model.Metric{"stat": model.LabelValue(stat)}
		if strings.HasPrefix(stat, "p") {
			labels["measure"], labels["unit"] = model.LabelValue(measure), "ms"
		}
		series[stat] = &model.SampleStream{Metric: labels}
	}
	keys := make([]int64, 0, len(buckets))
	for key := range buckets {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		bk := buckets[key]
		at := model.TimeFromUnix(key)
		add := func(stat string, v float64) {
			series[stat].Values = append(series[stat].Values, model.SamplePair{Timestamp: at, Value: model.SampleValue(v)})
		}
		if len(bk.values) > 0 {
			slices.Sort(bk.values)
			add("p50", percentile(bk.values, 0.50))
			add("p90", percentile(bk.values, 0.90))
			add("p99", percentile(bk.values, 0.99))
		}
		add("requests", float64(bk.requests))
		add("elb_460", float64(bk.closed))
	}
	matrix := model.Matrix{}
	for _, stat := range order {
		if len(series[stat].Values) > 0 {
			matrix = append(matrix, series[stat])
		}
	}
	return matrix, nil
}

// percentile is the nearest-rank percentile of sorted values.
func percentile(sorted []float64, p float64) float64 {
	rank := int(math.Ceil(p*float64(len(sorted)))) - 1
	return sorted[max(rank, 0)]
}

type albConnection struct {
	client        string
	start, end    time.Time
	requests      int
	maxConcurrent int
	intervals     [][2]int64
}

func (c *albConnection) line() string {
	encoded, _ := json.Marshal(struct {
		Client        string    `json:"client"`
		Start         time.Time `json:"start"`
		End           time.Time `json:"end"`
		Requests      int       `json:"requests"`
		MaxConcurrent int       `json:"max_concurrent"`
	}{c.client, c.start, c.end, c.requests, c.maxConcurrent})
	return string(encoded)
}

// connections groups requests by client ip:port, which the load balancer keeps for the life of a
// connection, newest first. A request spans from its creation to its response; max concurrent is
// the most requests of the connection open at one instant.
func (b *albLogs) connections(ctx context.Context, r api.TimeRange, q policy.ALBQuery) ([]*albConnection, error) {
	conns := map[string]*albConnection{}
	retained := 0
	err := b.read(ctx, r, q, func(entry *telemetry.ALBRequest) error {
		if retained++; retained > maxALBRetained {
			return errALBTooMany
		}
		start := entry.Created
		if start.IsZero() {
			start = entry.Time
		}
		c := conns[entry.Client]
		if c == nil {
			c = &albConnection{client: entry.Client, start: start, end: entry.Time}
			conns[entry.Client] = c
		}
		c.requests++
		if start.Before(c.start) {
			c.start = start
		}
		if entry.Time.After(c.end) {
			c.end = entry.Time
		}
		c.intervals = append(c.intervals, [2]int64{start.UnixNano(), entry.Time.UnixNano()})
		return nil
	})
	if err != nil {
		return nil, err
	}
	result := make([]*albConnection, 0, len(conns))
	for _, c := range conns {
		c.maxConcurrent = maxOverlap(c.intervals)
		c.intervals = nil
		result = append(result, c)
	}
	slices.SortFunc(result, func(a, b *albConnection) int {
		return cmp.Or(b.start.Compare(a.start), strings.Compare(a.client, b.client))
	})
	return result, nil
}

// maxOverlap is the most intervals open at one instant; an interval that ends when another
// starts does not overlap it.
func maxOverlap(intervals [][2]int64) int {
	type event struct {
		at    int64
		delta int
	}
	events := make([]event, 0, 2*len(intervals))
	for _, iv := range intervals {
		events = append(events, event{iv[0], 1}, event{iv[1], -1})
	}
	slices.SortFunc(events, func(a, b event) int { return cmp.Or(cmp.Compare(a.at, b.at), cmp.Compare(a.delta, b.delta)) })
	open, most := 0, 0
	for _, e := range events {
		open += e.delta
		most = max(most, open)
	}
	return most
}

var errALBTooMany = apierr.New(api.CodeLimitExceeded, "more than %d matching requests; filter by host or client, or narrow the range", maxALBRetained)

func (b *albLogs) read(ctx context.Context, r api.TimeRange, q policy.ALBQuery, visit func(*telemetry.ALBRequest) error) error {
	recordQuery(ctx, b.scope.Target, q.String())
	_, err := b.client.ALBRequests(ctx, b.scope, r, q.Match, visit)
	return err
}

func (b *albLogs) labels() map[string]string {
	return map[string]string{"load_balancer": b.scope.Logs().LoadBalancer}
}

func (b *albLogs) streams(requests []*telemetry.ALBRequest, line func(*telemetry.ALBRequest) string) []telemetry.LogStream {
	entries := make([]telemetry.LogEntry, len(requests))
	for i, request := range requests {
		entries[i] = telemetry.LogEntry{Time: request.Time, Line: line(request)}
	}
	return []telemetry.LogStream{{Labels: b.labels(), Entries: entries}}
}

func (b *albLogs) sourceRef(q policy.ALBQuery, r api.TimeRange) api.SourceRef {
	return shape.ALBLogsSourceRef(b.scope.Logs(), q.String(), r)
}

// albRequestLine renders a request as JSON with durations in milliseconds; an unknown duration
// is left out. It drops the query string and the user agent.
func albRequestLine(r *telemetry.ALBRequest) string {
	ms := func(d time.Duration, ok bool) *float64 {
		if !ok {
			return nil
		}
		v := math.Round(float64(d)/float64(time.Microsecond)) / 1000
		return &v
	}
	delay, delayOK := r.DeliveryDelay()
	line := struct {
		Created      *time.Time `json:"created,omitempty"`
		RequestMs    *float64   `json:"request_ms,omitempty"`
		TargetMs     *float64   `json:"target_ms,omitempty"`
		ResponseMs   *float64   `json:"response_ms,omitempty"`
		DelayMs      *float64   `json:"delay_ms,omitempty"`
		ELBStatus    int        `json:"elb_status"`
		TargetStatus string     `json:"target_status"`
		Received     int64      `json:"received"`
		Sent         int64      `json:"sent"`
		Client       string     `json:"client"`
		Type         string     `json:"type"`
		Method       string     `json:"method"`
		Host         string     `json:"host"`
		Path         string     `json:"path"`
	}{
		RequestMs:    ms(r.RequestTime, r.RequestTime >= 0),
		TargetMs:     ms(r.TargetTime, r.TargetTime >= 0),
		ResponseMs:   ms(r.ResponseTime, r.ResponseTime >= 0),
		DelayMs:      ms(delay, delayOK),
		ELBStatus:    r.ELBStatus,
		TargetStatus: "-",
		Received:     r.Received,
		Sent:         r.Sent,
		Client:       r.Client,
		Type:         r.Type,
		Method:       r.Method,
		Host:         r.Host,
		Path:         r.Path,
	}
	if !r.Created.IsZero() {
		line.Created = &r.Created
	}
	if r.TargetStatus != 0 {
		line.TargetStatus = strconv.Itoa(r.TargetStatus)
	}
	encoded, _ := json.Marshal(line)
	return string(encoded)
}

// albNewest keeps the newest requests in a min-heap by time, whose root is the oldest kept.
type albNewest struct {
	limit int
	heap  []*telemetry.ALBRequest
}

func (n *albNewest) add(r *telemetry.ALBRequest) {
	if n.limit <= 0 {
		return
	}
	if len(n.heap) < n.limit {
		n.heap = append(n.heap, r)
		for i := len(n.heap) - 1; i > 0; {
			parent := (i - 1) / 2
			if !n.heap[i].Time.Before(n.heap[parent].Time) {
				break
			}
			n.heap[i], n.heap[parent] = n.heap[parent], n.heap[i]
			i = parent
		}
		return
	}
	if !r.Time.After(n.heap[0].Time) {
		return
	}
	n.heap[0] = r
	for i := 0; ; {
		smallest := i
		for _, child := range []int{2*i + 1, 2*i + 2} {
			if child < len(n.heap) && n.heap[child].Time.Before(n.heap[smallest].Time) {
				smallest = child
			}
		}
		if smallest == i {
			return
		}
		n.heap[i], n.heap[smallest] = n.heap[smallest], n.heap[i]
		i = smallest
	}
}
