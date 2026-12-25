// Package policy turns user query text into upstream query text restricted to one scope.
// It is the only code allowed to do so: connectors accept only PromQL and LogQL values,
// which cannot be constructed outside this package.
package policy

import (
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/prometheus/common/model"
	"github.com/prometheus/prometheus/model/labels"
	"github.com/prometheus/prometheus/promql/parser"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/logql"
)

// PromQL is a PromQL expression in which every selector carries the scope matchers.
type PromQL struct {
	expr string
}

func (q PromQL) String() string { return q.expr }

// LogQL is a LogQL expression in which every stream selector carries the scope matchers.
type LogQL struct {
	expr      string
	metric    bool
	selectors int
	windows   []time.Duration
}

func (q LogQL) String() string { return q.expr }

// IsMetric reports whether the query returns series instead of log lines.
func (q LogQL) IsMetric() bool { return q.metric }

// ReadSpan is how much time of logs a range query over r reads: every stream selector reads the
// range, and a range aggregation also its window before the range. Loki widens the range of a
// metric query at both ends to whole steps; step is 0 for a log query. The sum saturates, so a
// huge window or step cannot overflow into a short span. When Loki splits the range into pieces
// (its configuration decides how), each piece reads the window again; that is not counted.
func (q LogQL) ReadSpan(r api.TimeRange, step time.Duration) time.Duration {
	var before, after time.Duration
	if step > 0 {
		before = time.Duration(r.From.UnixNano()) % step
		after = (step - time.Duration(r.To.UnixNano())%step) % step
	}
	var total time.Duration
	add := func(d time.Duration) {
		if d > math.MaxInt64-total {
			d = math.MaxInt64 - total
		}
		total += d
	}
	for range q.selectors {
		add(before)
		add(r.To.Sub(r.From))
		add(after)
	}
	for _, window := range q.windows {
		add(window)
	}
	return total
}

var promParser = parser.NewParser(parser.Options{})

// ScopePromQL appends the scope matchers to every selector of the query. Matchers combine
// with AND, so the query can only narrow the scope, never widen it.
func ScopePromQL(scope authz.SelectorScope, query string) (PromQL, error) {
	matchers := scope.Matchers()
	expr, err := promParser.ParseExpr(query)
	if err != nil {
		return PromQL{}, apierr.InvalidQuery("invalid PromQL: %v", err)
	}
	parser.Inspect(expr, func(node parser.Node, _ []parser.Node) error {
		if vs, ok := node.(*parser.VectorSelector); ok {
			vs.LabelMatchers = withScope(vs.LabelMatchers, matchers)
		}
		return nil
	})
	scoped := expr.String()
	if err := verifyPromQL(scoped, matchers); err != nil {
		return PromQL{}, err
	}
	return PromQL{expr: scoped}, nil
}

// verifyPromQL re-parses the serialized query and checks every selector, so a
// serialization bug cannot silently drop the scope.
func verifyPromQL(query string, matchers []*labels.Matcher) error {
	expr, err := promParser.ParseExpr(query)
	if err != nil {
		return fmt.Errorf("scoped PromQL does not parse: %w", err)
	}
	var unscoped bool
	parser.Inspect(expr, func(node parser.Node, _ []parser.Node) error {
		if vs, ok := node.(*parser.VectorSelector); ok && !containsAll(vs.LabelMatchers, matchers) {
			unscoped = true
		}
		return nil
	})
	if unscoped {
		return fmt.Errorf("scoped PromQL has a selector without scope matchers: %s", query)
	}
	return nil
}

// ScopeLogQL appends the scope matchers to every stream selector of the query.
func ScopeLogQL(scope authz.SelectorScope, query string) (LogQL, error) {
	matchers := scope.Matchers()
	parsed, err := logql.Parse(query)
	if err != nil {
		return LogQL{}, apierr.InvalidQuery("invalid LogQL: %v", err)
	}
	scoped := parsed.Rewrite(func(selector []*labels.Matcher) []*labels.Matcher {
		return withScope(selector, matchers)
	})
	if err := verifyLogQL(scoped, matchers); err != nil {
		return LogQL{}, err
	}
	return LogQL{expr: scoped, metric: !parsed.IsLogQuery(), selectors: len(parsed.Selectors()), windows: parsed.Windows()}, nil
}

func verifyLogQL(query string, matchers []*labels.Matcher) error {
	parsed, err := logql.Parse(query)
	if err != nil {
		return fmt.Errorf("scoped LogQL does not parse: %w", err)
	}
	for _, selector := range parsed.Selectors() {
		if !containsAll(selector, matchers) {
			return fmt.Errorf("scoped LogQL has a selector without scope matchers: %s", query)
		}
	}
	return nil
}

var lokiLabelName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// LogSearchQuery builds a log query from line filters, an optional pipeline and where
// conditions, which become label filters after the pipeline.
func LogSearchQuery(scope authz.SelectorScope, contains []string, pipeline string, where []Where) (LogQL, error) {
	var b strings.Builder
	b.WriteString(scope.Selector())
	for _, text := range contains {
		b.WriteString(" |= ")
		b.WriteString(strconv.Quote(text))
	}
	if pipeline = strings.TrimSpace(pipeline); pipeline != "" {
		b.WriteString(" ")
		b.WriteString(pipeline)
	}
	for _, w := range where {
		if !lokiLabelName.MatchString(w.Field) {
			return LogQL{}, apierr.InvalidRequest("where field %q is not a valid Loki label name", w.Field)
		}
		operator := "="
		if w.Negate {
			operator = "!="
		}
		b.WriteString(" | ")
		b.WriteString(w.Field + operator + strconv.Quote(w.Value))
	}
	q, err := ScopeLogQL(scope, b.String())
	if err != nil {
		return LogQL{}, err
	}
	if q.metric {
		return LogQL{}, apierr.InvalidQuery("the pipeline must keep a log query; use logs query for metric queries")
	}
	return q, nil
}

// LogCountQuery counts the lines of a log query over the whole range, as one instant query.
func LogCountQuery(scope authz.SelectorScope, q LogQL, rangeLength time.Duration) (LogQL, error) {
	if q.metric {
		return LogQL{}, apierr.InvalidQuery("cannot count a metric query")
	}
	seconds := max(int64(rangeLength.Seconds()), 1)
	return ScopeLogQL(scope, fmt.Sprintf("sum(count_over_time(%s [%ds]))", q.expr, seconds))
}

// withScope appends the scope matchers the selector does not already contain.
func withScope(selector, scope []*labels.Matcher) []*labels.Matcher {
	for _, m := range scope {
		if !slices.ContainsFunc(selector, sameMatcher(m)) {
			selector = append(selector, m)
		}
	}
	return selector
}

func containsAll(have, want []*labels.Matcher) bool {
	for _, w := range want {
		if !slices.ContainsFunc(have, sameMatcher(w)) {
			return false
		}
	}
	return true
}

func sameMatcher(m *labels.Matcher) func(*labels.Matcher) bool {
	return func(other *labels.Matcher) bool {
		return other.Type == m.Type && other.Name == m.Name && other.Value == m.Value
	}
}

// Range resolves a window into an absolute range. It never reaches into the future and
// rejects ranges longer than maxRange instead of silently shortening them.
func Range(w api.Window, now time.Time, maxRange, defaultSince time.Duration) (api.TimeRange, error) {
	to := now
	if w.To != nil {
		to = *w.To
	}
	if to.After(now) {
		to = now
	}
	var from time.Time
	switch {
	case w.From != nil:
		from = *w.From
	case w.Since != "":
		since, err := model.ParseDuration(w.Since)
		if err != nil || since <= 0 {
			return api.TimeRange{}, apierr.InvalidRequest("invalid since %q, expected a duration like 30m, 6h or 2d", w.Since)
		}
		from = to.Add(-time.Duration(since))
	default:
		from = to.Add(-defaultSince)
	}
	if !from.Before(to) {
		return api.TimeRange{}, apierr.InvalidRequest("from must be before to")
	}
	if to.Sub(from) > maxRange {
		return api.TimeRange{}, apierr.New(api.CodeLimitExceeded, "range %s exceeds the limit of %s",
			model.Duration(to.Sub(from)), model.Duration(maxRange))
	}
	return api.TimeRange{From: from.UTC(), To: to.UTC()}, nil
}

// DefaultPoints is about how many points per series a step picked without one yields; a
// finer step must be asked for.
const DefaultPoints = 60

// ParseStep parses a step, or picks the first round step that yields at most DefaultPoints
// points. A range r at step s yields floor(r/s)+1 points, as Prometheus and Loki count them. A
// step that yields more than maxPoints is refused rather than raised, so the agent knows the
// resolution it gets.
func ParseStep(raw string, r api.TimeRange, maxPoints int) (time.Duration, error) {
	span := r.To.Sub(r.From)
	if raw == "" {
		return roundStep(MinStep(r, min(DefaultPoints, maxPoints))), nil
	}
	parsed, err := model.ParseDuration(raw)
	if err != nil || parsed <= 0 {
		return 0, apierr.InvalidRequest("invalid step %q", raw)
	}
	step := time.Duration(parsed)
	if step < time.Second {
		return 0, apierr.InvalidRequest("step %s is below the minimum of 1s", raw)
	}
	if points := Points(span, step); points > int64(maxPoints) {
		return 0, apierr.New(api.CodeLimitExceeded, "step %s over %s gives %d points per series, more than the limit of %d; use a step of at least %s or a shorter range",
			raw, model.Duration(span), points, maxPoints, model.Duration(MinStep(r, maxPoints)))
	}
	return step, nil
}

// Points is the number of samples a range query of span at step returns per series.
func Points(span, step time.Duration) int64 {
	return int64(span/step) + 1
}

// MinStep is the finest whole-second step, at least 1s, that yields at most maxPoints points
// over r: floor(span/s)+1 <= maxPoints holds exactly when s > span/maxPoints.
func MinStep(r api.TimeRange, maxPoints int) time.Duration {
	span := r.To.Sub(r.From)
	if maxPoints <= 1 {
		return max(span.Truncate(time.Second)+time.Second, time.Second)
	}
	return max((span/time.Duration(maxPoints)).Truncate(time.Second)+time.Second, time.Second)
}

func roundStep(d time.Duration) time.Duration {
	for _, s := range []time.Duration{
		15 * time.Second, 30 * time.Second, time.Minute, 2 * time.Minute, 5 * time.Minute,
		10 * time.Minute, 15 * time.Minute, 30 * time.Minute, time.Hour, 2 * time.Hour,
		3 * time.Hour, 6 * time.Hour, 12 * time.Hour, 24 * time.Hour,
	} {
		if d <= s {
			return s
		}
	}
	return d.Truncate(time.Hour) + time.Hour
}
