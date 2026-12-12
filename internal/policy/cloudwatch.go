package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/insights"
	"github.com/contember/sonda/internal/telemetry"
)

// maxInsightsQueryLength is the StartQuery limit of the query string.
const maxInsightsQueryLength = 10000

// maxCloudWatchDimensions is the GetMetricData limit of dimensions per metric.
const maxCloudWatchDimensions = 30

// InsightsQuery is a Logs Insights query that cannot select log groups by itself.
type InsightsQuery struct {
	text      string
	aggregate bool
}

func (q InsightsQuery) String() string { return q.text }

// Aggregates reports whether the query has a stats stage, so its rows are statistics, not events.
func (q InsightsQuery) Aggregates() bool { return q.aggregate }

// insightsCommands are the commands that read only the rows of the query's own log groups.
// Every other command is rejected: SOURCE, join and appendcols read other log groups, lookup
// and cidrlookup read account-wide tables, and unmask reveals masked data.
var insightsCommands = []string{
	"anomaly", "dedup", "diff", "display", "fields", "filter", "filterindex", "limit", "parse",
	"pattern", "sort", "stats", "unnest", "where",
}

// insightsBannedWords are rejected as bare words anywhere, because the first stage of a
// subquery follows '(' and the lexer cannot tell it from an expression. unmask is also a
// function.
var insightsBannedWords = []string{"source", "unmask", "lookup", "cidrlookup", "join", "appendcols"}

// aggregateCommands are the commands of an aggregate-only binding: they filter, aggregate and
// order rows, but cannot return, extract or reshape raw events.
var aggregateCommands = []string{"filter", "stats", "sort", "limit", "display"}

// aggregateFunctions are the documented Logs Insights functions an aggregate-only binding may
// call, lower-cased. Each reads only its arguments, so an unknown name is refused rather than
// trusted to be a function.
var aggregateFunctions = []string{
	// stats
	"avg", "count", "count_distinct", "max", "min", "pct", "stddev", "sum",
	"earliest", "latest", "sortsfirst", "sortslast",
	// general, string and number
	"ispresent", "coalesce", "isempty", "isblank", "concat", "ltrim", "rtrim", "trim", "strlen",
	"toupper", "tolower", "substr", "replace", "strcontains",
	"abs", "ceil", "floor", "greatest", "least", "log", "sqrt",
	// date and time
	"bin", "datefloor", "dateceil", "frommillis", "tomillis",
	// IP address
	"isvalidip", "isvalidipv4", "isvalidipv6", "isipinsubnet", "isipv4insubnet", "isipv6insubnet",
}

// ScopeInsights accepts a query whose stages use only allowed commands. The log groups come
// only from the scope, which the connector passes to StartQuery. An aggregate-only scope also
// needs a stats stage and limits the fields the query references.
func ScopeInsights(scope authz.LogGroupScope, text string) (InsightsQuery, error) {
	if utf8.RuneCountInString(text) > maxInsightsQueryLength {
		return InsightsQuery{}, apierr.InvalidQuery("query is longer than %d characters", maxInsightsQueryLength)
	}
	parsed, err := insights.Parse(text)
	if err != nil {
		return InsightsQuery{}, apierr.InvalidQuery("invalid Logs Insights query: %v", err)
	}
	for _, command := range append(parsed.Commands(), parsed.NestedCommands()...) {
		if command == "source" {
			return InsightsQuery{}, errSourceNotAllowed
		}
		if !slices.Contains(insightsCommands, command) {
			return InsightsQuery{}, apierr.InvalidQuery("command %s is not allowed; allowed commands: %s", command, strings.Join(insightsCommands, ", "))
		}
	}
	for _, word := range parsed.Words() {
		if word == "source" {
			return InsightsQuery{}, errSourceNotAllowed
		}
		if slices.Contains(insightsBannedWords, word) {
			return InsightsQuery{}, apierr.InvalidQuery("%s is not allowed anywhere in the query; quote a field of that name in backticks", word)
		}
	}
	if allowed := scope.AggregateFields(); allowed != nil {
		if err := checkAggregate(parsed, allowed); err != nil {
			return InsightsQuery{}, err
		}
	}
	return InsightsQuery{text: text, aggregate: slices.Contains(parsed.Commands(), "stats")}, nil
}

// checkAggregate lets a query of an aggregate-only scope reference only allowed fields,
// @timestamp, and the aliases of an earlier stats stage. Filters are covered too, because a
// filter on any other field answers whether some event holds a value. Subqueries are refused.
func checkAggregate(parsed insights.Query, allowed []string) error {
	if len(parsed.NestedCommands()) > 0 {
		return apierr.InvalidQuery("this log binding is aggregate-only: subqueries are not allowed")
	}
	aliases := map[string]bool{}
	hasStats := false
	for _, stage := range parsed.Stages() {
		if !slices.Contains(aggregateCommands, stage.Command) {
			return apierr.InvalidQuery("this log binding is aggregate-only: command %s is not allowed; allowed commands: %s", stage.Command, strings.Join(aggregateCommands, ", "))
		}
		if stage.Subquery {
			return apierr.InvalidQuery("this log binding is aggregate-only: subqueries are not allowed")
		}
		for _, function := range stage.Functions {
			if !slices.Contains(aggregateFunctions, function) {
				return apierr.InvalidQuery("this log binding is aggregate-only: function %s is not allowed; allowed functions: %s", function, strings.Join(aggregateFunctions, ", "))
			}
		}
		for _, field := range stage.Fields {
			if field == "*" {
				return apierr.InvalidQuery("this log binding is aggregate-only: * is allowed only in count(*) and as multiplication")
			}
			if !aliases[field] && !aggregateFieldAllowed(allowed, field) {
				return apierr.InvalidQuery("this log binding is aggregate-only: field %s is not allowed; allowed fields: %s, @timestamp and aliases (as) of an earlier stats stage", field, strings.Join(allowed, ", "))
			}
		}
		if stage.Command != "stats" {
			continue
		}
		hasStats = true
		for _, alias := range stage.Aliases {
			if strings.HasPrefix(alias, "@") {
				return apierr.InvalidQuery("this log binding is aggregate-only: alias %s must not start with @", alias)
			}
			aliases[alias] = true
		}
	}
	if !hasStats {
		return apierr.InvalidQuery("this log binding is aggregate-only: the query needs a stats stage, e.g. stats count(*) by %s; allowed fields: %s", allowed[0], strings.Join(allowed, ", "))
	}
	return nil
}

// InsightsFieldAllowed reports whether a query of the scope may reference the field: any field
// in a scope that returns events, else @timestamp and the allowlist.
func InsightsFieldAllowed(scope authz.LogGroupScope, name string) bool {
	allowed := scope.AggregateFields()
	return allowed == nil || aggregateFieldAllowed(allowed, name)
}

// aggregateFieldAllowed matches a field name exactly, case included, against the allowlist; a
// "*" segment matches one array index.
func aggregateFieldAllowed(allowed []string, name string) bool {
	if name == "@timestamp" {
		return true
	}
	parts := strings.Split(name, ".")
	return slices.ContainsFunc(allowed, func(pattern string) bool {
		patternParts := strings.Split(pattern, ".")
		if len(patternParts) != len(parts) {
			return false
		}
		for i, part := range patternParts {
			if part == "*" && !isArrayIndex(parts[i]) || part != "*" && part != parts[i] {
				return false
			}
		}
		return true
	})
}

func isArrayIndex(segment string) bool {
	return segment != "" && strings.Trim(segment, "0123456789") == ""
}

var errSourceNotAllowed = apierr.InvalidQuery("SOURCE is not allowed; the service's log groups are selected by Sonda (quote a field named source in backticks)")

// InsightsSearch builds a query that returns the newest matching events of the scope.
func InsightsSearch(scope authz.LogGroupScope, f LogFilter, limit int) (InsightsQuery, error) {
	if strings.TrimSpace(f.Pipeline) != "" {
		return InsightsQuery{}, apierr.InvalidRequest("pipeline is supported only for Loki sources")
	}
	if allowed := scope.AggregateFields(); allowed != nil {
		return InsightsQuery{}, apierr.InvalidRequest("logs search returns raw events, and this log binding is aggregate-only; use logs query with a stats stage, e.g. stats count(*) by %s; allowed fields: %s", allowed[0], strings.Join(allowed, ", "))
	}
	stages := []string{"fields @timestamp, @message, @logStream"}
	for _, text := range f.Contains {
		literal, err := insightsString(text)
		if err != nil {
			return InsightsQuery{}, apierr.InvalidRequest("contains %q: %v", text, err)
		}
		stages = append(stages, "filter @message like "+literal)
	}
	for _, w := range f.Where {
		field, err := insightsField(w.Field)
		if err != nil {
			return InsightsQuery{}, apierr.InvalidRequest("where field %q: %v", w.Field, err)
		}
		literal, err := insightsString(w.Value)
		if err != nil {
			return InsightsQuery{}, apierr.InvalidRequest("where %s value %q: %v", w.Field, w.Value, err)
		}
		operator := "="
		if w.Negate {
			operator = "!="
		}
		stages = append(stages, "filter "+field+" "+operator+" "+literal)
	}
	stages = append(stages, "sort @timestamp desc", "limit "+strconv.Itoa(min(limit, insights.MaxRows)))
	return ScopeInsights(scope, strings.Join(stages, " | "))
}

// insightsString quotes a value with whichever quote it does not contain, because the lexer
// rejects escaped quotes.
func insightsString(value string) (string, error) {
	quote := `"`
	if strings.Contains(value, `"`) {
		quote = `'`
		if strings.Contains(value, `'`) {
			return "", errors.New("cannot contain both ' and \"")
		}
	}
	var b strings.Builder
	b.WriteString(quote)
	for _, r := range value {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 || r == 0x7f {
				return "", fmt.Errorf("control character %q is not supported", r)
			}
			b.WriteRune(r)
		}
	}
	b.WriteString(quote)
	return b.String(), nil
}

var (
	insightsPlainField  = regexp.MustCompile(`^@?[A-Za-z_][A-Za-z0-9_.]*$`)
	insightsReservedKey = map[string]bool{
		"and": true, "or": true, "not": true, "like": true, "in": true, "as": true, "by": true,
		"asc": true, "desc": true, "source": true,
	}
)

// insightsField writes a field name bare when it is a plain identifier without reserved words,
// and in backticks otherwise. A leading @ stays outside the backticks, as AWS requires.
func insightsField(name string) (string, error) {
	if strings.ContainsAny(name, "`\\\n") {
		return "", fmt.Errorf("backticks, backslashes and line breaks are not supported")
	}
	if insightsPlainField.MatchString(name) && !hasReservedPart(name) {
		return name, nil
	}
	if rest, ok := strings.CutPrefix(name, "@"); ok {
		return "@`" + rest + "`", nil
	}
	return "`" + name + "`", nil
}

func hasReservedPart(name string) bool {
	return slices.ContainsFunc(strings.Split(strings.TrimPrefix(name, "@"), "."), func(part string) bool {
		return insightsReservedKey[strings.ToLower(part)]
	})
}

// CloudWatchMetric is one metric of the scope's namespace, read once per series: a combination
// of the scope's dimension values with the agent's additional dimensions.
type CloudWatchMetric struct {
	namespace string
	metric    string
	stat      string
	series    []map[string]string
}

func (m CloudWatchMetric) Namespace() string { return m.namespace }
func (m CloudWatchMetric) Metric() string    { return m.metric }
func (m CloudWatchMetric) Stat() string      { return m.stat }

// Series returns the dimensions of each series as a copy, so callers cannot change the metric.
func (m CloudWatchMetric) Series() []map[string]string {
	out := make([]map[string]string, len(m.series))
	for i, dimensions := range m.series {
		out[i] = maps.Clone(dimensions)
	}
	return out
}

// String renders the metric as the JSON of the query that runs, with the scope applied. A
// single series keeps its dimensions as an object.
func (m CloudWatchMetric) String() string {
	type single struct {
		Namespace  string            `json:"namespace"`
		Metric     string            `json:"metric"`
		Stat       string            `json:"stat"`
		Dimensions map[string]string `json:"dimensions"`
	}
	type several struct {
		Namespace string              `json:"namespace"`
		Metric    string              `json:"metric"`
		Stat      string              `json:"stat"`
		Series    []map[string]string `json:"series"`
	}
	var encoded []byte
	var err error
	if len(m.series) == 1 {
		encoded, err = json.Marshal(single{m.namespace, m.metric, m.stat, m.series[0]})
	} else {
		encoded, err = json.Marshal(several{m.namespace, m.metric, m.stat, m.series})
	}
	if err != nil {
		return fmt.Sprintf("%s %s %s %v", m.namespace, m.metric, m.stat, m.series)
	}
	return string(encoded)
}

// ScopeCloudWatchMetric adds the scope's namespace and dimensions to a metric query. A metric
// is identified by its exact dimension set, so extra dimensions only narrow the scope, and an
// agent dimension that names a scope dimension must have one of its values.
func ScopeCloudWatchMetric(scope authz.CloudWatchMetricScope, text string) (CloudWatchMetric, error) {
	q, err := decodeCloudWatch(text)
	if err != nil {
		return CloudWatchMetric{}, err
	}
	if q.PerformanceInsights() {
		return CloudWatchMetric{}, apierr.InvalidQuery("%s without a stat is a Performance Insights metric", q.Metric)
	}
	// AWS/RDS has no db.* or os.* metrics, so such a name with a stat is a mistaken PI query.
	if scope.Namespace() == "AWS/RDS" && telemetry.IsPerformanceInsightsMetric(q.Metric) {
		return CloudWatchMetric{}, apierr.InvalidQuery("%s is a Performance Insights metric, which takes no stat (name the statistic in the metric, e.g. db.load.avg) and needs a binding by DBInstanceIdentifier only", q.Metric)
	}
	allowed, err := narrowDimensions(scope, q.Dimensions)
	if err != nil {
		return CloudWatchMetric{}, err
	}
	if len(allowed) > maxCloudWatchDimensions {
		return CloudWatchMetric{}, apierr.InvalidQuery("a metric has at most %d dimensions", maxCloudWatchDimensions)
	}
	return CloudWatchMetric{namespace: scope.Namespace(), metric: q.Metric, stat: q.Stat, series: combinations(allowed)}, nil
}

func decodeCloudWatch(text string) (telemetry.CloudWatchMetricQuery, error) {
	q, err := telemetry.DecodeCloudWatchMetricQuery(text)
	if err != nil {
		return q, apierr.InvalidQuery("invalid %s query: %v", api.DialectCloudWatchMetric, err)
	}
	return q, nil
}

// narrowDimensions returns the scope's dimensions, with each one the agent names narrowed to
// that value, and the agent's other dimensions added.
func narrowDimensions(scope authz.CloudWatchMetricScope, agent map[string]string) (map[string][]string, error) {
	allowed := scope.Dimensions()
	for name, value := range agent {
		if name == "" || value == "" {
			return nil, apierr.InvalidQuery("dimension names and values must not be empty")
		}
		if values, ok := allowed[name]; ok && !slices.Contains(values, value) {
			if len(values) == 1 {
				return nil, apierr.InvalidQuery("dimension %s is fixed to %q for this service", name, values[0])
			}
			return nil, apierr.InvalidQuery("dimension %s must be one of %q for this service", name, values)
		}
		allowed[name] = []string{value}
	}
	return allowed, nil
}

// CloudWatchSeries returns every combination of the scope's dimension values.
func CloudWatchSeries(scope authz.CloudWatchMetricScope) []map[string]string {
	return combinations(scope.Dimensions())
}

// combinations returns every combination of the dimension values, in a stable order.
func combinations(dimensions map[string][]string) []map[string]string {
	result := []map[string]string{{}}
	for _, name := range slices.Sorted(maps.Keys(dimensions)) {
		var next []map[string]string
		for _, partial := range result {
			for _, value := range dimensions[name] {
				combined := maps.Clone(partial)
				combined[name] = value
				next = append(next, combined)
			}
		}
		result = next
	}
	return result
}

// PerformanceInsightsQuery is one Performance Insights metric of the scope's RDS instances,
// optionally split into the top groups of one dimension group.
type PerformanceInsightsQuery struct {
	metric    string
	group     string
	limit     int
	instances []string
}

func (q PerformanceInsightsQuery) Metric() string { return q.metric }

// Group is the dimension group, empty for none.
func (q PerformanceInsightsQuery) Group() string { return q.group }
func (q PerformanceInsightsQuery) Limit() int    { return q.limit }

// Instances returns the DB instance identifiers as a copy.
func (q PerformanceInsightsQuery) Instances() []string { return slices.Clone(q.instances) }

func (q PerformanceInsightsQuery) String() string {
	encoded, err := json.Marshal(struct {
		Metric    string   `json:"metric"`
		By        string   `json:"by,omitempty"`
		Limit     int      `json:"limit,omitempty"`
		Instances []string `json:"instances"`
	}{q.metric, q.group, q.limit, q.instances})
	if err != nil {
		return fmt.Sprintf("%s by %s %v", q.metric, q.group, q.instances)
	}
	return string(encoded)
}

// defaultPerformanceInsightsLimit is how many groups a grouped query returns by default.
const defaultPerformanceInsightsLimit = 10

// IsPerformanceInsightsQuery reports whether the query text names a Performance Insights
// metric. Text that does not decode is not one; ScopeCloudWatchMetric reports the error.
func IsPerformanceInsightsQuery(text string) bool {
	q, err := telemetry.DecodeCloudWatchMetricQuery(text)
	return err == nil && q.PerformanceInsights()
}

// ScopePerformanceInsights reads a Performance Insights query for the scope's DB instances.
// Performance Insights has no dimensions to narrow by, so the scope must name instances only:
// namespace AWS/RDS and the single dimension DBInstanceIdentifier.
func ScopePerformanceInsights(scope authz.CloudWatchMetricScope, text string) (PerformanceInsightsQuery, error) {
	q, err := decodeCloudWatch(text)
	if err != nil {
		return PerformanceInsightsQuery{}, err
	}
	if !q.PerformanceInsights() {
		return PerformanceInsightsQuery{}, apierr.InvalidQuery("%s is not a Performance Insights metric", q.Metric)
	}
	dimensions := scope.Dimensions()
	if scope.Namespace() != "AWS/RDS" || len(dimensions) != 1 || dimensions["DBInstanceIdentifier"] == nil {
		return PerformanceInsightsQuery{}, apierr.InvalidQuery("%s without a stat is a Performance Insights metric, which needs a metrics binding of namespace AWS/RDS with only the DBInstanceIdentifier dimension; add a stat to read a CloudWatch metric", q.Metric)
	}
	for name := range q.Dimensions {
		if name != "DBInstanceIdentifier" {
			return PerformanceInsightsQuery{}, apierr.InvalidQuery("a Performance Insights query takes only the dimension DBInstanceIdentifier")
		}
	}
	allowed, err := narrowDimensions(scope, q.Dimensions)
	if err != nil {
		return PerformanceInsightsQuery{}, err
	}
	result := PerformanceInsightsQuery{metric: q.Metric, group: q.By, instances: allowed["DBInstanceIdentifier"]}
	// One instance's top groups plus its total fit the series cap; several would be cut by name.
	if q.By != "" && len(result.instances) > 1 {
		return PerformanceInsightsQuery{}, apierr.InvalidQuery("a grouped Performance Insights query reads one DB instance; add \"dimensions\": {\"DBInstanceIdentifier\": ...} with one of %q", result.instances)
	}
	if q.By != "" {
		result.limit = q.Limit
		if result.limit == 0 {
			result.limit = defaultPerformanceInsightsLimit
		}
	}
	return result, nil
}
