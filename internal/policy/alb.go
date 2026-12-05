package policy

import (
	"encoding/json"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/telemetry"
)

// ALBView is what an access log query returns.
type ALBView string

const (
	// ALBRequests returns one line per request, newest first.
	ALBRequests ALBView = "requests"
	// ALBMinutes returns series per step: percentiles of a measure, requests and 460s.
	ALBMinutes ALBView = "minutes"
	// ALBConnections returns one line per client connection (ip:port).
	ALBConnections ALBView = "connections"
)

// ALBMeasure is the duration the minutes view takes percentiles of.
type ALBMeasure string

const (
	ALBMeasureDelay    ALBMeasure = "delay"
	ALBMeasureTotal    ALBMeasure = "total"
	ALBMeasureRequest  ALBMeasure = "request"
	ALBMeasureTarget   ALBMeasure = "target"
	ALBMeasureResponse ALBMeasure = "response"
)

var albMeasures = []ALBMeasure{ALBMeasureDelay, ALBMeasureTotal, ALBMeasureRequest, ALBMeasureTarget, ALBMeasureResponse}

// Of returns the measure of a request, false when the load balancer did not log it.
func (m ALBMeasure) Of(r *telemetry.ALBRequest) (time.Duration, bool) {
	var d time.Duration
	switch m {
	case ALBMeasureDelay:
		return r.DeliveryDelay()
	case ALBMeasureTotal:
		if r.Created.IsZero() {
			return 0, false
		}
		return r.Time.Sub(r.Created), true
	case ALBMeasureRequest:
		d = r.RequestTime
	case ALBMeasureTarget:
		d = r.TargetTime
	case ALBMeasureResponse:
		d = r.ResponseTime
	}
	return d, d >= 0
}

// ALBFields are the fields an access log search filters on with where.
var ALBFields = []string{"host", "client", "path", "method", "type", "target", "elb_status", "target_status"}

type albCondition struct {
	field  string
	value  string
	negate bool
}

// ALBQuery is a read of one load balancer's access logs. The load balancer comes from the
// scope; the query only filters its entries and picks the view.
type ALBQuery struct {
	view       ALBView
	measure    ALBMeasure
	conditions []albCondition
	contains   []string
	minDelay   time.Duration
}

func (q ALBQuery) View() ALBView           { return q.view }
func (q ALBQuery) Measure() ALBMeasure     { return q.measure }
func (q ALBQuery) MinDelay() time.Duration { return q.minDelay }

// String renders the query that runs, for the audit log and the response.
func (q ALBQuery) String() string {
	parts := []string{"view=" + string(q.view)}
	if q.view == ALBMinutes {
		parts = append(parts, "measure="+string(q.measure))
	}
	for _, c := range q.conditions {
		operator := "="
		if c.negate {
			operator = "!="
		}
		parts = append(parts, c.field+operator+strconv.Quote(c.value))
	}
	for _, text := range q.contains {
		parts = append(parts, "contains "+strconv.Quote(text))
	}
	if q.minDelay > 0 {
		parts = append(parts, "min_delay="+q.minDelay.String())
	}
	return strings.Join(parts, " ")
}

// Match reports whether a request passes every filter. It is safe for concurrent use.
func (q ALBQuery) Match(r *telemetry.ALBRequest) bool {
	for _, c := range q.conditions {
		if albFieldMatches(r, c.field, c.value) == c.negate {
			return false
		}
	}
	if len(q.contains) > 0 {
		line := r.Line()
		for _, text := range q.contains {
			if !strings.Contains(line, text) {
				return false
			}
		}
	}
	if q.minDelay > 0 {
		delay, ok := r.DeliveryDelay()
		if !ok || delay < q.minDelay {
			return false
		}
	}
	return true
}

func albFieldMatches(r *telemetry.ALBRequest, field, value string) bool {
	switch field {
	case "host":
		return strings.EqualFold(r.Host, value)
	case "client":
		return r.Client == value || clientIP(r.Client) == value
	case "path":
		return strings.HasPrefix(r.Path, value)
	case "method":
		return r.Method == value
	case "type":
		return r.Type == value
	case "target":
		return r.Target == value || clientIP(r.Target) == value
	case "elb_status":
		return strconv.Itoa(r.ELBStatus) == value
	case "target_status":
		if r.TargetStatus == 0 {
			return value == "-"
		}
		return strconv.Itoa(r.TargetStatus) == value
	}
	return false
}

// clientIP drops the port of an ip:port address as the load balancer logs it.
func clientIP(address string) string {
	if i := strings.LastIndexByte(address, ':'); i >= 0 {
		return strings.Trim(address[:i], "[]")
	}
	return address
}

// albQueryJSON is the alb-access-log dialect.
type albQueryJSON struct {
	View         ALBView    `json:"view"`
	Measure      ALBMeasure `json:"measure"`
	Host         string     `json:"host"`
	Client       string     `json:"client"`
	Path         string     `json:"path"`
	Method       string     `json:"method"`
	ELBStatus    *int       `json:"elb_status"`
	TargetStatus *int       `json:"target_status"`
	Contains     string     `json:"contains"`
	MinDelay     string     `json:"min_delay"`
}

// ParseALBQuery reads a query in the alb-access-log dialect.
func ParseALBQuery(text string) (ALBQuery, error) {
	var raw albQueryJSON
	decoder := json.NewDecoder(strings.NewReader(text))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&raw); err != nil {
		return ALBQuery{}, apierr.InvalidQuery("invalid %s query: %v", api.DialectALBAccessLog, err)
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		return ALBQuery{}, apierr.InvalidQuery("invalid %s query: must be a single JSON object", api.DialectALBAccessLog)
	}
	q := ALBQuery{view: raw.View, measure: raw.Measure}
	if q.view == "" {
		q.view = ALBRequests
	}
	if !slices.Contains([]ALBView{ALBRequests, ALBMinutes, ALBConnections}, q.view) {
		return ALBQuery{}, apierr.InvalidQuery("unknown view %q, expected requests, minutes or connections", raw.View)
	}
	if q.measure == "" {
		q.measure = ALBMeasureDelay
	}
	if !slices.Contains(albMeasures, q.measure) {
		return ALBQuery{}, apierr.InvalidQuery("unknown measure %q, expected delay, total, request, target or response", raw.Measure)
	}
	if raw.Measure != "" && q.view != ALBMinutes {
		return ALBQuery{}, apierr.InvalidQuery("measure applies only to the minutes view")
	}
	add := func(field, value string) {
		if value != "" {
			q.conditions = append(q.conditions, albCondition{field: field, value: value})
		}
	}
	add("host", raw.Host)
	add("client", raw.Client)
	add("path", raw.Path)
	add("method", raw.Method)
	if raw.ELBStatus != nil {
		add("elb_status", strconv.Itoa(*raw.ELBStatus))
	}
	if raw.TargetStatus != nil {
		add("target_status", strconv.Itoa(*raw.TargetStatus))
	}
	if raw.Contains != "" {
		q.contains = []string{raw.Contains}
	}
	if raw.MinDelay != "" {
		d, err := time.ParseDuration(raw.MinDelay)
		if err != nil || d <= 0 {
			return ALBQuery{}, apierr.InvalidQuery("min_delay %q must be a positive duration like 500ms", raw.MinDelay)
		}
		q.minDelay = d
	}
	return q, nil
}

// ALBSearch turns a backend-neutral search into a requests query.
func ALBSearch(f LogFilter) (ALBQuery, error) {
	if strings.TrimSpace(f.Pipeline) != "" {
		return ALBQuery{}, apierr.InvalidRequest("pipeline is supported only for Loki sources")
	}
	q := ALBQuery{view: ALBRequests, measure: ALBMeasureDelay, contains: slices.Clone(f.Contains)}
	for _, w := range f.Where {
		if !slices.Contains(ALBFields, w.Field) {
			return ALBQuery{}, apierr.InvalidRequest("unknown access log field %q; fields: %s", w.Field, strings.Join(ALBFields, ", "))
		}
		q.conditions = append(q.conditions, albCondition{field: w.Field, value: w.Value, negate: w.Negate})
	}
	return q, nil
}
