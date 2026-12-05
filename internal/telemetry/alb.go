package telemetry

import (
	"encoding/json"
	"math"
	"strconv"
	"strings"
	"time"
)

// ALBRequest is one entry of an Application Load Balancer access log. A duration is negative
// when the load balancer logged -1: it did not reach that step, e.g. the client went away.
type ALBRequest struct {
	// Time is when the load balancer generated the response; Created is when it received the
	// request.
	Time    time.Time
	Created time.Time
	// Type is the protocol of the connection: http, https, h2, grpcs, ws or wss.
	Type   string
	Client string // ip:port
	Target string // ip:port, or "-" when no target was chosen
	// RequestTime, TargetTime and ResponseTime are the request, target and response processing
	// times.
	RequestTime  time.Duration
	TargetTime   time.Duration
	ResponseTime time.Duration
	ELBStatus    int
	TargetStatus int // 0 when the target sent no response
	Received     int64
	Sent         int64
	Method       string
	Host         string // from the request URL, without the port
	Path         string // without the query string
}

// DeliveryDelay is the part of the request's life the load balancer does not account for:
// from receiving the request to generating the response, minus the three processing times.
// It is false when one of them is unknown.
func (r ALBRequest) DeliveryDelay() (time.Duration, bool) {
	if r.Created.IsZero() || r.RequestTime < 0 || r.TargetTime < 0 || r.ResponseTime < 0 {
		return 0, false
	}
	return r.Time.Sub(r.Created) - r.RequestTime - r.TargetTime - r.ResponseTime, true
}

// Line renders the request as JSON with durations in milliseconds; an unknown duration is left
// out. It is what agents see and what a substring search matches, so it never holds the query
// string or the user agent.
func (r ALBRequest) Line() string {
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
		Target       string     `json:"target"`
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
		Target:       r.Target,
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
	// Without HTML escaping, so contains "/a&b" matches the path as the agent reads it.
	var encoded strings.Builder
	encoder := json.NewEncoder(&encoded)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(line); err != nil {
		return ""
	}
	return strings.TrimSuffix(encoded.String(), "\n")
}
