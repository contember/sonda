package telemetry

import "time"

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
	// Raw is the log line, for substring search only; it holds the query string and the user
	// agent.
	Raw string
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
