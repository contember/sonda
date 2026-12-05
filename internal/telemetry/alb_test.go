package telemetry

import (
	"testing"
	"time"
)

func TestALBRequestLine(t *testing.T) {
	at := time.Date(2026, 12, 5, 20, 0, 1, 0, time.UTC)
	r := ALBRequest{
		Time: at, Created: at.Add(-time.Second), Type: "h2", Client: "198.51.100.7:4000", Target: "10.0.1.5:8443",
		RequestTime: time.Millisecond, TargetTime: 200 * time.Millisecond, ResponseTime: -1,
		ELBStatus: 460, Method: "GET", Host: "api.example.com", Path: "/a&b<c>",
	}
	want := `{"created":"2026-12-05T20:00:00Z","request_ms":1,"target_ms":200,"elb_status":460,"target_status":"-","received":0,"sent":0,"client":"198.51.100.7:4000","target":"10.0.1.5:8443","type":"h2","method":"GET","host":"api.example.com","path":"/a&b<c>"}`
	if got := r.Line(); got != want {
		t.Errorf("Line() =\n%s\nwant\n%s", got, want)
	}
}
