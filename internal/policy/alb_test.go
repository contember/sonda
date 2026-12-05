package policy

import (
	"strings"
	"testing"
	"time"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/telemetry"
)

func TestParseALBQuery(t *testing.T) {
	q, err := ParseALBQuery(`{"view":"minutes","measure":"total","host":"API.example.com","client":"198.51.100.7","elb_status":460,"min_delay":"1s"}`)
	if err != nil {
		t.Fatal(err)
	}
	if q.View() != ALBMinutes || q.Measure() != ALBMeasureTotal || q.MinDelay() != time.Second {
		t.Errorf("query = %+v", q)
	}
	if want := `view=minutes measure=total host="API.example.com" client="198.51.100.7" elb_status="460" min_delay=1s`; q.String() != want {
		t.Errorf("String() = %s, want %s", q.String(), want)
	}

	q, err = ParseALBQuery(`{}`)
	if err != nil || q.View() != ALBRequests || q.String() != "view=requests" {
		t.Errorf("default query = %+v, %v", q, err)
	}

	for text, want := range map[string]string{
		`{"view":"top"}`:                       "unknown view",
		`{"view":"minutes","measure":"queue"}`: "unknown measure",
		`{"measure":"target"}`:                 "measure applies only to the minutes view",
		`{"hosts":"a"}`:                        "unknown field",
		`{"min_delay":"-1s"}`:                  "must be a positive duration",
		`{} {}`:                                "single JSON object",
	} {
		_, err := ParseALBQuery(text)
		if e, ok := apierr.As(err); !ok || e.Code != api.CodeInvalidQuery || !strings.Contains(e.Message, want) {
			t.Errorf("%s: err = %v, want containing %q", text, err, want)
		}
	}
}

func TestALBMatch(t *testing.T) {
	base := time.Date(2026, 12, 5, 20, 0, 0, 0, time.UTC)
	request := &telemetry.ALBRequest{
		Time: base.Add(2 * time.Second), Created: base, Client: "[2001:db8::7]:4000", Target: "10.0.1.5:8443",
		RequestTime: time.Millisecond, TargetTime: 500 * time.Millisecond, ResponseTime: 0,
		ELBStatus: 200, Host: "api.example.com", Path: "/content/a", Method: "POST", Type: "h2",
	}
	for _, tt := range []struct {
		where []string
		want  bool
	}{
		{[]string{"client=2001:db8::7"}, true},
		{[]string{"client=[2001:db8::7]:4000"}, true},
		{[]string{"client=2001:db8::8"}, false},
		{[]string{"host=API.example.com", "path=/content/"}, true},
		{[]string{"target_status=-"}, true},
		{[]string{"elb_status!=200"}, false},
		{[]string{"target=10.0.1.5"}, true},
	} {
		where, err := ParseWhere(tt.where)
		if err != nil {
			t.Fatal(err)
		}
		q, err := ALBSearch(LogFilter{Where: where})
		if err != nil {
			t.Fatal(err)
		}
		if got := q.Match(request); got != tt.want {
			t.Errorf("%v: match = %v, want %v", tt.where, got, tt.want)
		}
	}

	// 2 s - 1 ms - 500 ms = 1.499 s of delivery delay
	q, _ := ParseALBQuery(`{"min_delay":"1.5s"}`)
	if q.Match(request) {
		t.Error("min_delay 1.5s matches a delay of 1.499s")
	}
	q, _ = ParseALBQuery(`{"min_delay":"1.4s","contains":"\"path\":\"/content/a\""}`)
	if !q.Match(request) {
		t.Error("min_delay 1.4s does not match a delay of 1.499s")
	}
}
