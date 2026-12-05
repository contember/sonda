package aws

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestParseALBLine(t *testing.T) {
	line := `h2 2026-12-05T20:07:52.269243Z app/web/50dc6c495c0c9188 2001:db8::7:17259 - 0.000 -1 -1 460 - 36265 0 "POST https://api.example.com:443/content/a?x=1 HTTP/2.0" "agent \"q\"" TLS_AES_128_GCM_SHA256 TLSv1.3 arn:aws:elasticloadbalancing:eu-west-1:123456789012:targetgroup/web/0123456789abcdef "Root=1-0" "api.example.com" "-" 0 2026-12-05T20:07:52.229000Z "forward" "-" "-" "-" "-" "-" "-" TID_0`
	r, err := ParseALBLine(line)
	if err != nil {
		t.Fatal(err)
	}
	if r.Type != "h2" || r.Client != "2001:db8::7:17259" || r.Target != "-" || r.ELBStatus != 460 || r.TargetStatus != 0 || r.Received != 36265 {
		t.Errorf("request = %+v", r)
	}
	if r.RequestTime != 0 || r.TargetTime >= 0 || r.ResponseTime >= 0 {
		t.Errorf("processing times = %s, %s, %s", r.RequestTime, r.TargetTime, r.ResponseTime)
	}
	if r.Method != "POST" || r.Host != "api.example.com" || r.Path != "/content/a" {
		t.Errorf("request line = %s %s %s", r.Method, r.Host, r.Path)
	}
	if want := time.Date(2026, 12, 5, 20, 7, 52, 229_000_000, time.UTC); !r.Created.Equal(want) {
		t.Errorf("created = %s", r.Created)
	}
	if _, ok := r.DeliveryDelay(); ok {
		t.Error("a request without target time has a delivery delay")
	}
}

func TestSplitALBRequest(t *testing.T) {
	for request, want := range map[string][3]string{
		"GET http://[2001:db8::1]:80/ HTTP/1.1":         {"GET", "2001:db8::1", "/"},
		"GET https://example.com HTTP/1.1":              {"GET", "example.com", "/"},
		"- http://example.com:80- -":                    {"-", "example.com", "/"},
		"- - -":                                         {"-", "", ""},
		"GET https://example.com?token=x HTTP/1.1":      {"GET", "example.com", "/"},
		"GET https://example.com:443?t=a:b HTTP/1.1":    {"GET", "example.com", "/"},
		"GET https://example.com/a/b?c=/d#e HTTP/1.1":   {"GET", "example.com", "/a/b"},
		"GET https://example.com#frag?token=x HTTP/1.1": {"GET", "example.com", "/"},
	} {
		method, host, path := splitALBRequest(request)
		if got := [3]string{method, host, path}; got != want {
			t.Errorf("%q = %q, want %q", request, got, want)
		}
	}
}

func TestParseALBLineRejectsShortAndUnterminated(t *testing.T) {
	for _, line := range []string{"h2 2026-12-05T20:07:52Z app/web/1", `h2 "unterminated`} {
		if _, err := ParseALBLine(line); err == nil {
			t.Errorf("%q parsed", line)
		}
	}
}

func TestParseALBLineErrorsHoldNoValue(t *testing.T) {
	fields := strings.Fields(`h2 2026-12-05T20:07:52.123456Z app/web/1 198.51.100.7:4000 10.0.1.5:8443 0.001 0.100 0.000 200 200 512 2048 x x x x x x x x x 2026-12-05T20:07:52.000000Z`)
	for _, index := range []int{1, 5, 6, 7, 8, 9, 10, 11, 21} {
		broken := slices.Clone(fields)
		broken[index] = "token=secret"
		_, err := ParseALBLine(strings.Join(broken, " "))
		if err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("field %d: err = %v", index, err)
		}
	}
}
