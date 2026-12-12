package query

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/config"
	"github.com/contember/sonda/internal/connector/aws"
	"github.com/contember/sonda/internal/identities"
	"github.com/contember/sonda/internal/store"
)

const (
	albBucket = "example-elb-logs"
	albDay    = "alb/AWSLogs/123456789012/elasticloadbalancing/eu-west-1/2026/12/05/"
	albFile   = "123456789012_elasticloadbalancing_eu-west-1_app.web-alb.50dc6c495c0c9188_"
)

// albLine writes an access log entry; times are seconds after 20:00 UTC on 2026-12-05.
func albLine(at, created float64, request, target, response string, elbStatus, targetStatus, client, host, path string) string {
	base := time.Date(2026, 12, 5, 20, 0, 0, 0, time.UTC)
	stamp := func(s float64) string {
		return base.Add(time.Duration(s * float64(time.Second))).Format("2006-01-02T15:04:05.000000Z")
	}
	return fmt.Sprintf(`h2 %s app/web-alb/50dc6c495c0c9188 %s 10.0.1.5:8443 %s %s %s %s %s 512 2048 "POST https://%s:443%s?token=secret HTTP/2.0" "agent \"quoted\" 1.0" TLS_AES_128_GCM_SHA256 TLSv1.3 arn:aws:elasticloadbalancing:eu-west-1:123456789012:targetgroup/web/0123456789abcdef "Root=1-00000000-000000000000000000000000" "%s" "arn:aws:acm:eu-west-1:123456789012:certificate/00000000-0000-0000-0000-000000000000" 0 %s "forward" "-" "-" "10.0.1.5:8443" "200" "-" "-" TID_0`,
		stamp(at), client, request, target, response, elbStatus, targetStatus, host, path, host, stamp(created))
}

type fakeS3 struct {
	mu      sync.Mutex
	objects map[string][]byte
	sizes   map[string]int64 // listed size, when it differs from the content
	gets    []string
	lists   int
	// stall makes GetObject wait until the request ends.
	stall bool
}

// fakeS3Page is small, so listings take several pages.
const fakeS3Page = 2

func (f *fakeS3) put(t *testing.T, key string, lines ...string) {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	if _, err := w.Write([]byte(strings.Join(lines, "\n") + "\n")); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	f.objects[key] = buf.Bytes()
}

type listResult struct {
	XMLName               xml.Name `xml:"ListBucketResult"`
	IsTruncated           bool
	NextContinuationToken string `xml:",omitempty"`
	Contents              []listObject
}

type listObject struct {
	Key  string
	Size int64
}

func (f *fakeS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	path := strings.TrimPrefix(r.URL.Path, "/")
	bucket, key, _ := strings.Cut(path, "/")
	if bucket != albBucket {
		http.Error(w, "<Error><Code>NoSuchBucket</Code></Error>", http.StatusNotFound)
		return
	}
	if key == "" {
		f.lists++
		prefix, after := r.URL.Query().Get("prefix"), r.URL.Query().Get("start-after")
		if token := r.URL.Query().Get("continuation-token"); token != "" {
			after = token
		}
		result := listResult{}
		keys := make([]string, 0, len(f.objects))
		for k := range f.objects {
			keys = append(keys, k)
		}
		for k := range f.sizes {
			if _, ok := f.objects[k]; !ok {
				keys = append(keys, k)
			}
		}
		slices.Sort(keys)
		for _, k := range keys {
			if strings.HasPrefix(k, prefix) && k > after {
				if len(result.Contents) == fakeS3Page {
					result.IsTruncated, result.NextContinuationToken = true, result.Contents[fakeS3Page-1].Key
					break
				}
				size, ok := f.sizes[k]
				if !ok {
					size = int64(len(f.objects[k]))
				}
				result.Contents = append(result.Contents, listObject{Key: k, Size: size})
			}
		}
		w.Header().Set("Content-Type", "application/xml")
		if err := xml.NewEncoder(w).Encode(result); err != nil {
			panic(err)
		}
		return
	}
	f.gets = append(f.gets, key)
	if f.stall {
		f.mu.Unlock()
		<-r.Context().Done()
		f.mu.Lock()
		return
	}
	body, ok := f.objects[key]
	if !ok {
		http.Error(w, "<Error><Code>NoSuchKey</Code></Error>", http.StatusNotFound)
		return
	}
	_, _ = w.Write(body)
}

func albService(t *testing.T, s3 *fakeS3) (*Service, *authz.Identity) {
	t.Helper()
	server := httptest.NewServer(s3)
	t.Cleanup(server.Close)
	cfg, err := config.Parse([]byte(`
sources:
  aws: { type: aws, region: eu-west-1 }
projects:
  web:
    services:
      web-alb:
        environments:
          production:
            logs: { source: aws, bucket: `+albBucket+`, prefix: alb, load_balancer: "arn:aws:elasticloadbalancing:eu-west-1:123456789012:loadbalancer/app/web-alb/50dc6c495c0c9188" }
`), func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	sdk := sdkaws.Config{
		Region:           "eu-west-1",
		Credentials:      credentials.NewStaticCredentialsProvider("AKIDTEST", "secret", ""),
		BaseEndpoint:     sdkaws.String(server.URL),
		RetryMaxAttempts: 1,
	}
	connectors := Connectors{AWS: map[string]*aws.Client{"aws": aws.New(cfg.Sources["aws"], sdk)}}
	st, err := store.Open(filepath.Join(t.TempDir(), "sonda.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	s, err := New(cfg, authz.New(cfg, nil), connectors, st)
	if err != nil {
		t.Fatal(err)
	}
	return s, &authz.Identity{Name: "agent", Limits: cfg.Limits, Grants: []identities.Grant{
		{Project: "web", Environment: "production", Capability: api.CapabilityLogs},
	}}
}

// albFixture has two files of the 20:05 interval, one of 20:10 and one far after the range.
func albFixture(t *testing.T) *fakeS3 {
	t.Helper()
	s3 := &fakeS3{objects: map[string][]byte{}, sizes: map[string]int64{}}
	s3.put(t, albDay+albFile+"20261205T1955Z_192.0.2.1_zzzz.log.gz",
		albLine(-310, -310.5, "0.001", "0.100", "0.000", "200", "200", "198.51.100.7:4000", "api.example.com", "/long-before"))
	// The 20:00 file holds an entry before the range and one written just after its interval.
	s3.put(t, albDay+albFile+"20261205T2000Z_192.0.2.1_aaaa.log.gz",
		albLine(-10, -10.5, "0.001", "0.100", "0.000", "200", "200", "198.51.100.7:4000", "api.example.com", "/before"),
		albLine(0.2, 0.1, "0.001", "-1", "-1", "502", "-", "198.51.100.10:7000", "late.example.com", "/late"))
	s3.put(t, albDay+albFile+"20261205T2005Z_192.0.2.1_bbbb.log.gz",
		// One connection with two overlapping requests and a third after them.
		albLine(10, 9, "0.001", "0.200", "0.000", "200", "200", "198.51.100.7:4000", "api.example.com", "/content/a"),
		albLine(10.5, 9.5, "0.001", "0.300", "0.000", "200", "200", "198.51.100.7:4000", "api.example.com", "/content/b"),
		albLine(20, 19.9, "0.001", "0.050", "0.000", "200", "200", "198.51.100.7:4000", "api.example.com", "/content/c"),
		albLine(30, 25, "0.000", "-1", "-1", "460", "-", "198.51.100.8:5000", "api.example.com", "/content/d"),
		albLine(40, 39, "0.001", "0.010", "0.000", "200", "200", "198.51.100.9:6000", "other.example.com", "/x"))
	s3.put(t, albDay+albFile+"20261205T2005Z_192.0.2.2_cccc.log.gz",
		albLine(70, 69.9, "0.001", "0.040", "0.001", "200", "200", "198.51.100.9:6001", "api.example.com", "/content/e"))
	s3.put(t, albDay+albFile+"20261205T2010Z_192.0.2.1_dddd.log.gz",
		albLine(301, 300, "0.001", "0.010", "0.000", "502", "502", "198.51.100.9:6002", "api.example.com", "/after"))
	// Neighbouring load balancers whose names extend this one's write to the same folder.
	neighbour := albLine(15, 14, "0.001", "0.010", "0.000", "200", "200", "198.51.100.9:6009", "api.example.com", "/neighbour")
	s3.put(t, albDay+strings.Replace(albFile, "app.web-alb.", "app.web-alb2.", 1)+"20261205T2005Z_192.0.2.1_ffff.log.gz", neighbour)
	s3.put(t, albDay+strings.Replace(albFile, ".50dc6c495c0c9188_", ".50dc6c495c0c91880_", 1)+"20261205T2005Z_192.0.2.1_gggg.log.gz", neighbour)
	s3.put(t, albDay+albFile+"20261205T2200Z_192.0.2.1_eeee.log.gz",
		albLine(7200, 7199, "0.001", "0.010", "0.000", "200", "200", "198.51.100.9:6003", "api.example.com", "/later"))
	return s3
}

func albAt(text string) *time.Time {
	t, err := time.Parse(time.RFC3339, text)
	if err != nil {
		panic(err)
	}
	return &t
}

var albWindow = api.Window{Environment: "production", From: albAt("2026-12-05T20:00:00Z"), To: albAt("2026-12-05T20:02:00Z")}

func TestALBRequestsOfOneHostNewestFirst(t *testing.T) {
	s3 := albFixture(t)
	s, identity := albService(t, s3)
	resp, err := s.QueryLogs(context.Background(), identity, "web-alb", api.LogQueryRequest{
		Window: albWindow, Query: `{"host":"api.example.com"}`, Limit: 3,
	})
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, line := range resp.Data.Lines {
		var entry struct {
			Path    string   `json:"path"`
			DelayMs *float64 `json:"delay_ms"`
		}
		if err := json.Unmarshal([]byte(line.Line), &entry); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, entry.Path)
	}
	if want := []string{"/content/e", "/content/d", "/content/c"}; !slices.Equal(paths, want) {
		t.Errorf("paths = %v, want %v", paths, want)
	}
	// 70 - 69.9 - (0.001 + 0.040 + 0.001) = 0.058 s
	if !strings.Contains(resp.Data.Lines[0].Line, `"delay_ms":58`) {
		t.Errorf("line = %s", resp.Data.Lines[0].Line)
	}
	// The 460 has no target or response time, so no delay either.
	if line := resp.Data.Lines[1].Line; strings.Contains(line, "delay_ms") || !strings.Contains(line, `"elb_status":460,"target_status":"-"`) {
		t.Errorf("line = %s", line)
	}
	for _, line := range resp.Data.Lines {
		if strings.Contains(line.Line, "secret") || strings.Contains(line.Line, "quoted") {
			t.Errorf("line keeps the query string or user agent: %s", line.Line)
		}
	}
	slices.Sort(s3.gets)
	want := []string{
		albDay + albFile + "20261205T2000Z_192.0.2.1_aaaa.log.gz",
		albDay + albFile + "20261205T2005Z_192.0.2.1_bbbb.log.gz",
		albDay + albFile + "20261205T2005Z_192.0.2.2_cccc.log.gz",
	}
	if !slices.Equal(s3.gets, want) {
		t.Errorf("read files %v, want %v", s3.gets, want)
	}
	if len(resp.Meta.Sources) != 1 || !strings.Contains(resp.Meta.Sources[0].URL, "/s3/buckets/"+albBucket+"?region=eu-west-1&prefix=alb%2FAWSLogs%2F") {
		t.Errorf("sources = %+v", resp.Meta.Sources)
	}
}

func TestALBMinutes(t *testing.T) {
	s, identity := albService(t, albFixture(t))
	resp, err := s.QueryLogs(context.Background(), identity, "web-alb", api.LogQueryRequest{
		Window: albWindow, Query: `{"view":"minutes","measure":"target"}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][]float64{}
	for _, series := range resp.Data.Series {
		for _, p := range series.Points {
			got[series.Labels["stat"]] = append(got[series.Labels["stat"]], p.Value)
		}
	}
	// Minute 20:00 has target times -, 200, 300, 50, -, 10 ms; minute 20:01 has 40 ms.
	want := map[string][]float64{
		"p50": {50, 40}, "p90": {300, 40}, "p99": {300, 40}, "requests": {6, 1}, "elb_460": {1, 0},
	}
	for stat, values := range want {
		if !slices.Equal(got[stat], values) {
			t.Errorf("%s = %v, want %v", stat, got[stat], values)
		}
	}
}

func TestALBConnections(t *testing.T) {
	s, identity := albService(t, albFixture(t))
	resp, err := s.QueryLogs(context.Background(), identity, "web-alb", api.LogQueryRequest{
		Window: albWindow, Query: `{"view":"connections","client":"198.51.100.7"}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Data.Lines) != 1 {
		t.Fatalf("lines = %+v", resp.Data.Lines)
	}
	want := `{"client":"198.51.100.7:4000","start":"2026-12-05T20:00:09Z","end":"2026-12-05T20:00:20Z","requests":3,"max_concurrent":2}`
	if got := resp.Data.Lines[0].Line; got != want {
		t.Errorf("connection = %s, want %s", got, want)
	}
}

func TestALBSearchCountsAllMatches(t *testing.T) {
	s, identity := albService(t, albFixture(t))
	resp, err := s.SearchLogs(context.Background(), identity, "web-alb", api.LogSearchRequest{
		Window: albWindow, Where: []string{"elb_status!=460", "path=/content/"}, Limit: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Data.Total != 4 || resp.Data.SampleSize != 1 {
		t.Errorf("total = %d, sample = %d", resp.Data.Total, resp.Data.SampleSize)
	}

	_, err = s.SearchLogs(context.Background(), identity, "web-alb", api.LogSearchRequest{Window: albWindow, Where: []string{"user_agent=x"}})
	if e, ok := apierr.As(err); !ok || e.Code != api.CodeInvalidRequest {
		t.Errorf("unknown field: err = %v", err)
	}
}

func TestALBLimits(t *testing.T) {
	s3 := albFixture(t)
	s3.sizes[albDay+albFile+"20261205T2005Z_192.0.2.3_ffff.log.gz"] = aws.MaxALBScanBytes
	s, identity := albService(t, s3)
	_, err := s.QueryLogs(context.Background(), identity, "web-alb", api.LogQueryRequest{Window: albWindow, Query: `{}`})
	if e, ok := apierr.As(err); !ok || e.Code != api.CodeLimitExceeded || !strings.Contains(e.Message, "narrow the range") {
		t.Errorf("scan limit: err = %v", err)
	}
	if len(s3.gets) != 0 {
		t.Errorf("read %v before checking the limit", s3.gets)
	}

	long := api.Window{Environment: "production", From: albAt("2026-12-05T10:00:00Z"), To: albAt("2026-12-05T16:00:01Z")}
	_, err = s.QueryLogs(context.Background(), identity, "web-alb", api.LogQueryRequest{Window: long, Query: `{}`})
	if e, ok := apierr.As(err); !ok || e.Code != api.CodeLimitExceeded {
		t.Errorf("range limit: err = %v", err)
	}
}

func TestALBUnreadableFileFailsTheQuery(t *testing.T) {
	s3 := albFixture(t)
	s3.objects[albDay+albFile+"20261205T2005Z_192.0.2.2_cccc.log.gz"] = []byte("not gzip")
	s, identity := albService(t, s3)
	_, err := s.QueryLogs(context.Background(), identity, "web-alb", api.LogQueryRequest{Window: albWindow, Query: `{}`})
	var e *apierr.Error
	if !errors.As(err, &e) || e.Code != api.CodeUpstreamError {
		t.Errorf("err = %v", err)
	}
}

func TestALBRangeAcrossMidnight(t *testing.T) {
	s3 := &fakeS3{objects: map[string][]byte{}, sizes: map[string]int64{}}
	dayBefore := strings.Replace(albDay, "/05/", "/04/", 1)
	// Times are seconds after 20:00 on 2026-12-05, so midnight before it is -72000 s.
	entry := func(at float64, path string) string {
		return albLine(at, at-1, "0.001", "0.010", "0.000", "200", "200", "198.51.100.7:1", "api.example.com", path)
	}
	s3.put(t, dayBefore+albFile+"20261204T2355Z_192.0.2.1_a.log.gz", entry(-72300, "/early"))
	s3.put(t, albDay+albFile+"20261205T0000Z_192.0.2.1_b.log.gz", entry(-72010, "/before-midnight"))
	s3.put(t, albDay+albFile+"20261205T0005Z_192.0.2.1_c.log.gz", entry(-71990, "/after-midnight"))
	s3.put(t, albDay+albFile+"20261205T0010Z_192.0.2.1_d.log.gz", entry(-71690, "/late"))
	s, identity := albService(t, s3)
	window := api.Window{Environment: "production", From: albAt("2026-12-04T23:58:00Z"), To: albAt("2026-12-05T00:02:00Z")}
	resp, err := s.QueryLogs(context.Background(), identity, "web-alb", api.LogQueryRequest{Window: window, Query: `{}`})
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, line := range resp.Data.Lines {
		var entry struct{ Path string }
		if err := json.Unmarshal([]byte(line.Line), &entry); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, entry.Path)
	}
	if want := []string{"/after-midnight", "/before-midnight"}; !slices.Equal(paths, want) {
		t.Errorf("paths = %v, want %v", paths, want)
	}
	if s3.lists < 3 {
		t.Errorf("lists = %d, want both days listed and the second day paginated", s3.lists)
	}
}

func TestALBContainsMatchesTheReturnedLineOnly(t *testing.T) {
	s, identity := albService(t, albFixture(t))
	for text, want := range map[string]int64{"token=": 0, "quoted": 0, `"path":"/content/`: 5} {
		resp, err := s.SearchLogs(context.Background(), identity, "web-alb", api.LogSearchRequest{Window: albWindow, Contains: []string{text}})
		if err != nil {
			t.Fatal(err)
		}
		if resp.Data.Total != want {
			t.Errorf("contains %q: total = %d, want %d", text, resp.Data.Total, want)
		}
	}
}

func TestALBConnectionLimit(t *testing.T) {
	s, identity := albService(t, albFixture(t))
	scope, err := s.authz.LogScope(identity, "web-alb", "production")
	if err != nil {
		t.Fatal(err)
	}
	alb, _ := scope.ALB()
	backend := &albLogs{scope: alb, client: s.connectors.AWS["aws"], maxRetained: maxALBRetained, maxConnections: 2}
	_, err = backend.query(context.Background(), api.TimeRange{From: *albWindow.From, To: *albWindow.To}, `{"view":"connections"}`, 10, "")
	if e, ok := apierr.As(err); !ok || e.Code != api.CodeLimitExceeded || !strings.Contains(e.Message, "more than 2 matching connections") {
		t.Errorf("err = %v", err)
	}
}

func TestALBLineTooLong(t *testing.T) {
	s3 := albFixture(t)
	s3.put(t, albDay+albFile+"20261205T2005Z_192.0.2.2_cccc.log.gz", strings.Repeat("x", 2<<20))
	s, identity := albService(t, s3)
	_, err := s.QueryLogs(context.Background(), identity, "web-alb", api.LogQueryRequest{Window: albWindow, Query: `{}`})
	if e, ok := apierr.As(err); !ok || e.Code != api.CodeUpstreamError || strings.Contains(e.Message, "xxx") {
		t.Errorf("err = %v", err)
	}
}

func TestALBTimeoutSaysHowFarItGot(t *testing.T) {
	s3 := albFixture(t)
	s3.stall = true
	s, identity := albService(t, s3)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_, err := s.QueryLogs(ctx, identity, "web-alb", api.LogQueryRequest{Window: albWindow, Query: `{}`})
	if e, ok := apierr.As(err); !ok || e.Code != api.CodeTimeout || !strings.Contains(e.Message, "after reading 0 of 3 access log files") {
		t.Errorf("err = %v", err)
	}
}

func TestALBStep(t *testing.T) {
	from := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	span := func(d time.Duration) api.TimeRange { return api.TimeRange{From: from, To: from.Add(d)} }
	// Without a step: minutes up to the longest range, 6h included.
	for _, d := range []time.Duration{time.Hour, aws.MaxALBRange} {
		if step, err := albStep(span(d), ""); err != nil || step != time.Minute {
			t.Errorf("default step over %s = %v, %v", d, step, err)
		}
	}
	if step, err := albStep(span(time.Hour), "30s"); err != nil || step != 30*time.Second {
		t.Errorf("explicit step = %v, %v", step, err)
	}
	// An explicit step gives at most 360 points: 1m over 6h gives 361.
	if _, err := albStep(span(aws.MaxALBRange), "1m"); !isAPICode(err, api.CodeLimitExceeded) || !strings.Contains(err.Error(), "361 points") {
		t.Errorf("1m over 6h: %v", err)
	}
	// A longer range is refused for its length, with or without a step.
	for _, step := range []string{"", "1m", "1h"} {
		if _, err := albStep(span(aws.MaxALBRange+time.Minute), step); !isAPICode(err, api.CodeLimitExceeded) || !strings.Contains(err.Error(), "at most 6h0m0s at once") {
			t.Errorf("range over 6h with step %q: %v", step, err)
		}
	}
}
