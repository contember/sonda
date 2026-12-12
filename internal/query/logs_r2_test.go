package query

import (
	"context"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/config"
	"github.com/contember/sonda/internal/connector/cloudflare"
	"github.com/contember/sonda/internal/connector/upstream"
	"github.com/contember/sonda/internal/identities"
	"github.com/contember/sonda/internal/policy"
	"github.com/contember/sonda/internal/store"
)

const runLogsBucket = "example-run-logs"

type r2Object struct {
	body     string
	modified time.Time
}

// fakeRunLogs serves path-style ListObjectsV2 and GetObject with ranges from objects.
type fakeRunLogs struct {
	mu      sync.Mutex
	objects map[string]r2Object
	gets    []string
	// afterList changes the objects once, after the first listing.
	afterList func(map[string]r2Object)
}

type runLogsList struct {
	XMLName  xml.Name `xml:"ListBucketResult"`
	Contents []runLogsObject
}

type runLogsObject struct {
	Key          string
	Size         int
	LastModified string
}

func (f *fakeRunLogs) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	bucket, key, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	if bucket != runLogsBucket {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if key == "" {
		prefix := r.URL.Query().Get("prefix")
		maxKeys, _ := strconv.Atoi(r.URL.Query().Get("max-keys"))
		var keys []string
		for k := range f.objects {
			if strings.HasPrefix(k, prefix) {
				keys = append(keys, k)
			}
		}
		slices.Sort(keys)
		if maxKeys > 0 && len(keys) > maxKeys {
			keys = keys[:maxKeys]
		}
		result := runLogsList{}
		for _, k := range keys {
			result.Contents = append(result.Contents, runLogsObject{Key: k, Size: len(f.objects[k].body), LastModified: f.objects[k].modified.Format(time.RFC3339)})
		}
		_ = xml.NewEncoder(w).Encode(result)
		if f.afterList != nil {
			f.afterList(f.objects)
			f.afterList = nil
		}
		return
	}
	f.gets = append(f.gets, key)
	object, ok := f.objects[key]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, "<Error><Code>NoSuchKey</Code></Error>")
		return
	}
	if rng := r.Header.Get("Range"); rng != "" {
		start, _ := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(rng, "bytes="), "-"))
		if start >= len(object.body) {
			w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			fmt.Fprint(w, "<Error><Code>InvalidRange</Code></Error>")
			return
		}
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, len(object.body)-1, len(object.body)))
		w.Header().Set("Content-Length", strconv.Itoa(len(object.body)-start))
		w.WriteHeader(http.StatusPartialContent)
		fmt.Fprint(w, object.body[start:])
		return
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(object.body)))
	fmt.Fprint(w, object.body)
}

var runAt = time.Date(2026, 12, 5, 20, 0, 0, 0, time.UTC)

func ndjson(offset time.Duration, stream, text string) string {
	return fmt.Sprintf(`{"ts":%d,"stream":%q,"text":%q}`, runAt.Add(offset).UnixMilli(), stream, text)
}

func runLogsFixture() *fakeRunLogs {
	return &fakeRunLogs{objects: map[string]r2Object{
		"runs/r1/logs.ndjson": {modified: runAt.Add(5 * time.Minute), body: strings.Join([]string{
			ndjson(time.Minute, "meta", "run r1 started"),
			ndjson(2*time.Minute, "stdout", "npm ci"),
			ndjson(3*time.Minute, "stderr", "error: AWS key AKIAIOSFODNN7EXAMPLE rejected"),
			ndjson(4*time.Minute, "stderr", "error: build failed with password=hunter2"),
		}, "\n") + "\n"},
		"runs/r1/status.json": {modified: runAt.Add(5 * time.Minute), body: `{"status":"failed","exitCode":1}`},
		"runs/r2/logs.ndjson": {modified: runAt.Add(30 * time.Minute), body: ndjson(25*time.Minute, "stdout", "deploy ok") + "\nplain text line\n"},
		// Modified before the range.
		"runs/r0/logs.ndjson": {modified: runAt.Add(-2 * time.Hour), body: ndjson(-2*time.Hour, "stderr", "error: old")},
		"secrets/token":       {modified: runAt, body: "token=outside-the-prefix"},
	}}
}

func runLogsService(t *testing.T, fake *fakeRunLogs) (*Service, *authz.Identity) {
	t.Helper()
	server := httptest.NewServer(fake)
	t.Cleanup(server.Close)
	cfg, err := config.Parse([]byte(`
sources:
  cf:
    type: cloudflare
    account_id: 0123456789abcdef0123456789abcdef
    auth: { type: bearer, token: t }
    r2: { access_key_id: key-id, secret_access_key: s }
projects:
  deploy:
    services:
      run-logs:
        environments:
          production:
            logs: { source: cf, bucket: `+runLogsBucket+`, prefix: runs/ }
`), func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	src := cfg.Sources["cf"]
	src.R2.Endpoint = server.URL
	connectors := Connectors{Cloudflare: map[string]*cloudflare.Client{"cf": cloudflare.New(src, upstream.HTTPClient(src, nil))}}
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
		{Project: "deploy", Environment: "production", Capability: api.CapabilityLogs},
	}}
}

var runLogsWindow = api.Window{Environment: "production", From: new(runAt), To: new(runAt.Add(time.Hour))}

func TestR2SearchReadsNDJSONAndPlainLinesRedacted(t *testing.T) {
	fake := runLogsFixture()
	s, identity := runLogsService(t, fake)
	resp, err := s.SearchLogs(context.Background(), identity, "run-logs", api.LogSearchRequest{Window: runLogsWindow})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Data.Total != 7 || resp.Data.TotalLowerBound || resp.Meta.Truncated {
		t.Errorf("total = %d (lower bound %v), truncated %v", resp.Data.Total, resp.Data.TotalLowerBound, resp.Meta.Truncated)
	}
	slices.Sort(fake.gets)
	if want := []string{"runs/r1/logs.ndjson", "runs/r1/status.json", "runs/r2/logs.ndjson"}; !slices.Equal(fake.gets, want) {
		t.Errorf("read %q, want %q", fake.gets, want)
	}
	page, err := s.Result(context.Background(), identity, resp.Meta.ResultID, nil, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, line := range page.Data.Lines {
		lines = append(lines, page.Data.Streams[line.Stream]["key"]+"|"+page.Data.Streams[line.Stream]["stream"]+"|"+line.Line)
		if strings.Contains(line.Line, "hunter2") || strings.Contains(line.Line, "AKIAIOSFODNN7EXAMPLE") {
			t.Errorf("line not redacted: %s", line.Line)
		}
	}
	// r2 was modified last: its plain line takes the modification time, after its NDJSON line.
	if len(lines) != 7 || lines[0] != "r2/logs.ndjson||plain text line" || lines[1] != "r2/logs.ndjson|stdout|deploy ok" || !strings.HasPrefix(lines[2], "r1/") {
		t.Errorf("lines = %q", lines)
	}
}

func TestR2SearchWhereStream(t *testing.T) {
	s, identity := runLogsService(t, runLogsFixture())
	resp, err := s.SearchLogs(context.Background(), identity, "run-logs", api.LogSearchRequest{Window: runLogsWindow, Where: []string{"stream=stderr"}, Contains: []string{"error"}})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Data.Total != 2 {
		t.Errorf("total = %d, want the two stderr errors in the range", resp.Data.Total)
	}
	_, err = s.SearchLogs(context.Background(), identity, "run-logs", api.LogSearchRequest{Window: runLogsWindow, Where: []string{"level=error"}})
	if e, ok := apierr.As(err); !ok || e.Code != api.CodeInvalidRequest {
		t.Errorf("unknown field: %v", err)
	}
}

func TestR2QueryKeyAndPrefix(t *testing.T) {
	s, identity := runLogsService(t, runLogsFixture())
	ctx := context.Background()
	resp, err := s.QueryLogs(ctx, identity, "run-logs", api.LogQueryRequest{Window: runLogsWindow, Query: `{"key": "r1/logs.ndjson"}`, Limit: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Data.Lines) != 2 || !strings.HasPrefix(resp.Data.Lines[0].Line, "error: build failed with password=") || strings.Contains(resp.Data.Lines[0].Line, "hunter2") || !resp.Meta.Truncated {
		t.Errorf("lines = %+v, truncated %v", resp.Data.Lines, resp.Meta.Truncated)
	}
	if resp.Data.Query != "get r2://example-run-logs/runs/r1/logs.ndjson" || !slices.Contains(resp.Meta.Untrusted, "data.lines[].line") {
		t.Errorf("query = %s, untrusted %v", resp.Data.Query, resp.Meta.Untrusted)
	}

	resp, err = s.QueryLogs(ctx, identity, "run-logs", api.LogQueryRequest{Window: runLogsWindow, Query: `{"prefix": "r1/"}`})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Data.Lines) != 2 || !strings.Contains(resp.Data.Lines[0].Line, `"key":"r1/logs.ndjson"`) || strings.Contains(resp.Data.Lines[0].Line, "build failed") {
		t.Errorf("listing = %+v", resp.Data.Lines)
	}

	_, err = s.QueryLogs(ctx, identity, "run-logs", api.LogQueryRequest{Window: runLogsWindow, Query: `{"key": "r9/logs.ndjson"}`})
	if e, ok := apierr.As(err); !ok || e.Code != api.CodeNotFound {
		t.Errorf("missing key: %v", err)
	}
}

func TestR2QueryCannotLeaveThePrefix(t *testing.T) {
	fake := runLogsFixture()
	s, identity := runLogsService(t, fake)
	for _, query := range []string{`{"key": "../secrets/token"}`, `{"key": "/secrets/token"}`, `{"key": "/runs/r1/status.json"}`, `{"prefix": "../"}`, `{"key": "r1/../../secrets/token"}`} {
		_, err := s.QueryLogs(context.Background(), identity, "run-logs", api.LogQueryRequest{Window: runLogsWindow, Query: query})
		if e, ok := apierr.As(err); !ok || e.Code != api.CodeInvalidQuery {
			t.Errorf("%s: err = %v", query, err)
		}
	}
	if len(fake.gets) != 0 {
		t.Errorf("read %q", fake.gets)
	}
}

func TestR2LargeObjectIsCut(t *testing.T) {
	fake := runLogsFixture()
	body := strings.Repeat("early line\n", 10) + strings.Repeat("x", cloudflare.MaxR2ObjectBytes) + "\n" + ndjson(50*time.Minute, "stderr", "final error") + "\n"
	fake.objects["runs/r3/logs.ndjson"] = r2Object{modified: runAt.Add(50 * time.Minute), body: body}
	s, identity := runLogsService(t, fake)
	resp, err := s.QueryLogs(context.Background(), identity, "run-logs", api.LogQueryRequest{Window: runLogsWindow, Query: `{"key": "r3/logs.ndjson"}`})
	if err != nil {
		t.Fatal(err)
	}
	if !resp.Meta.Truncated || len(resp.Data.Lines) == 0 || resp.Data.Lines[0].Line != "final error" {
		t.Fatalf("truncated %v, lines %d", resp.Meta.Truncated, len(resp.Data.Lines))
	}
	if cut := resp.Data.Streams[resp.Data.Lines[0].Stream]["cut"]; cut != "read the last 8 MiB" {
		t.Errorf("cut label = %q", cut)
	}
	for _, line := range resp.Data.Lines {
		if line.Line == "early line" {
			t.Error("a line before the last 8 MiB was returned")
		}
	}
	search, err := s.SearchLogs(context.Background(), identity, "run-logs", api.LogSearchRequest{Window: runLogsWindow, Contains: []string{"final"}})
	if err != nil {
		t.Fatal(err)
	}
	if search.Data.Total != 1 || !search.Data.TotalLowerBound || !search.Meta.Truncated {
		t.Errorf("search total %d, lower bound %v, truncated %v", search.Data.Total, search.Data.TotalLowerBound, search.Meta.Truncated)
	}
}

// r2Backend is the R2 logs backend of the run-logs service with a search byte budget.
func r2Backend(t *testing.T, s *Service, identity *authz.Identity, searchBytes int64) *r2Logs {
	t.Helper()
	scope, err := s.authz.LogScope(identity, "run-logs", "production")
	if err != nil {
		t.Fatal(err)
	}
	r2, ok := scope.R2()
	if !ok {
		t.Fatal("not an R2 scope")
	}
	return &r2Logs{scope: r2, client: s.connectors.Cloudflare["cf"], searchBytes: searchBytes}
}

func TestR2SearchStaysWithinItsByteBudget(t *testing.T) {
	fake := &fakeRunLogs{objects: map[string]r2Object{}}
	line := ndjson(10*time.Minute, "stderr", "error: step failed") + "\n"
	for i := range 4 {
		// Each object is 3 lines; the newest is read first.
		fake.objects[fmt.Sprintf("runs/r%d/logs.ndjson", i)] = r2Object{modified: runAt.Add(time.Duration(10+i) * time.Minute), body: strings.Repeat(line, 3)}
	}
	s, identity := runLogsService(t, fake)
	budget := int64(len(line)*3 + len(line) + 10) // one whole object and part of the next
	b := r2Backend(t, s, identity, budget)
	r := api.TimeRange{From: runAt, To: runAt.Add(time.Hour)}
	result, err := b.search(context.Background(), r, policy.LogFilter{}, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(fake.gets) != 2 || fake.gets[0] != "runs/r3/logs.ndjson" || fake.gets[1] != "runs/r2/logs.ndjson" {
		t.Errorf("gets = %q", fake.gets)
	}
	// The second object is read from its end within what is left of the budget: one line.
	if result.total != 4 || !result.totalLowerBound || !result.truncated {
		t.Errorf("total %d, lower bound %v, truncated %v", result.total, result.totalLowerBound, result.truncated)
	}
	var cut []string
	for _, stream := range result.streams {
		if stream.Labels["key"] == "r2/logs.ndjson" {
			cut = append(cut, stream.Labels["cut"])
		}
	}
	if want := fmt.Sprintf("read the last %d bytes", len(line)+10); len(cut) != 1 || cut[0] != want {
		t.Errorf("cut labels = %q", cut)
	}
}

func TestR2SearchSkipsObjectsGoneSinceTheListing(t *testing.T) {
	fake := runLogsFixture()
	// After the listing, the newest object is deleted and the next one shrinks.
	fake.afterList = func(objects map[string]r2Object) {
		delete(objects, "runs/r2/logs.ndjson")
		objects["runs/r1/logs.ndjson"] = r2Object{modified: runAt.Add(6 * time.Minute), body: "x"}
	}
	s, identity := runLogsService(t, fake)
	// A budget below the object sizes makes every read ranged, so the shrunk object fails its range.
	b := r2Backend(t, s, identity, 20)
	result, err := b.search(context.Background(), api.TimeRange{From: runAt, To: runAt.Add(time.Hour)}, policy.LogFilter{}, 100)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(fake.gets, []string{"runs/r2/logs.ndjson", "runs/r1/logs.ndjson", "runs/r1/status.json"}) {
		t.Errorf("gets = %q", fake.gets)
	}
	// The last 20 bytes of status.json start inside its only line, so they return nothing.
	if !result.totalLowerBound || len(result.streams) != 0 {
		t.Errorf("lower bound %v, streams %+v", result.totalLowerBound, result.streams)
	}
}

func TestR2Fields(t *testing.T) {
	s, identity := runLogsService(t, runLogsFixture())
	resp, err := s.LogFields(context.Background(), identity, "run-logs", runLogsWindow)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Data.Fields) != 2 || resp.Data.Fields[0].Name != "key" || resp.Data.Fields[1].Name != "stream" {
		t.Errorf("fields = %+v", resp.Data.Fields)
	}
}
