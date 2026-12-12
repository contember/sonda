package cloudflare

import (
	"context"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/http/httptest"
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
	"github.com/contember/sonda/internal/connector/upstream"
	"github.com/contember/sonda/internal/identities"
)

const r2Bucket = "example-run-logs"

var r2Modified = time.Date(2026, 12, 5, 20, 0, 0, 0, time.UTC)

// fakeR2 serves path-style ListObjectsV2, two keys a page, and GetObject with ranges.
type fakeR2 struct {
	mu       sync.Mutex
	objects  map[string]string
	status   int
	code     string
	requests []string
	ranges   []string
}

type r2ListResult struct {
	XMLName               xml.Name `xml:"ListBucketResult"`
	IsTruncated           bool
	NextContinuationToken string `xml:",omitempty"`
	Contents              []r2ListObject
}

type r2ListObject struct {
	Key          string
	Size         int64
	LastModified string
}

func (f *fakeR2) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, r.URL.Path+"?"+r.URL.RawQuery)
	if f.status != 0 {
		w.WriteHeader(f.status)
		fmt.Fprintf(w, "<Error><Code>%s</Code><Message>token r2-secret is denied</Message></Error>", f.code)
		return
	}
	bucket, key, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	if bucket != r2Bucket {
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, "<Error><Code>NoSuchBucket</Code></Error>")
		return
	}
	if key == "" {
		q := r.URL.Query()
		prefix, after := q.Get("prefix"), q.Get("continuation-token")
		maxKeys, _ := strconv.Atoi(q.Get("max-keys"))
		var keys []string
		for k := range f.objects {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		result := r2ListResult{}
		for _, k := range keys {
			if !strings.HasPrefix(k, prefix) || k <= after {
				continue
			}
			if len(result.Contents) == 2 || (maxKeys > 0 && len(result.Contents) == maxKeys) {
				result.IsTruncated, result.NextContinuationToken = true, result.Contents[len(result.Contents)-1].Key
				break
			}
			result.Contents = append(result.Contents, r2ListObject{Key: k, Size: int64(len(f.objects[k])), LastModified: r2Modified.Format(time.RFC3339)})
		}
		w.Header().Set("Content-Type", "application/xml")
		_ = xml.NewEncoder(w).Encode(result)
		return
	}
	body, ok := f.objects[key]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, "<Error><Code>NoSuchKey</Code></Error>")
		return
	}
	if rng := r.Header.Get("Range"); rng != "" {
		f.ranges = append(f.ranges, rng)
		start, _ := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(rng, "bytes="), "-"))
		if start >= len(body) {
			w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			fmt.Fprint(w, "<Error><Code>InvalidRange</Code></Error>")
			return
		}
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, len(body)-1, len(body)))
		w.Header().Set("Content-Length", strconv.Itoa(len(body)-start))
		w.WriteHeader(http.StatusPartialContent)
		fmt.Fprint(w, body[start:])
		return
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	fmt.Fprint(w, body)
}

func r2Setup(t *testing.T, f *fakeR2) (*Client, authz.R2LogScope) {
	t.Helper()
	server := httptest.NewServer(f)
	t.Cleanup(server.Close)
	cfg, err := config.Parse([]byte(`
sources:
  cf:
    type: cloudflare
    account_id: 0123456789abcdef0123456789abcdef
    auth: { type: bearer, token: t }
    r2: { access_key_id: key-id, secret_access_key: "${R2_SECRET}" }
projects:
  deploy:
    services:
      run-logs:
        environments:
          production:
            logs: { source: cf, bucket: `+r2Bucket+`, prefix: runs/ }
`), func(name string) (string, bool) { return "r2-secret", name == "R2_SECRET" })
	if err != nil {
		t.Fatal(err)
	}
	src := cfg.Sources["cf"]
	src.R2.Endpoint = server.URL
	identity := &authz.Identity{Name: "agent", Grants: []identities.Grant{{Project: "deploy", Environment: "production", Capability: api.CapabilityLogs}}}
	logScope, err := authz.New(cfg, nil).LogScope(identity, "run-logs", "production")
	if err != nil {
		t.Fatal(err)
	}
	scope, ok := logScope.R2()
	if !ok {
		t.Fatal("not an r2 scope")
	}
	return New(src, upstream.HTTPClient(src, nil)), scope
}

func TestR2ObjectsListsUnderThePrefix(t *testing.T) {
	f := &fakeR2{objects: map[string]string{"runs/a/logs.ndjson": "x", "runs/b/logs.ndjson": "y", "runs/c/status.json": "{}", "other/secret": "s"}}
	client, scope := r2Setup(t, f)
	objects, err := client.R2Objects(context.Background(), scope, "runs/")
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	for _, o := range objects {
		keys = append(keys, o.Key)
		if !o.LastModified.Equal(r2Modified) {
			t.Errorf("%s modified %s", o.Key, o.LastModified)
		}
	}
	if !slices.Equal(keys, []string{"runs/a/logs.ndjson", "runs/b/logs.ndjson", "runs/c/status.json"}) {
		t.Errorf("keys = %q", keys)
	}
	if len(f.requests) != 2 {
		t.Errorf("list requests = %q, want two pages", f.requests)
	}
	// The page bound counts R2's largest pages, so every page asks for them.
	for _, req := range f.requests {
		if !strings.Contains(req, "max-keys=1000") {
			t.Errorf("list request without max-keys=1000: %s", req)
		}
	}
}

func TestR2ObjectsSkipsDotSegments(t *testing.T) {
	f := &fakeR2{objects: map[string]string{"runs/a/logs.ndjson": "x", "runs/../other": "s"}}
	client, scope := r2Setup(t, f)
	objects, err := client.R2Objects(context.Background(), scope, "runs/")
	if err != nil {
		t.Fatal(err)
	}
	if len(objects) != 1 || objects[0].Key != "runs/a/logs.ndjson" {
		t.Errorf("objects = %+v", objects)
	}
}

// A listing that returns a key outside the requested prefix fails instead of reading it.
type leakingR2 struct{}

func (l *leakingR2) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/xml")
	_ = xml.NewEncoder(w).Encode(r2ListResult{Contents: []r2ListObject{{Key: "other/secret", Size: 1, LastModified: r2Modified.Format(time.RFC3339)}}})
}

func TestR2ObjectsRefusesAListingOutsideThePrefix(t *testing.T) {
	server := httptest.NewServer(&leakingR2{})
	t.Cleanup(server.Close)
	client, scope := r2Setup(t, &fakeR2{})
	client.source.R2.Endpoint = server.URL
	client.r2 = newR2(client.source.R2)
	_, err := client.R2Objects(context.Background(), scope, "runs/")
	if err == nil || !strings.Contains(err.Error(), "outside the prefix") {
		t.Errorf("err = %v", err)
	}
	if _, ok := apierr.As(err); ok {
		t.Errorf("err %v is client-visible; want an internal error", err)
	}
}

func TestR2RefusesKeysOutsideThePrefix(t *testing.T) {
	f := &fakeR2{objects: map[string]string{"other/secret": "s", "runs/a": "x"}}
	client, scope := r2Setup(t, f)
	ctx := context.Background()
	if _, err := client.R2Objects(ctx, scope, "other/"); err == nil {
		t.Error("listed a prefix outside the scope")
	}
	if _, err := client.R2Objects(ctx, scope, "run"); err == nil {
		t.Error("listed a prefix that only starts like the scope's")
	}
	for _, key := range []string{"other/secret", "/runs/a", "runs/../other/secret", "runs/./a", `runs\..\other`, "runsx/a"} {
		if _, err := client.R2Read(ctx, scope, R2Object{Key: key, Size: 1}, MaxR2ObjectBytes); err == nil {
			t.Errorf("read %q", key)
		}
		if _, err := client.R2Stat(ctx, scope, key); err == nil {
			t.Errorf("stat %q", key)
		}
	}
	if len(f.requests) != 0 {
		t.Errorf("requests sent: %q", f.requests)
	}
}

func TestR2StatAndRead(t *testing.T) {
	f := &fakeR2{objects: map[string]string{"runs/a/logs.ndjson": "line 1\nline 2\n", "runs/a/logs.ndjson.old": "z"}}
	client, scope := r2Setup(t, f)
	ctx := context.Background()
	object, err := client.R2Stat(ctx, scope, "runs/a/logs.ndjson")
	if err != nil {
		t.Fatal(err)
	}
	content, err := client.R2Read(ctx, scope, object, MaxR2ObjectBytes)
	if err != nil || content.StartCut || content.EndCut || content.Read != 14 || string(content.Data) != "line 1\nline 2\n" {
		t.Errorf("read = %+v, err %v", content, err)
	}
	if len(f.ranges) != 0 {
		t.Errorf("small object read with range %q", f.ranges)
	}
	_, err = client.R2Stat(ctx, scope, "runs/a/logs")
	if e, ok := apierr.As(err); !ok || e.Code != api.CodeNotFound {
		t.Errorf("stat of a missing key: %v", err)
	}
}

func TestR2ReadCutsLargeObjectsToTheirEnd(t *testing.T) {
	head := strings.Repeat("old line\n", 100)
	tail := strings.Repeat("x", MaxR2ObjectBytes-10) + "\nlast line\n"
	f := &fakeR2{objects: map[string]string{"runs/big": head + tail}}
	client, scope := r2Setup(t, f)
	object, err := client.R2Stat(context.Background(), scope, "runs/big")
	if err != nil {
		t.Fatal(err)
	}
	content, err := client.R2Read(context.Background(), scope, object, MaxR2ObjectBytes+100)
	if err != nil {
		t.Fatal(err)
	}
	if !content.StartCut || content.EndCut || content.Read != MaxR2ObjectBytes || string(content.Data) != "last line\n" {
		t.Errorf("start cut %v, end cut %v, read %d, data %q…", content.StartCut, content.EndCut, content.Read, content.Data[:min(len(content.Data), 40)])
	}
	if want := fmt.Sprintf("bytes=%d-", len(head+tail)-MaxR2ObjectBytes); !slices.Equal(f.ranges, []string{want}) {
		t.Errorf("ranges = %q, want %q", f.ranges, want)
	}
}

func TestR2ReadStaysWithinTheLimit(t *testing.T) {
	f := &fakeR2{objects: map[string]string{"runs/a": "first line\nsecond line\nthird line\n"}}
	client, scope := r2Setup(t, f)
	ctx := context.Background()
	object, err := client.R2Stat(ctx, scope, "runs/a")
	if err != nil {
		t.Fatal(err)
	}
	content, err := client.R2Read(ctx, scope, object, 15)
	if err != nil {
		t.Fatal(err)
	}
	if !content.StartCut || content.EndCut || content.Read != 15 || string(content.Data) != "third line\n" {
		t.Errorf("read = %+v (%q)", content, content.Data)
	}
	if want := fmt.Sprintf("bytes=%d-", object.Size-15); !slices.Equal(f.ranges, []string{want}) {
		t.Errorf("ranges = %q, want %q", f.ranges, want)
	}
	if _, err := client.R2Read(ctx, scope, object, 0); err == nil {
		t.Error("read without a budget")
	}
}

func TestR2ReadDropsARangeInsideOneLine(t *testing.T) {
	// The range starts after the key, so the value alone would pass redaction.
	f := &fakeR2{objects: map[string]string{"runs/a": "first line\nerror: password=hunter2-still-being-written"}}
	client, scope := r2Setup(t, f)
	ctx := context.Background()
	object, err := client.R2Stat(ctx, scope, "runs/a")
	if err != nil {
		t.Fatal(err)
	}
	content, err := client.R2Read(ctx, scope, object, 24)
	if err != nil {
		t.Fatal(err)
	}
	if !content.StartCut || content.Read != 24 || len(content.Data) != 0 {
		t.Errorf("read = %+v (%q)", content, content.Data)
	}
}

func TestR2ReadOfAnObjectChangedAfterListing(t *testing.T) {
	f := &fakeR2{objects: map[string]string{"runs/small": "one\n", "runs/big": "0123456789\nabcdefghij\n"}}
	client, scope := r2Setup(t, f)
	ctx := context.Background()
	small, err := client.R2Stat(ctx, scope, "runs/small")
	if err != nil {
		t.Fatal(err)
	}
	big, err := client.R2Stat(ctx, scope, "runs/big")
	if err != nil {
		t.Fatal(err)
	}
	f.objects["runs/small"] = "one\ntwo\nthree, still being written"
	content, err := client.R2Read(ctx, scope, small, 12)
	if err != nil {
		t.Fatal(err)
	}
	if content.StartCut || !content.EndCut || content.Read != 12 || string(content.Data) != "one\ntwo\n" {
		t.Errorf("grown object = %+v (%q)", content, content.Data)
	}

	f.objects["runs/big"] = "0123456789\nabcdefghij\nklm\nnopqrstuvwxyz\n"
	content, err = client.R2Read(ctx, scope, big, 16)
	if err != nil {
		t.Fatal(err)
	}
	if !content.StartCut || !content.EndCut || string(content.Data) != "abcdefghij\n" {
		t.Errorf("grown ranged object = %+v (%q)", content, content.Data)
	}

	f.objects["runs/big"] = "0\n"
	_, err = client.R2Read(ctx, scope, big, 16)
	if e, ok := apierr.As(err); !ok || e.Code != api.CodeNotFound {
		t.Errorf("shrunk object: %v", err)
	}
	delete(f.objects, "runs/small")
	_, err = client.R2Read(ctx, scope, small, 16)
	if e, ok := apierr.As(err); !ok || e.Code != api.CodeNotFound {
		t.Errorf("deleted object: %v", err)
	}
}

func TestR2ListingBoundsPagesOfSkippedKeys(t *testing.T) {
	f := &fakeR2{objects: map[string]string{}}
	for i := range 2*maxR2ListPages + 2 {
		f.objects[fmt.Sprintf("runs/./%03d", i)] = "x"
	}
	client, scope := r2Setup(t, f)
	_, err := client.R2Objects(context.Background(), scope, "runs/")
	if e, ok := apierr.As(err); !ok || e.Code != api.CodeLimitExceeded {
		t.Errorf("err = %v", err)
	}
	if len(f.requests) != maxR2ListPages {
		t.Errorf("%d list calls, want %d", len(f.requests), maxR2ListPages)
	}
}

func TestR2ErrorsDoNotEchoUpstreamAuthMessages(t *testing.T) {
	f := &fakeR2{status: http.StatusForbidden, code: "AccessDenied"}
	client, scope := r2Setup(t, f)
	_, err := client.R2Objects(context.Background(), scope, "runs/")
	e, ok := apierr.As(err)
	if !ok || e.Code != api.CodeUpstreamError || strings.Contains(e.Message, "r2-secret") || !strings.Contains(e.Message, "AccessDenied") {
		t.Errorf("err = %v", err)
	}
}
