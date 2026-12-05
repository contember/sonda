package query

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/config"
	"github.com/contember/sonda/internal/identities"
	"github.com/contember/sonda/internal/store"
)

// lokiService serves the lines as one Loki stream, newest last, and reports their count.
func lokiService(t *testing.T, lines []string) (*Service, *authz.Identity, config.Limits) {
	t.Helper()
	base := time.Date(2026, 12, 5, 20, 0, 0, 0, time.UTC)
	loki := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/loki/api/v1/query" {
			fmt.Fprintf(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[%d,"%d"]}]}}`, base.Unix(), len(lines))
			return
		}
		values := make([][2]string, len(lines))
		for i, line := range lines {
			values[i] = [2]string{fmt.Sprint(base.Add(time.Duration(i) * time.Second).UnixNano()), line}
		}
		encoded, err := json.Marshal(values)
		if err != nil {
			t.Error(err)
		}
		fmt.Fprintf(w, `{"status":"success","data":{"resultType":"streams","result":[{"stream":{"app":"web"},"values":%s}]}}`, encoded)
	}))
	t.Cleanup(loki.Close)
	cfg, err := config.Parse([]byte(`
sources:
  loki: { type: loki, url: "`+loki.URL+`" }
projects:
  web:
    services:
      web:
        environments:
          production:
            logs: { source: loki, selector: '{app="web"}' }
`), func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	connectors, err := NewConnectors(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "sonda.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	s, err := New(cfg, authz.New(cfg, nil), connectors, st)
	if err != nil {
		t.Fatal(err)
	}
	identity := &authz.Identity{Name: "agent", Limits: cfg.Limits, Grants: []identities.Grant{{Project: "web", Environment: "production", Capability: api.CapabilityLogs}}}
	return s, identity, cfg.Limits
}

func fitsResponse(t *testing.T, what string, response any, limits config.Limits) {
	t.Helper()
	encoded, err := json.Marshal(response)
	if err != nil {
		t.Fatal(err)
	}
	if len(encoded) > limits.MaxResponseBytes {
		t.Errorf("%s has %d bytes, the limit is %d", what, len(encoded), limits.MaxResponseBytes)
	}
}

// TestLogSearchFitsTheResponse searches JSON lines that Drain cannot merge: each has its own
// number of words. They are fewer than the group cap, so only the size can truncate.
func TestLogSearchFitsTheResponse(t *testing.T) {
	lines := make([]string, maxLogGroups)
	for i := range lines {
		words := make([]string, i+1)
		for j := range words {
			words[j] = fmt.Sprintf(`"k%d":"%s"`, j, strings.Repeat("v", 900/(i+1)))
		}
		lines[i] = "{" + strings.Join(words, " ") + "}"
	}
	s, identity, limits := lokiService(t, lines)
	resp, err := s.SearchLogs(context.Background(), identity, "web", api.LogSearchRequest{Window: api.Window{Since: "1h"}, Limit: len(lines)})
	if err != nil {
		t.Fatal(err)
	}
	fitsResponse(t, "search", resp, limits)
	if !resp.Meta.Truncated || len(resp.Data.Groups) == 0 || len(resp.Data.Groups) >= maxLogGroups || resp.Meta.ResultID == "" {
		t.Errorf("groups = %d, truncated = %v, result = %q", len(resp.Data.Groups), resp.Meta.Truncated, resp.Meta.ResultID)
	}
}

// TestLogLinesFitTheResponse reads lines whose characters JSON escapes to six bytes each, both
// directly and through a result handle.
func TestLogLinesFitTheResponse(t *testing.T) {
	lines := make([]string, 30)
	for i := range lines {
		lines[i] = fmt.Sprintf("%d %s", i, strings.Repeat("&<>", 300))
	}
	s, identity, limits := lokiService(t, lines)
	query, err := s.QueryLogs(context.Background(), identity, "web", api.LogQueryRequest{Window: api.Window{Since: "1h"}, Query: `{app="web"}`, Limit: len(lines)})
	if err != nil {
		t.Fatal(err)
	}
	fitsResponse(t, "query", query, limits)
	if !query.Meta.Truncated || len(query.Data.Lines) == 0 {
		t.Errorf("query: lines = %d, truncated = %v", len(query.Data.Lines), query.Meta.Truncated)
	}

	search, err := s.SearchLogs(context.Background(), identity, "web", api.LogSearchRequest{Window: api.Window{Since: "1h"}, Limit: len(lines)})
	if err != nil {
		t.Fatal(err)
	}
	page, err := s.Result(context.Background(), identity, search.Meta.ResultID, nil, 0, len(lines))
	if err != nil {
		t.Fatal(err)
	}
	fitsResponse(t, "result page", page, limits)
	if page.Data.NextOffset == nil || len(page.Data.Lines) == 0 || len(page.Data.Lines) == len(lines) {
		t.Errorf("result page: lines = %d, next = %v", len(page.Data.Lines), page.Data.NextOffset)
	}
}
