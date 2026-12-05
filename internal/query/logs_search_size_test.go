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

// TestLogSearchFitsTheResponse searches lines that Drain cannot merge: each has its own number
// of words, and long JSON lines double in size once escaped.
func TestLogSearchFitsTheResponse(t *testing.T) {
	const lines = 40
	base := time.Date(2026, 12, 5, 20, 0, 0, 0, time.UTC)
	loki := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/loki/api/v1/query" {
			fmt.Fprintf(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[%d,"%d"]}]}}`, base.Unix(), lines)
			return
		}
		var values []string
		for i := range lines {
			words := make([]string, i+1)
			for j := range words {
				words[j] = fmt.Sprintf(`\"k%d\":\"%s\"`, j, strings.Repeat("v", 900/(i+1)))
			}
			values = append(values, fmt.Sprintf(`["%d","{%s}"]`, base.Add(time.Duration(i)*time.Second).UnixNano(), strings.Join(words, " ")))
		}
		fmt.Fprintf(w, `{"status":"success","data":{"resultType":"streams","result":[{"stream":{"app":"web"},"values":[%s]}]}}`, strings.Join(values, ","))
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

	resp, err := s.SearchLogs(context.Background(), identity, "web", api.LogSearchRequest{Window: api.Window{Since: "1h"}, Limit: lines})
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(resp)
	if err != nil {
		t.Fatal(err)
	}
	if len(encoded) > cfg.Limits.MaxResponseBytes {
		t.Errorf("response has %d bytes, the limit is %d", len(encoded), cfg.Limits.MaxResponseBytes)
	}
	if !resp.Meta.Truncated || len(resp.Data.Groups) == 0 || len(resp.Data.Groups) >= maxLogGroups || resp.Meta.ResultID == "" {
		t.Errorf("groups = %d, truncated = %v, result = %q", len(resp.Data.Groups), resp.Meta.Truncated, resp.Meta.ResultID)
	}
}
