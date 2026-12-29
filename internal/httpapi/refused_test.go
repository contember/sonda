package httpapi

import (
	"context"
	"strings"
	"testing"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/store"
)

func TestRefusedQueriesAreAudited(t *testing.T) {
	env := newTestEnv(t)
	st, err := store.Open(env.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	long := `{job="billing"} ` + strings.Repeat("a", 2000)
	for _, tc := range []struct {
		name, method, path string
		body               any
		want               string
	}{
		{"metrics", "POST", "/v1/services/api/metrics/query", api.MetricQueryRequest{Query: `up{job="billing"`}, `refused: up{job="billing"`},
		{"logs", "POST", "/v1/services/api/logs/query", api.LogQueryRequest{Query: `{app="billing"`}, `refused: {app="billing"`},
		{"log search", "POST", "/v1/services/api/logs/search", api.LogSearchRequest{Where: []string{"nonsense"}}, `refused: {"where":["nonsense"]}`},
		{"traces", "POST", "/v1/services/api/traces/query", api.TraceQueryRequest{Query: `{resource.service.name="billing"`}, `refused: {resource.service.name="billing"`},
		{"trace search", "POST", "/v1/services/api/traces/search", api.TraceSearchRequest{MinDuration: "2s", MaxDuration: "1s"}, `refused: {"minDuration":"2s","maxDuration":"1s"}`},
		{"data", "POST", "/v1/services/shop/data/query", api.DataQueryRequest{Query: `{ listArticle(limit: 1) { secretNote } }`}, `refused: { listArticle(limit: 1) { secretNote } }`},
		{"long text", "POST", "/v1/services/api/metrics/query", api.MetricQueryRequest{Query: long}, "refused: " + long[:1000] + "…"},
		{"a token", "POST", "/v1/services/api/metrics/query", api.MetricQueryRequest{Query: "Bearer abcdefghijklmnop"}, "refused: Bearer [REDACTED]"},
		{"query that ran", "POST", "/v1/services/api/metrics/query", api.MetricQueryRequest{Query: "up"}, `up{job="api"}`},
	} {
		env.call(t, "agent-token", tc.method, tc.path, tc.body, nil)
		records, err := st.ListAudit(context.Background(), store.AuditFilter{Limit: 1})
		if err != nil || len(records) != 1 {
			t.Fatalf("%s: %+v, %v", tc.name, records, err)
		}
		if records[0].Queries != tc.want || records[0].Service == "" {
			t.Errorf("%s: service %q, status %d, queries %q, want %q", tc.name, records[0].Service, records[0].Status, records[0].Queries, tc.want)
		}
	}
}
