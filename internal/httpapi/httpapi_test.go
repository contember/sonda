package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/access"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/config"
	"github.com/contember/sonda/internal/handshake"
	"github.com/contember/sonda/internal/identities"
	"github.com/contember/sonda/internal/query"
	"github.com/contember/sonda/internal/store"
)

// upstreams fakes Prometheus, Loki and Sentry and records the queries they receive.
type upstreams struct {
	mu      sync.Mutex
	queries []string
	// steps holds the step of every range query.
	steps []string
	// promError, when set, makes Prometheus reject range queries as bad_data with this message.
	promError string
	// tempoError, when set, is the body of Tempo's HTTP 500 answer to a search.
	tempoError string
	// lokiBlock, when set, holds Loki queries that contain "| hold" until it is closed or the
	// caller goes away; lokiHeld gets one value per held query.
	lokiBlock chan struct{}
	lokiHeld  chan struct{}
}

func (u *upstreams) holdLoki() (release func()) {
	u.mu.Lock()
	defer u.mu.Unlock()
	block := make(chan struct{})
	u.lokiBlock, u.lokiHeld = block, make(chan struct{}, 10)
	return sync.OnceFunc(func() { close(block) })
}

func (u *upstreams) holdQuery(r *http.Request) {
	u.mu.Lock()
	block, held := u.lokiBlock, u.lokiHeld
	u.mu.Unlock()
	if block == nil || !strings.Contains(r.FormValue("query"), "| hold") {
		return
	}
	held <- struct{}{}
	select {
	case <-block:
	case <-r.Context().Done():
	}
}

func (u *upstreams) rejectPromQueries(message string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.promError = message
}

func (u *upstreams) promRejection() string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.promError
}

func (u *upstreams) record(q string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.queries = append(u.queries, q)
}

func (u *upstreams) recordStep(step string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.steps = append(u.steps, step)
}

func (u *upstreams) last() string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.queries[len(u.queries)-1]
}

func (u *upstreams) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/query_range", func(w http.ResponseWriter, r *http.Request) {
		u.record(r.FormValue("query"))
		u.recordStep(r.FormValue("step"))
		if message := u.promRejection(); message != "" {
			w.WriteHeader(http.StatusBadRequest)
			reply, _ := json.Marshal(map[string]string{"status": "error", "errorType": "bad_data", "error": message})
			w.Write(reply)
			return
		}
		fmt.Fprint(w, `{"status":"success","data":{"resultType":"matrix","result":[{"metric":{"job":"api"},"values":[[1700000000,"1"],[1700000060,"3"]]}]}}`)
	})
	mux.HandleFunc("/api/search", func(w http.ResponseWriter, r *http.Request) {
		u.mu.Lock()
		message := u.tempoError
		u.mu.Unlock()
		if message == "" {
			http.NotFound(w, r)
			return
		}
		http.Error(w, message, http.StatusInternalServerError)
	})
	mux.HandleFunc("/loki/api/v1/query", func(w http.ResponseWriter, r *http.Request) {
		u.record(r.FormValue("query"))
		fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[1700000000,"30"]}]}}`)
	})
	mux.HandleFunc("/loki/api/v1/query_range", func(w http.ResponseWriter, r *http.Request) {
		u.record(r.FormValue("query"))
		u.holdQuery(r)
		if strings.HasPrefix(r.FormValue("query"), "count_over_time(") {
			u.recordStep(r.FormValue("step"))
			fmt.Fprint(w, `{"status":"success","data":{"resultType":"matrix","result":[{"metric":{"app":"api"},"values":[[1700000000,"4"]]}]}}`)
			return
		}
		now := time.Now().UnixNano()
		fmt.Fprintf(w, `{"status":"success","data":{"resultType":"streams","result":[{"stream":{"app":"api"},"values":[
			["%d","level=error msg=\"db timeout\" password=hunter2 attempt=1"],
			["%d","level=error msg=\"db timeout\" password=hunter2 attempt=2"],
			["%d","level=info msg=\"request done\" path=/x status=200"]]}]}}`, now, now-1, now-2)
	})
	mux.HandleFunc("/api/0/projects/acme/api/{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"id":"42","slug":"api"}`)
	})
	mux.HandleFunc("/api/0/organizations/acme/issues/", func(w http.ResponseWriter, r *http.Request) {
		u.record(r.FormValue("query") + " env=" + r.FormValue("environment") + " project=" + r.FormValue("project"))
		fmt.Fprint(w, `[
			{"id":"1","shortId":"API-1","title":"Timeout","count":"10","userCount":2,"firstSeen":"2026-01-01T00:00:00Z","lastSeen":"2026-01-02T00:00:00Z","project":{"slug":"api"}},
			{"id":"2","shortId":"BILLING-1","title":"Leak","count":"5","userCount":1,"firstSeen":"2026-01-01T00:00:00Z","lastSeen":"2026-01-02T00:00:00Z","project":{"slug":"billing"}}]`)
	})
	for project, fixture := range map[string]string{"shop": "contember_reader.json", "shopw": "contember_writer.json"} {
		mux.HandleFunc("POST /content/"+project+"/live", func(w http.ResponseWriter, r *http.Request) {
			var body struct {
				Query string `json:"query"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if strings.Contains(body.Query, "__schema") {
				data, _ := os.ReadFile(filepath.Join("..", "gqlguard", "testdata", fixture))
				_, _ = w.Write(data)
				return
			}
			if strings.Contains(body.Query, "_Relation") {
				data, _ := os.ReadFile(filepath.Join("..", "gqlguard", "testdata", strings.TrimSuffix(fixture, ".json")+"_relations.json"))
				_, _ = w.Write(data)
				return
			}
			u.record(body.Query)
			if strings.Contains(body.Query, "limit: 500") {
				// A response far above max_response_bytes.
				fmt.Fprint(w, `{"data":{"listArticle":[`+strings.Repeat(`{"title":"`+strings.Repeat("x", 1000)+`"},`, 500)+`{}]}}`)
				return
			}
			fmt.Fprint(w, `{"data":{"listArticle":[{"title":"Hello","secret":"password=hunter2"}]},"extensions":{"dbQueries":["select"]}}`)
		})
	}
	mux.HandleFunc("/api/0/organizations/acme/issues/2/", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"id":"2","project":{"slug":"billing"}}`)
	})
	mux.HandleFunc("/api/0/organizations/acme/issues/1/", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"id":"1","shortId":"API-1","title":"Timeout","count":"10","project":{"slug":"api"}}`)
	})
	// Events of issue 1 come only from the api service's hosts.
	mux.HandleFunc("/api/0/organizations/acme/issues/1/events/", func(w http.ResponseWriter, r *http.Request) {
		u.record(r.FormValue("query") + " env=" + r.FormValue("environment"))
		if r.FormValue("query") != "" {
			fmt.Fprint(w, `[]`)
			return
		}
		fmt.Fprint(w, `[{"eventID":"e1","dateCreated":"2026-01-02T00:00:00Z","tags":[{"key":"server_name","value":"api-1"}]}]`)
	})
	mux.HandleFunc("/api/v1/namespaces/apps/pods", func(w http.ResponseWriter, r *http.Request) {
		u.record(r.FormValue("labelSelector"))
		fmt.Fprint(w, `{"items":[{"metadata":{"name":"api-1a2b-x7k2p","namespace":"apps","labels":{"app":"api"}},
			"status":{"phase":"Running","containerStatuses":[{"name":"api","restartCount":2,"state":{"waiting":{"reason":"CrashLoopBackOff"}}}]}}]}`)
	})
	mux.HandleFunc("/apis/apps/v1/namespaces/apps/replicasets", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"items":[]}`)
	})
	mux.HandleFunc("/api/v1/namespaces/apps/events", func(w http.ResponseWriter, _ *http.Request) {
		last := time.Now().UTC().Format(time.RFC3339)
		fmt.Fprintf(w, `{"items":[
			{"metadata":{"namespace":"apps"},"involvedObject":{"kind":"Pod","name":"api-1a2b-x7k2p"},"type":"Warning","reason":"BackOff","count":3,"lastTimestamp":%[1]q},
			{"metadata":{"namespace":"apps"},"involvedObject":{"kind":"Pod","name":"billing-9z8y-abcde"},"type":"Warning","reason":"BackOff","count":1,"lastTimestamp":%[1]q}]}`, last)
	})
	mux.HandleFunc("/api/dashboards/uid/shop-api", func(w http.ResponseWriter, r *http.Request) {
		u.record(r.URL.Path)
		fmt.Fprint(w, `{"meta":{"folderTitle":"Shop"},"dashboard":{"uid":"shop-api","title":"Shop API","version":2,"panels":[
			{"id":1,"type":"timeseries","title":"RPS","datasource":{"type":"prometheus","uid":"prom-1"},
			 "targets":[{"refId":"A","expr":"sum(rate(http_requests_total[5m]))"}]}]}}`)
	})
	mux.HandleFunc("/api/prometheus/grafana/api/v1/alerts", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"status":"success","data":{"alerts":[
			{"labels":{"alertname":"HighLatency","service":"api"},"annotations":{"summary":"p99 above 2s, password=hunter2","__dashboardUid__":"abc"},"state":"Pending","activeAt":"2026-10-26T09:00:00Z","value":"2.4"},
			{"labels":{"alertname":"ErrorRate","service":"api"},"annotations":{"summary":"5xx above 1%"},"state":"Alerting (Error)","activeAt":"2026-10-26T08:00:00Z","value":""},
			{"labels":{"alertname":"Saturation","service":"api"},"state":"Normal"},
			{"labels":{"alertname":"ErrorRate","service":"billing"},"state":"Alerting","activeAt":"2026-10-26T08:00:00Z"},
			{"labels":{"alertname":"Heartbeat"},"state":"Alerting","activeAt":"2026-10-26T08:00:00Z"}]}}`)
	})
	mux.HandleFunc("/api/prometheus/grafana/api/v1/rules", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"status":"success","data":{"groups":[
			{"name":"latency","file":"Services","interval":60,"rules":[
				{"type":"alerting","name":"HighLatency","query":"[{\"refId\":\"A\"}]","duration":300,"labels":{"team":"web"},
				 "annotations":{"summary":"p99 above 2s","__dashboardUid__":"abc"},"health":"ok","state":"pending",
				 "alerts":[{"labels":{"alertname":"HighLatency","service":"api"},"state":"Pending","activeAt":"2026-10-26T09:00:00Z"},
					{"labels":{"alertname":"HighLatency","service":"billing"},"state":"Alerting","activeAt":"2026-10-26T09:00:00Z"}]},
				{"type":"alerting","name":"Saturation","query":"[]","labels":{"team":"web"},"health":"ok","state":"inactive",
				 "alerts":[{"labels":{"alertname":"Saturation","service":"api"},"state":"Normal"}]}]}]}}`)
	})
	return mux
}

type testEnv struct {
	server   *httptest.Server
	upstream *upstreams
	dbPath   string
	log      *logBuffer
}

// logBuffer collects the server's log; requests write it while a test reads it.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

const signInURL = "https://sonda.example.com/admin/cli"

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	up := &upstreams{}
	fake := httptest.NewServer(up.handler())
	t.Cleanup(fake.Close)

	cfg, err := config.Parse([]byte(fmt.Sprintf(`
sources:
  sentry: { type: sentry, url: %[1]q, org: acme, auth: { type: bearer, token: s } }
  loki: { type: loki, url: %[1]q }
  prom: { type: prometheus, url: %[1]q }
  tempo: { type: tempo, url: %[1]q }
  cf: { type: cloudflare, url: %[1]q, account_id: acc, auth: { type: bearer, token: t } }
  k8s: { type: kubernetes, url: %[1]q, auth: { type: bearer, token: k } }
  grafana: { type: grafana, url: %[1]q, auth: { type: bearer, token: g } }
  content: { type: contember, url: %[1]q, auth: { type: bearer, token: c } }
projects:
  shop:
    services:
      shop:
        environments:
          production:
            data: { source: content, project: shop, deny_fields: [Article.secretNote, "*.email"] }
  shopw:
    services:
      shopw:
        environments:
          production:
            data: { source: content, project: shopw }
  api:
    services:
      api:
        environments:
          production:
            errors: { source: sentry, project: api, environment: production }
            logs: { source: loki, selector: '{app="api"}' }
            metrics: { source: prom, selector: '{job="api"}' }
            traces: { source: tempo, service: api }
            workloads: { source: k8s, namespace: apps, labels: { app: api } }
            alerts: { source: grafana, selector: '{service="api"}' }
        signals:
          rps: sum(rate(http_requests_total[5m]))
      api-cron:
        environments:
          production:
            errors: { source: sentry, project: api, environment: production, query: "server_name:api-cron-*" }
  billing:
    services:
      billing:
        environments:
          production:
            logs: { source: loki, selector: '{app="billing"}' }
  worker:
    services:
      worker:
        environments:
          production:
            logs: { source: cf, script: worker }
`, fake.URL)), func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(t.TempDir(), "sonda.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	requestsPerMinute := 6
	metricPoints := 1441
	oneQuery := 1
	for _, identity := range []identities.Identity{
		{
			Name:        "agent",
			TokenSHA256: sha256.Sum256([]byte("agent-token")),
			Grants: []identities.Grant{
				{Project: "api", Environment: "production", Capability: api.CapabilityErrors},
				{Project: "api", Environment: "production", Capability: api.CapabilityLogs},
				{Project: "api", Environment: "production", Capability: api.CapabilityMetrics},
				{Project: "api", Environment: "production", Capability: api.CapabilityTraces},
				{Project: "api", Environment: "production", Capability: api.CapabilityWorkloads},
				{Project: "api", Environment: "production", Capability: api.CapabilityAlerts},
				{Project: "worker", Environment: "production", Capability: api.CapabilityLogs},
				{Service: "shop", Environment: "production", Capability: api.CapabilityData},
				{Service: "shopw", Environment: "production", Capability: api.CapabilityData},
			},
		},
		{
			Name:        "fine",
			TokenSHA256: sha256.Sum256([]byte("fine-token")),
			Grants: []identities.Grant{
				{Project: "api", Environment: "production", Capability: api.CapabilityLogs},
				{Project: "api", Environment: "production", Capability: api.CapabilityMetrics},
			},
			Limits: identities.LimitOverrides{MaxMetricPoints: &metricPoints},
		},
		{
			Name:        "single",
			TokenSHA256: sha256.Sum256([]byte("single-token")),
			Grants:      []identities.Grant{{Project: "api", Environment: "production", Capability: api.CapabilityLogs}},
			Limits:      identities.LimitOverrides{ConcurrentQueries: &oneQuery},
		},
		{
			Name:        "prober",
			TokenSHA256: sha256.Sum256([]byte("prober-token")),
			Grants:      []identities.Grant{{Capability: api.CapabilityHandshake}},
		},
		{
			Name:        "viewer",
			TokenSHA256: sha256.Sum256([]byte("viewer-token")),
			Grants:      []identities.Grant{{Capability: api.CapabilityDashboards}},
		},
		{
			Name:        "everything",
			TokenSHA256: sha256.Sum256([]byte("everything-token")),
			Grants:      []identities.Grant{{Project: identities.Wildcard, Environment: identities.Wildcard, Capability: identities.AnyCapability}},
		},
		{
			Name:        "other",
			TokenSHA256: sha256.Sum256([]byte("other-token")),
			Grants: []identities.Grant{
				{Project: "api", Environment: "production", Capability: api.CapabilityLogs},
				{Project: "billing", Environment: "production", Capability: api.CapabilityLogs},
			},
			Limits: identities.LimitOverrides{RequestsPerMinute: &requestsPerMinute},
		},
	} {
		if err := st.Create(context.Background(), identity); err != nil {
			t.Fatal(err)
		}
	}
	authorizer := authz.New(cfg, st)
	connectors, err := query.NewConnectors(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	// www.example.com resolves to a public address; the dialer routes it to a TLS server on
	// loopback.
	tlsServer := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(tlsServer.Close)
	connectors.Handshake = handshake.New(handshake.Options{
		Resolver: fakeResolver{"www.example.com.": {netip.MustParseAddr("93.184.215.14")}},
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, tlsServer.Listener.Addr().String())
		},
	})
	q, err := query.New(cfg, authorizer, connectors, st)
	if err != nil {
		t.Fatal(err)
	}
	log := &logBuffer{}
	server := httptest.NewServer(New(q, authorizer, st, access.New(cfg, st, slog.New(slog.NewTextHandler(log, nil))), signInURL, slog.New(slog.NewTextHandler(log, nil))))
	t.Cleanup(server.Close)
	return &testEnv{server: server, upstream: up, dbPath: dbPath, log: log}
}

func (e *testEnv) call(t *testing.T, token, method, path string, body any, out any) int {
	t.Helper()
	var payload io.Reader
	if body != nil {
		data, _ := json.Marshal(body)
		payload = bytes.NewReader(data)
	}
	req, _ := http.NewRequest(method, e.server.URL+path, payload)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if out != nil {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			t.Fatal(err)
		}
	}
	return resp.StatusCode
}

func TestServicesListGrantedCapabilities(t *testing.T) {
	env := newTestEnv(t)
	var resp api.Response[[]api.ServiceSummary]
	if status := env.call(t, "agent-token", "GET", "/v1/services", nil, &resp); status != http.StatusOK {
		t.Fatalf("status %d", status)
	}
	got := map[string][]api.CapabilitySummary{}
	for _, svc := range resp.Data {
		got[svc.Name] = svc.Capabilities
	}
	want := map[string][]api.CapabilitySummary{
		"api": {
			{Name: api.CapabilityErrors, Sources: []string{"sentry"}},
			{Name: api.CapabilityLogs, Sources: []string{"loki"}},
			{Name: api.CapabilityMetrics, Sources: []string{"prometheus"}},
			{Name: api.CapabilityTraces, Sources: []string{"tempo"}},
			{Name: api.CapabilityWorkloads, Sources: []string{"kubernetes"}},
			{Name: api.CapabilityAlerts, Sources: []string{"grafana"}},
		},
		"api-cron": {{Name: api.CapabilityErrors, Sources: []string{"sentry"}}},
		"shop":     {{Name: api.CapabilityData, Sources: []string{"contember"}}},
		"shopw":    {{Name: api.CapabilityData, Sources: []string{"contember"}}},
		"worker":   {{Name: api.CapabilityLogs, Sources: []string{"cloudflare"}}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("capabilities = %v, want %v", got, want)
	}
}

func TestMetricsQueryIsScopedUpstream(t *testing.T) {
	env := newTestEnv(t)
	var resp api.Response[api.MetricResult]
	status := env.call(t, "agent-token", "POST", "/v1/services/api/metrics/query",
		api.MetricQueryRequest{Query: `up or up{job="billing"}`}, &resp)
	if status != http.StatusOK {
		t.Fatalf("status %d", status)
	}
	if got, want := env.upstream.last(), `up{job="api"} or up{job="api",job="billing"}`; got != want {
		t.Errorf("upstream received %s, want %s", got, want)
	}
	if len(resp.Data.Series) != 1 || *resp.Data.Series[0].Summary.Last != 3 {
		t.Errorf("series = %+v", resp.Data.Series)
	}
}

// A step finer than the identity's max_metric_points allows is refused before any upstream
// call; an identity with a higher override gets it.
func TestStepIsLimitedPerIdentity(t *testing.T) {
	env := newTestEnv(t)
	day := api.Window{Since: "1d"}
	requests := []struct {
		path string
		body any
		want string
	}{
		{"/v1/services/api/metrics/query", api.MetricQueryRequest{Window: day, Query: `up`, Step: "1m"},
			"step 1m over 1d gives 1441 points per series, more than the limit of 60; use a step of at least 24m1s"},
		{"/v1/services/api/logs/query", api.LogQueryRequest{Window: api.Window{Since: "2h"}, Query: `count_over_time({level="error"}[1m])`, Step: "5s"},
			"step 5s over 2h gives 1441 points per series, more than the limit of 60; use a step of at least 2m1s"},
	}
	for _, req := range requests {
		var errResp api.ErrorResponse
		status := env.call(t, "agent-token", "POST", req.path, req.body, &errResp)
		if status != http.StatusUnprocessableEntity || errResp.Error.Code != api.CodeLimitExceeded || !strings.Contains(errResp.Error.Message, req.want) {
			t.Errorf("%s with the default limit: %d %+v", req.path, status, errResp.Error)
		}
	}
	if len(env.upstream.queries) != 0 {
		t.Errorf("refused steps reached upstream: %v", env.upstream.queries)
	}

	var metrics api.Response[api.MetricResult]
	if status := env.call(t, "fine-token", "POST", requests[0].path, requests[0].body, &metrics); status != http.StatusOK || metrics.Data.Step != "1m0s" {
		t.Errorf("metrics with the override: %d %+v", status, metrics.Data)
	}
	var logs api.Response[api.LogQueryResult]
	if status := env.call(t, "fine-token", "POST", requests[1].path, requests[1].body, &logs); status != http.StatusOK || len(logs.Data.Series) != 1 {
		t.Errorf("LogQL with the override: %d %+v", status, logs.Data)
	}
	if want := []string{"60", "5"}; !reflect.DeepEqual(env.upstream.steps, want) {
		t.Errorf("upstream steps %v, want %v", env.upstream.steps, want)
	}
}

func TestMetricsQueryRejectedUpstreamKeepsTheReason(t *testing.T) {
	env := newTestEnv(t)
	env.upstream.rejectPromQueries(`invalid parameter "query": 1:1: parse error: metric name must not be set twice`)
	var errResp api.ErrorResponse
	status := env.call(t, "agent-token", "POST", "/v1/services/api/metrics/query",
		api.MetricQueryRequest{Query: `up`}, &errResp)
	if status != http.StatusBadRequest || errResp.Error.Code != api.CodeInvalidQuery {
		t.Fatalf("status %d, error %+v", status, errResp.Error)
	}
	if want := "metric name must not be set twice"; !strings.Contains(errResp.Error.Message, want) {
		t.Errorf("message %q does not contain %q", errResp.Error.Message, want)
	}
}

func TestLogSearchGroupsRedactsAndProtectsResults(t *testing.T) {
	env := newTestEnv(t)
	var resp api.Response[api.LogSearchResult]
	status := env.call(t, "agent-token", "POST", "/v1/services/api/logs/search",
		api.LogSearchRequest{Contains: []string{"timeout"}}, &resp)
	if status != http.StatusOK {
		t.Fatalf("status %d", status)
	}
	if resp.Data.Total != 30 || resp.Data.SampleSize != 3 || !resp.Meta.Sampled || resp.Meta.ResultID == "" {
		t.Fatalf("result = %+v meta = %+v", resp.Data, resp.Meta)
	}
	for _, g := range resp.Data.Groups {
		if strings.Contains(g.Example, "hunter2") || strings.Contains(g.Pattern, "hunter2") {
			t.Errorf("secret not redacted: %+v", g)
		}
	}

	path := "/v1/results/" + resp.Meta.ResultID
	var page api.Response[api.ResultPage]
	if status := env.call(t, "agent-token", "GET", path+"?group=0", nil, &page); status != http.StatusOK || page.Data.Total != 2 {
		t.Errorf("owner page: status %d, %+v", status, page.Data)
	}
	if status := env.call(t, "other-token", "GET", path, nil, nil); status != http.StatusNotFound {
		t.Errorf("other identity read the result: status %d", status)
	}
}

func TestSentryIssuesOfOtherProjectsAreHidden(t *testing.T) {
	env := newTestEnv(t)
	var list api.Response[[]api.Issue]
	if status := env.call(t, "agent-token", "GET", "/v1/services/api/errors", nil, &list); status != http.StatusOK {
		t.Fatalf("status %d", status)
	}
	if len(list.Data) != 1 || list.Data[0].ID != "1" {
		t.Errorf("issues = %+v", list.Data)
	}
	if got := env.upstream.last(); got != "is:unresolved env=production project=42" {
		t.Errorf("upstream query = %s", got)
	}
	if status := env.call(t, "agent-token", "GET", "/v1/services/api/errors/2", nil, nil); status != http.StatusNotFound {
		t.Errorf("issue of another project: status %d", status)
	}
}

func TestSentryBindingQueryNarrowsIssuesAndEvents(t *testing.T) {
	env := newTestEnv(t)
	if status := env.call(t, "agent-token", "GET", "/v1/services/api-cron/errors?query=level:error", nil, nil); status != http.StatusOK {
		t.Fatalf("status %d", status)
	}
	if got := env.upstream.last(); got != "server_name:api-cron-* level:error env=production project=42" {
		t.Errorf("upstream query = %s", got)
	}
	var detail api.Response[api.IssueDetail]
	if status := env.call(t, "agent-token", "GET", "/v1/services/api/errors/1", nil, &detail); status != http.StatusOK || detail.Data.LatestEvent == nil {
		t.Errorf("issue of the project: status %d %+v", status, detail.Data)
	}
	if status := env.call(t, "agent-token", "GET", "/v1/services/api-cron/errors/1", nil, nil); status != http.StatusNotFound {
		t.Errorf("issue without events matching the binding query: status %d", status)
	}
	if got := env.upstream.last(); got != "server_name:api-cron-* env=production" {
		t.Errorf("event query = %s", got)
	}
}

func TestAuthorizationErrors(t *testing.T) {
	env := newTestEnv(t)
	var errResp api.ErrorResponse
	if status := env.call(t, "wrong", "GET", "/v1/services", nil, &errResp); status != http.StatusUnauthorized || errResp.Error.Code != api.CodeUnauthenticated {
		t.Errorf("bad token: %d %+v", status, errResp)
	}
	if status := env.call(t, "agent-token", "GET", "/v1/services/billing", nil, &errResp); status != http.StatusNotFound {
		t.Errorf("ungranted service: %d", status)
	}
	if status := env.call(t, "other-token", "POST", "/v1/services/api/metrics/query", api.MetricQueryRequest{Query: "up"}, nil); status != http.StatusNotFound {
		t.Errorf("ungranted capability: %d", status)
	}
}

func TestRateLimitAndAudit(t *testing.T) {
	env := newTestEnv(t)
	// requests_per_minute 6 gives a burst of one request.
	if status := env.call(t, "other-token", "GET", "/v1/services", nil, nil); status != http.StatusOK {
		t.Fatalf("first request: %d", status)
	}
	var errResp api.ErrorResponse
	if status := env.call(t, "other-token", "GET", "/v1/services", nil, &errResp); status != http.StatusTooManyRequests || errResp.Error.Code != api.CodeRateLimited {
		t.Errorf("second request: %d %+v", status, errResp)
	}
	env.call(t, "agent-token", "POST", "/v1/services/api/metrics/query", api.MetricQueryRequest{Query: "up"}, nil)
	env.call(t, "wrong", "GET", "/v1/services", nil, nil)

	db, err := sql.Open("sqlite", env.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Query(`SELECT identity, status, error_code, service, queries FROM audit_log ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var identity, code, service, queries string
		var status int
		if err := rows.Scan(&identity, &status, &code, &service, &queries); err != nil {
			t.Fatal(err)
		}
		got = append(got, fmt.Sprintf("%s %d %s %s %s", identity, status, code, service, queries))
	}
	want := []string{
		"other 200   ",
		"other 429 rate_limited  ",
		`agent 200  api up{job="api"}`,
		" 401 unauthenticated  ",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("audit log:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestOverviewReportsPartialFailures(t *testing.T) {
	env := newTestEnv(t)
	var resp api.Response[api.Overview]
	if status := env.call(t, "agent-token", "GET", "/v1/services/api/overview", nil, &resp); status != http.StatusOK {
		t.Fatalf("status %d", status)
	}
	o := resp.Data
	// The fake Sentry has no releases endpoint, so only that part fails.
	if o.Releases == nil || !strings.Contains(o.Releases.Error, "HTTP 404") {
		t.Errorf("releases = %+v", o.Releases)
	}
	if o.Issues == nil || o.Issues.Error != "" || len(o.Issues.Items) != 1 {
		t.Errorf("issues = %+v", o.Issues)
	}
	if len(o.Signals) != 1 || o.Signals[0].Name != "rps" || len(o.Signals[0].Series) != 1 {
		t.Errorf("signals = %+v", o.Signals)
	}
	if o.Workloads == nil || o.Workloads.Items == nil || o.Workloads.Items.Pods != 1 || len(o.Workloads.Items.Problems) != 1 {
		t.Errorf("workloads = %+v", o.Workloads)
	}
	if o.Alerts == nil || o.Alerts.Error != "" || len(o.Alerts.Items) != 2 {
		t.Errorf("alerts = %+v", o.Alerts)
	}
}

func TestAlertsAreScoped(t *testing.T) {
	env := newTestEnv(t)
	var resp api.Response[[]api.Alert]
	if status := env.call(t, "agent-token", "GET", "/v1/services/api/alerts", nil, &resp); status != http.StatusOK {
		t.Fatalf("status %d", status)
	}
	// Billing's alert, the alert without the service label and the normal alert are dropped;
	// firing sorts before pending.
	if len(resp.Data) != 2 {
		t.Fatalf("alerts = %+v", resp.Data)
	}
	firing, pending := resp.Data[0], resp.Data[1]
	if firing.Name != "ErrorRate" || firing.State != "firing" || firing.StateReason != "Error" || firing.Labels["service"] != "api" {
		t.Errorf("firing = %+v", firing)
	}
	if pending.State != "pending" || pending.Value != "2.4" || pending.Annotations["summary"] != "p99 above 2s, password=[REDACTED]" {
		t.Errorf("pending = %+v", pending)
	}
	if _, ok := pending.Annotations["__dashboardUid__"]; ok {
		t.Errorf("internal annotation kept: %+v", pending.Annotations)
	}

	var errResp api.ErrorResponse
	if status := env.call(t, "other-token", "GET", "/v1/services/api/alerts", nil, &errResp); status != http.StatusNotFound || errResp.Error.Code != api.CodeNotFound {
		t.Errorf("ungranted alerts capability: %d %+v", status, errResp)
	}
}

func TestRulesAreScoped(t *testing.T) {
	env := newTestEnv(t)
	var resp api.Response[[]api.RuleGroup]
	if status := env.call(t, "agent-token", "GET", "/v1/services/api/rules?env=production", nil, &resp); status != http.StatusOK {
		t.Fatalf("status %d", status)
	}
	// Saturation has only a Normal instance of the service, so it is not the service's rule.
	if len(resp.Data) != 1 || resp.Data[0].Source != "grafana" || len(resp.Data[0].Rules) != 1 {
		t.Fatalf("rules = %+v", resp.Data)
	}
	rule := resp.Data[0].Rules[0]
	if rule.Name != "HighLatency" || rule.State != "pending" || rule.ActiveAlerts != 1 || rule.For != "5m" || !reflect.DeepEqual(rule.Annotations, map[string]string{"summary": "p99 above 2s"}) {
		t.Errorf("rule = %+v", rule)
	}

	var errResp api.ErrorResponse
	if status := env.call(t, "other-token", "GET", "/v1/services/api/rules", nil, &errResp); status != http.StatusNotFound || errResp.Error.Code != api.CodeNotFound {
		t.Errorf("ungranted alerts capability: %d %+v", status, errResp)
	}
}

func TestWorkloadsAreScoped(t *testing.T) {
	env := newTestEnv(t)
	var resp api.Response[api.Workloads]
	if status := env.call(t, "agent-token", "GET", "/v1/services/api/workloads", nil, &resp); status != http.StatusOK {
		t.Fatalf("status %d", status)
	}
	if env.upstream.last() != "app=api" {
		t.Errorf("label selector = %q", env.upstream.last())
	}
	if len(resp.Data.Pods) != 1 || resp.Data.Pods[0].Containers[0].Reason != "CrashLoopBackOff" {
		t.Errorf("pods = %+v", resp.Data.Pods)
	}
	// The namespace also holds an event of billing, which the scope must drop.
	if len(resp.Data.Events) != 1 || resp.Data.Events[0].Object != "Pod/api-1a2b-x7k2p" || resp.Data.Events[0].Count != 3 {
		t.Errorf("events = %+v", resp.Data.Events)
	}

	var errResp api.ErrorResponse
	if status := env.call(t, "other-token", "GET", "/v1/services/api/workloads", nil, &errResp); status != http.StatusNotFound || errResp.Error.Code != api.CodeNotFound {
		t.Errorf("ungranted workloads capability: %d %+v", status, errResp)
	}
}

func TestResourcesNeedTheCapability(t *testing.T) {
	env := newTestEnv(t)
	var errResp api.ErrorResponse
	if status := env.call(t, "agent-token", "GET", "/v1/services/api/resources", nil, &errResp); status != http.StatusNotFound || errResp.Error.Code != api.CodeNotFound {
		t.Errorf("service without resources: %d %+v", status, errResp)
	}
}

func TestTracesAreAuthorizedBeforeTheBackend(t *testing.T) {
	env := newTestEnv(t)
	requests := []struct {
		method, path string
		body         any
		// The fake upstream has no Tempo API, so a granted request ends with this backend error.
		wantMessage string
	}{
		{"POST", "/traces/search", api.TraceSearchRequest{MinDuration: "1s"}, "source tempo returned HTTP 404"},
		{"POST", "/traces/query", api.TraceQueryRequest{Query: "{}"}, "source tempo returned HTTP 404"},
		{"GET", "/traces/0123456789ABCDEF", nil, `trace "0123456789abcdef" not found for service "api"`},
	}
	for _, req := range requests {
		var errResp api.ErrorResponse
		status := env.call(t, "agent-token", req.method, "/v1/services/api"+req.path, req.body, &errResp)
		if !strings.Contains(errResp.Error.Message, req.wantMessage) {
			t.Errorf("%s granted: %d %+v", req.path, status, errResp)
		}
		errResp = api.ErrorResponse{}
		status = env.call(t, "agent-token", req.method, "/v1/services/billing"+req.path, req.body, &errResp)
		if status != http.StatusNotFound || errResp.Error.Message != `service "billing" not found` {
			t.Errorf("%s of ungranted service: %d %+v", req.path, status, errResp)
		}
	}

	var errResp api.ErrorResponse
	if status := env.call(t, "other-token", "POST", "/v1/services/api/traces/search", api.TraceSearchRequest{}, &errResp); status != http.StatusNotFound || errResp.Error.Code != api.CodeNotFound {
		t.Errorf("ungranted traces capability: %d %+v", status, errResp)
	}
	if status := env.call(t, "agent-token", "GET", "/v1/services/api/traces/not-a-trace-id", nil, &errResp); status != http.StatusBadRequest || errResp.Error.Code != api.CodeInvalidRequest {
		t.Errorf("invalid trace ID: %d %+v", status, errResp)
	}
	if status := env.call(t, "agent-token", "POST", "/v1/services/api/traces/search", api.TraceSearchRequest{MinDuration: "2s", MaxDuration: "1s"}, &errResp); status != http.StatusBadRequest || errResp.Error.Code != api.CodeInvalidRequest {
		t.Errorf("invalid duration range: %d %+v", status, errResp)
	}
}

func TestLogSearchWhere(t *testing.T) {
	env := newTestEnv(t)
	var resp api.Response[api.LogSearchResult]
	status := env.call(t, "agent-token", "POST", "/v1/services/api/logs/search",
		api.LogSearchRequest{Where: []string{"level=error", `user!=a"b`}}, &resp)
	if status != http.StatusOK {
		t.Fatalf("status %d", status)
	}
	want := `{app="api"} | level="error" | user!="a\"b"`
	if resp.Data.Query != want || env.upstream.last() != want {
		t.Errorf("query = %s, upstream received %s, want %s", resp.Data.Query, env.upstream.last(), want)
	}

	var errResp api.ErrorResponse
	status = env.call(t, "agent-token", "POST", "/v1/services/api/logs/search", api.LogSearchRequest{Where: []string{"level"}}, &errResp)
	if status != http.StatusBadRequest || errResp.Error.Code != api.CodeInvalidRequest {
		t.Errorf("invalid where: %d %+v", status, errResp)
	}
}

func TestPipelineIsLokiOnly(t *testing.T) {
	env := newTestEnv(t)
	var errResp api.ErrorResponse
	status := env.call(t, "agent-token", "POST", "/v1/services/worker/logs/search", api.LogSearchRequest{Pipeline: "| json"}, &errResp)
	if status != http.StatusBadRequest || !strings.Contains(errResp.Error.Message, "pipeline is supported only for Loki sources") {
		t.Errorf("pipeline on cloudflare: %d %+v", status, errResp)
	}
	errResp = api.ErrorResponse{}
	status = env.call(t, "agent-token", "POST", "/v1/services/worker/logs/search", api.LogSearchRequest{Contains: []string{"x"}}, &errResp)
	if status != http.StatusServiceUnavailable || errResp.Error.Code != api.CodeUpstreamError {
		t.Errorf("cloudflare search: %d %+v", status, errResp)
	}
}

func TestDataSchemaHidesDeniedFields(t *testing.T) {
	env := newTestEnv(t)
	var resp api.Response[api.DataSchema]
	if status := env.call(t, "agent-token", "GET", "/v1/services/shop/data/schema", nil, &resp); status != http.StatusOK {
		t.Fatalf("status %d", status)
	}
	if len(resp.Data.Entities) != 3 {
		t.Fatalf("entities = %+v", resp.Data.Entities)
	}
	for _, e := range resp.Data.Entities {
		for _, f := range e.Fields {
			if f.Name == "secretNote" || f.Name == "email" {
				t.Errorf("%s.%s is visible", e.Name, f.Name)
			}
		}
	}
}

func TestDataQueryIsNormalizedAndRedacted(t *testing.T) {
	env := newTestEnv(t)
	var resp api.Response[api.DataQueryResult]
	status := env.call(t, "agent-token", "POST", "/v1/services/shop/data/query", api.DataQueryRequest{
		Query:     `query($n: Int!) { listArticle(limit: $n) { ...F } } fragment F on Article { title }`,
		Variables: json.RawMessage(`{"n": 5}`),
	}, &resp)
	if status != http.StatusOK {
		t.Fatalf("status %d", status)
	}
	want := `query { listArticle(limit: 5) { title } }`
	if got := env.upstream.last(); got != want {
		t.Errorf("upstream received %s, want %s", got, want)
	}
	if resp.Data.Query != want || resp.Data.Rows != 5 {
		t.Errorf("result = %+v", resp.Data)
	}
	if strings.Contains(string(resp.Data.Data), "hunter2") || strings.Contains(string(resp.Data.Data), "dbQueries") {
		t.Errorf("data not redacted or extensions leaked: %s", resp.Data.Data)
	}
	if len(resp.Meta.Untrusted) == 0 {
		t.Error("data not marked untrusted")
	}
}

func TestDataQueryRefusesOversizedResponse(t *testing.T) {
	env := newTestEnv(t)
	var resp api.ErrorResponse
	env.call(t, "agent-token", "POST", "/v1/services/shop/data/query", api.DataQueryRequest{
		Query: `{ listArticle(limit: 500) { title } }`,
	}, &resp)
	if resp.Error.Code != api.CodeLimitExceeded || !strings.Contains(resp.Error.Message, "the limit is 65536; lower the limits or select fewer fields") {
		t.Fatalf("error %+v", resp.Error)
	}
}

func TestDataQueryRejectsDeniedFieldBeforeUpstream(t *testing.T) {
	env := newTestEnv(t)
	var resp api.ErrorResponse
	status := env.call(t, "agent-token", "POST", "/v1/services/shop/data/query", api.DataQueryRequest{
		Query: `{ listArticle(limit: 1, filter: {secretNote: {isNull: false}}) { id } }`,
	}, &resp)
	if status != http.StatusBadRequest || resp.Error.Code != api.CodeInvalidQuery {
		t.Fatalf("status %d, error %+v", status, resp.Error)
	}
	env.upstream.mu.Lock()
	defer env.upstream.mu.Unlock()
	if len(env.upstream.queries) != 0 {
		t.Errorf("upstream received %v", env.upstream.queries)
	}
}

func TestDataRefusesWriteKey(t *testing.T) {
	env := newTestEnv(t)
	var resp api.ErrorResponse
	status := env.call(t, "agent-token", "POST", "/v1/services/shopw/data/query", api.DataQueryRequest{
		Query: `{ listArticle(limit: 1) { id } }`,
	}, &resp)
	if status != http.StatusServiceUnavailable || !strings.Contains(resp.Error.Message, "can write") {
		t.Fatalf("status %d, error %+v", status, resp.Error)
	}
	if log := env.log.String(); !strings.Contains(log, `level=ERROR msg="data binding closed"`) || !strings.Contains(log, "can write") {
		t.Errorf("log = %s", log)
	}
}

func TestDataNeedsDataGrant(t *testing.T) {
	env := newTestEnv(t)
	var resp api.ErrorResponse
	if status := env.call(t, "other-token", "GET", "/v1/services/shop/data/schema", nil, &resp); status != http.StatusNotFound {
		t.Fatalf("status %d", status)
	}
}

type fakeResolver map[string][]netip.Addr

func (r fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	addrs, ok := r[host]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return addrs, nil
}

func TestHandshakeNeedsItsOwnGrant(t *testing.T) {
	env := newTestEnv(t)
	path := "/v1/handshake/tls?host=www.example.com"
	// Neither project grants nor a wildcard over every project, environment and capability
	// open handshakes; the answer is the one for an unknown service.
	for _, token := range []string{"agent-token", "everything-token"} {
		var errResp api.ErrorResponse
		if status := env.call(t, token, "GET", path, nil, &errResp); status != http.StatusNotFound || errResp.Error.Code != api.CodeNotFound {
			t.Errorf("%s: %d %+v", token, status, errResp)
		}
		if status := env.call(t, token, "GET", "/v1/handshake/ssh?host=www.example.com", nil, nil); status != http.StatusNotFound {
			t.Errorf("%s ssh: %d", token, status)
		}
		if status := env.call(t, token, "GET", "/v1/jwks?url=https://www.example.com/jwks", nil, nil); status != http.StatusNotFound {
			t.Errorf("%s jwks: %d", token, status)
		}
	}
	// The grant opens no service.
	var services api.Response[[]api.ServiceSummary]
	if status := env.call(t, "prober-token", "GET", "/v1/services", nil, &services); status != http.StatusOK || len(services.Data) != 0 {
		t.Errorf("services of the handshake identity: %d %+v", status, services.Data)
	}

	var resp api.Response[api.TLSHandshake]
	if status := env.call(t, "prober-token", "GET", path, nil, &resp); status != http.StatusOK {
		t.Fatalf("granted: %d", status)
	}
	if resp.Data.Address != "93.184.215.14" || resp.Data.Protocol != "TLSv1.3" || len(resp.Data.Chain) != 1 || resp.Data.Verified {
		t.Errorf("handshake %+v", resp.Data)
	}
	if !slices.Contains(resp.Meta.Untrusted, "data.chain[].subject") {
		t.Errorf("untrusted %v", resp.Meta.Untrusted)
	}

	var errResp api.ErrorResponse
	if status := env.call(t, "prober-token", "GET", "/v1/handshake/tls?host=www.example.com&port=22", nil, &errResp); status != http.StatusBadRequest || errResp.Error.Code != api.CodeInvalidRequest {
		t.Errorf("port 22: %d %+v", status, errResp)
	}
	if status := env.call(t, "prober-token", "GET", "/v1/handshake/tls?host=127.0.0.1", nil, &errResp); status != http.StatusBadRequest || errResp.Error.Reason != "" {
		t.Errorf("IP literal: %d %+v", status, errResp)
	}
	if status := env.call(t, "prober-token", "GET", "/v1/handshake/ssh?host=missing.example.com", nil, &errResp); status != http.StatusServiceUnavailable ||
		errResp.Error.Code != api.CodeUpstreamError || errResp.Error.Reason != api.ReasonDNSFailed {
		t.Errorf("unknown host: %d %+v", status, errResp)
	}
	// The test server's chain is not trusted; the reason comes in the error shape.
	if status := env.call(t, "prober-token", "GET", "/v1/jwks?url=https://www.example.com/jwks", nil, &errResp); status != http.StatusServiceUnavailable ||
		errResp.Error.Code != api.CodeUpstreamError || errResp.Error.Reason != api.ReasonConnectFailed {
		t.Errorf("jwks: %d %+v", status, errResp)
	}
	if status := env.call(t, "prober-token", "GET", "/v1/jwks?url=http://www.example.com/jwks", nil, &errResp); status != http.StatusBadRequest || errResp.Error.Code != api.CodeInvalidRequest {
		t.Errorf("jwks over http: %d %+v", status, errResp)
	}

	db, err := sql.Open("sqlite", env.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Query(`SELECT identity, path, status, error_code, queries FROM audit_log WHERE identity = 'prober' AND (path LIKE '/v1/handshake/%' OR path = '/v1/jwks') ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var identity, path, code, queries string
		var status int
		if err := rows.Scan(&identity, &path, &status, &code, &queries); err != nil {
			t.Fatal(err)
		}
		got = append(got, fmt.Sprintf("%s %s %d %s %s", identity, path, status, code, queries))
	}
	want := []string{
		"prober /v1/handshake/tls 200  tls www.example.com:443 address=93.184.215.14",
		`prober /v1/handshake/tls 400 invalid_request tls host="www.example.com" port="22"`,
		`prober /v1/handshake/tls 400 invalid_request tls host="127.0.0.1" port=""`,
		"prober /v1/handshake/ssh 503 upstream_error ssh missing.example.com:22 reason=dns_failed",
		`prober /v1/jwks 503 upstream_error jwks "https://www.example.com/jwks" address=93.184.215.14 reason=connect_failed`,
		`prober /v1/jwks 400 invalid_request jwks url="http://www.example.com/jwks"`,
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("audit log:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestDashboardsNeedTheirOwnGrant(t *testing.T) {
	env := newTestEnv(t)
	path := "/v1/dashboards/shop-api"
	// Project grants, a wildcard over everything and the other server-wide grant do not open
	// dashboards; the answer is the one for an unknown service.
	for _, token := range []string{"agent-token", "everything-token", "prober-token"} {
		var errResp api.ErrorResponse
		if status := env.call(t, token, "GET", path, nil, &errResp); status != http.StatusNotFound || errResp.Error.Code != api.CodeNotFound {
			t.Errorf("%s: %d %+v", token, status, errResp)
		}
	}
	// The grant opens no service.
	var services api.Response[[]api.ServiceSummary]
	if status := env.call(t, "viewer-token", "GET", "/v1/services", nil, &services); status != http.StatusOK || len(services.Data) != 0 {
		t.Errorf("services of the dashboards identity: %d %+v", status, services.Data)
	}

	var resp api.Response[api.Dashboard]
	if status := env.call(t, "viewer-token", "GET", path, nil, &resp); status != http.StatusOK {
		t.Fatalf("granted: %d", status)
	}
	if resp.Data.Title != "Shop API" || len(resp.Data.Panels) != 1 || resp.Data.Panels[0].Targets[0].Query != "sum(rate(http_requests_total[5m]))" ||
		resp.Data.Panels[0].Datasource.UID != "prom-1" || resp.Data.Panels[0].Datasource.Name != "" {
		t.Errorf("dashboard %+v", resp.Data)
	}
	var errResp api.ErrorResponse
	if status := env.call(t, "viewer-token", "GET", "/v1/dashboards/shop%20api", nil, &errResp); status != http.StatusBadRequest || errResp.Error.Code != api.CodeInvalidRequest {
		t.Errorf("invalid UID: %d %+v", status, errResp)
	}
	if status := env.call(t, "viewer-token", "GET", path+"?source=prom", nil, &errResp); status != http.StatusNotFound {
		t.Errorf("a source of another type: %d %+v", status, errResp)
	}

	db, err := sql.Open("sqlite", env.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Query(`SELECT identity, path, status, service, queries FROM audit_log WHERE path LIKE '/v1/dashboards/%' ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var identity, path, service, queries string
		var status int
		if err := rows.Scan(&identity, &path, &status, &service, &queries); err != nil {
			t.Fatal(err)
		}
		got = append(got, fmt.Sprintf("%s %s %d %q %s", identity, path, status, service, strings.ReplaceAll(queries, "\n", " | ")))
	}
	want := []string{
		`agent /v1/dashboards/shop-api 404 "" `,
		`everything /v1/dashboards/shop-api 404 "" `,
		`prober /v1/dashboards/shop-api 404 "" `,
		`viewer /v1/dashboards/shop-api 200 "" grafana grafana GET /api/dashboards/uid/shop-api | grafana grafana GET /api/datasources/uid/prom-1`,
		`viewer /v1/dashboards/shop api 400 "" `,
		`viewer /v1/dashboards/shop-api 404 "" `,
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("audit log:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
