package query

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/audit"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/config"
	"github.com/contember/sonda/internal/connector/grafana"
	"github.com/contember/sonda/internal/connector/upstream"
	"github.com/contember/sonda/internal/identities"
)

// fakeGrafana serves one dashboard, its library panels and datasources, and records every path.
type fakeGrafana struct {
	mu        sync.Mutex
	paths     []string
	dashboard string
	// datasources maps a UID to its JSON; a UID not in it answers 403, as for a Viewer.
	datasources map[string]string
	libraries   map[string]string
}

func (f *fakeGrafana) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path, ok := strings.CutPrefix(r.URL.Path, "/grafana")
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	r.URL.Path = path
	f.mu.Lock()
	f.paths = append(f.paths, path)
	f.mu.Unlock()
	switch {
	case r.URL.Path == "/api/dashboards/uid/shop-api":
		_, _ = io.WriteString(w, f.dashboard)
	case strings.HasPrefix(r.URL.Path, "/api/datasources/uid/"):
		body, ok := f.datasources[strings.TrimPrefix(r.URL.Path, "/api/datasources/uid/")]
		if !ok {
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"message":"Permissions needed: datasources:read"}`)
			return
		}
		_, _ = io.WriteString(w, body)
	case strings.HasPrefix(r.URL.Path, "/api/library-elements/"):
		body, ok := f.libraries[strings.TrimPrefix(r.URL.Path, "/api/library-elements/")]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = io.WriteString(w, body)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *fakeGrafana) requested() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.paths)
}

const shopDashboard = `{"meta":{"folderTitle":"Shop"},"dashboard":{
"uid":"shop-api","title":"Shop API","version":3,"tags":["shop"],
"templating":{"list":[
  {"name":"ds","type":"datasource","query":"prometheus","current":{"value":"prom-1"}},
  {"name":"job","type":"query","datasource":{"type":"prometheus","uid":"${ds}"},"query":"label_values(up, job)","current":{"value":"shop-api-7f9c"}},
  {"name":"token","type":"constant","query":"token=abc123","current":{"value":"token=abc123"}},
  {"name":"api_key","type":"custom","query":"abc,def","current":{"value":"abc"}}
]},
"panels":[
  {"id":1,"type":"stat","title":"Up","datasource":{"type":"prometheus","uid":"prom-1"},
   "targets":[{"refId":"A","expr":"up{job=\"$job\"}","datasource":{"type":"prometheus","uid":"prom-1"}}]},
  {"id":2,"type":"row","title":"Database","collapsed":false,"panels":[]},
  {"id":3,"type":"table","title":"Slow","description":"See password=hunter2","datasource":{"type":"postgres","uid":"pg-1"},
   "targets":[{"refId":"A","rawSql":"SELECT * FROM users WHERE password = 'x'"},
              {"refId":"B","datasource":{"type":"datasource","uid":"-- Mixed --"},"scenarioId":"csv","url":"https://u:secret@example.com/x"}]},
  {"id":4,"type":"row","title":"Library","collapsed":true,"panels":[
    {"id":5,"libraryPanel":{"uid":"lib-1","name":"Shared"}},
    {"id":6,"title":"Gone","libraryPanel":{"uid":"lib-gone","name":"Deleted"}},
    {"id":7,"libraryPanel":{"uid":"lib-1","name":"Shared"}}
  ]},
  {"id":8,"type":"logs","title":"Logs","datasource":{"type":"loki","uid":"${loki}"},
   "targets":[{"refId":"A","expr":"{app=\"shop\"}","datasource":"${loki}"}]}
]}}`

func newDashboardService(t *testing.T, fake *fakeGrafana, extraSources string) *Service {
	t.Helper()
	server := httptest.NewServer(fake)
	t.Cleanup(server.Close)
	cfg, err := config.Parse([]byte(fmt.Sprintf(`
sources:
  grafana: { type: grafana, url: %q, auth: { type: bearer, token: g } }
  loki: { type: loki, url: "http://loki:3100" }
%s
projects:
  shop:
    services:
      shop-api:
        environments:
          production:
            logs: { source: loki, selector: '{app="shop"}' }
`, strings.Replace(server.URL, "http://", "http://reader:pw@", 1)+"/grafana/", extraSources)), func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	connectors := Connectors{Grafana: map[string]*grafana.Client{}}
	for name, src := range cfg.Sources {
		if src.Type == config.SourceGrafana {
			connectors.Grafana[name] = grafana.New(src, upstream.HTTPClient(src, nil))
		}
	}
	s, err := New(cfg, authz.New(cfg, nil), connectors, nil)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func dashboardIdentity(grants ...identities.Grant) *authz.Identity {
	return &authz.Identity{Name: "agent", Grants: grants, Limits: config.Limits{MaxResponseBytes: 1 << 20}}
}

var dashboardsGrant = identities.Grant{Capability: api.CapabilityDashboards}

func TestDashboardStructureAndQueries(t *testing.T) {
	fake := &fakeGrafana{
		dashboard:   shopDashboard,
		datasources: map[string]string{"prom-1": `{"uid":"prom-1","name":"Prometheus","type":"prometheus"}`},
		libraries: map[string]string{"lib-1": `{"result":{"uid":"lib-1","name":"Shared","model":{"type":"timeseries","title":"Shared latency","description":"p99",
			"datasource":{"type":"prometheus","uid":"prom-1"},"targets":[{"refId":"A","expr":"histogram_quantile(0.99, rate(x[5m]))"}]}}}`},
	}
	s := newDashboardService(t, fake, "")
	ctx, record := audit.WithRecord(context.Background())
	resp, err := s.Dashboard(ctx, dashboardIdentity(dashboardsGrant), "shop-api", "")
	if err != nil {
		t.Fatal(err)
	}
	d := resp.Data
	if d.UID != "shop-api" || d.Title != "Shop API" || d.Folder != "Shop" || d.Version != 3 || d.Link != fakeURL(s)+"/d/shop-api" {
		t.Errorf("dashboard = %+v", d)
	}
	if resp.Meta.Truncated || len(resp.Meta.Sources) != 1 || resp.Meta.Sources[0].URL != d.Link || !slices.Contains(resp.Meta.Untrusted, "data.panels[].targets[].query") {
		t.Errorf("meta = %+v", resp.Meta)
	}

	// The value of a query variable comes from the datasource and is left out; a constant's
	// value is redacted.
	wantVariables := []api.DashboardVariable{
		{Name: "ds", Type: "datasource", Query: "prometheus", Current: []string{"prom-1"}},
		{Name: "job", Type: "query", Datasource: &api.DashboardDatasource{Type: "prometheus", Variable: "${ds}"}, Query: "label_values(up, job)"},
		{Name: "token", Type: "constant", Query: "[REDACTED]", Current: []string{"[REDACTED]"}},
		{Name: "api_key", Type: "custom", Query: "[REDACTED]", Current: []string{"[REDACTED]"}},
	}
	if !reflect.DeepEqual(d.Variables, wantVariables) {
		t.Errorf("variables = %+v\nwant %+v", d.Variables, wantVariables)
	}

	type row struct{ row, title, typ string }
	var got []row
	for _, p := range d.Panels {
		got = append(got, row{p.Row, p.Title, p.Type})
	}
	// Rows are flattened in order: an expanded row is followed by its panels, a collapsed one
	// holds them. Panels after a collapsed row belong to it until the next row.
	want := []row{
		{"", "Up", "stat"},
		{"Database", "Slow", "table"},
		{"Library", "Shared latency", "timeseries"},
		{"Library", "Gone", ""},
		{"Library", "Shared latency", "timeseries"},
		{"Library", "Logs", "logs"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("panels = %+v\nwant %+v", got, want)
	}

	up := d.Panels[0]
	prom := &api.DashboardDatasource{Type: "prometheus", UID: "prom-1", Name: "Prometheus"}
	if !reflect.DeepEqual(up.Datasource, prom) || !reflect.DeepEqual(up.Targets, []api.DashboardTarget{{RefID: "A", Datasource: prom, Field: "expr", Query: `up{job="$job"}`}}) {
		t.Errorf("Up = %+v", up)
	}
	// A Viewer gets 403 for the postgres datasource: type and UID only, no error. Query text is
	// not redacted, descriptions and raw targets are.
	slow := d.Panels[1]
	if !reflect.DeepEqual(slow.Datasource, &api.DashboardDatasource{Type: "postgres", UID: "pg-1"}) || slow.Description != "See password=[REDACTED]" {
		t.Errorf("Slow = %+v", slow)
	}
	if slow.Targets[0].Field != "rawSql" || slow.Targets[0].Query != "SELECT * FROM users WHERE password = 'x'" {
		t.Errorf("SQL target = %+v", slow.Targets[0])
	}
	if other := slow.Targets[1]; other.Query != "" || !reflect.DeepEqual(other.Fields, []string{"scenarioId", "url"}) ||
		!reflect.DeepEqual(other.Datasource, &api.DashboardDatasource{Type: "datasource", UID: "-- Mixed --"}) {
		t.Errorf("target without a query field = %+v", other)
	}
	if lib := d.Panels[2]; lib.ID != 5 || !reflect.DeepEqual(lib.LibraryPanel, &api.LibraryPanel{UID: "lib-1", Name: "Shared"}) ||
		lib.Description != "p99" || lib.Targets[0].Query != "histogram_quantile(0.99, rate(x[5m]))" {
		t.Errorf("library panel = %+v", lib)
	}
	if gone := d.Panels[3]; gone.ID != 6 || !reflect.DeepEqual(gone.LibraryPanel, &api.LibraryPanel{UID: "lib-gone", Name: "Deleted", Unresolved: true}) || len(gone.Targets) != 0 {
		t.Errorf("unresolved library panel = %+v", gone)
	}
	logs := d.Panels[5]
	if !reflect.DeepEqual(logs.Datasource, &api.DashboardDatasource{Type: "loki", Variable: "${loki}"}) ||
		!reflect.DeepEqual(logs.Targets[0].Datasource, &api.DashboardDatasource{Variable: "${loki}"}) {
		t.Errorf("Logs = %+v", logs)
	}

	// Each library panel and datasource UID is read once; variables and built-in datasources are
	// not looked up, and nothing that returns data is called.
	wantPaths := []string{
		"/api/dashboards/uid/shop-api",
		"/api/library-elements/lib-1",
		"/api/library-elements/lib-gone",
		"/api/datasources/uid/prom-1",
		"/api/datasources/uid/pg-1",
	}
	if paths := fake.requested(); !reflect.DeepEqual(paths, wantPaths) {
		t.Errorf("upstream paths = %v\nwant %v", paths, wantPaths)
	}
	_, _, queries := record.Snapshot()
	var wantAudit []string
	for _, p := range wantPaths {
		wantAudit = append(wantAudit, "grafana grafana GET "+p)
	}
	if !reflect.DeepEqual(queries, wantAudit) {
		t.Errorf("audit = %v", queries)
	}
}

// fakeURL is the source URL without its credentials and trailing slash.
func fakeURL(s *Service) string {
	return strings.Replace(strings.TrimSuffix(s.cfg.Sources["grafana"].URL, "/"), "reader:pw@", "", 1)
}

func TestDashboardNeedsItsOwnGrant(t *testing.T) {
	fake := &fakeGrafana{dashboard: shopDashboard}
	s := newDashboardService(t, fake, "")
	for name, identity := range map[string]*authz.Identity{
		"wildcard":  dashboardIdentity(identities.Grant{Project: identities.Wildcard, Environment: identities.Wildcard, Capability: identities.AnyCapability}),
		"handshake": dashboardIdentity(identities.Grant{Capability: api.CapabilityHandshake}),
		"project":   dashboardIdentity(identities.Grant{Project: "shop", Environment: "production", Capability: api.CapabilityLogs}),
		"none":      dashboardIdentity(),
	} {
		_, err := s.Dashboard(context.Background(), identity, "shop-api", "")
		if e, ok := apierr.As(err); !ok || e.Code != api.CodeNotFound || e.Message != "not found" {
			t.Errorf("%s: %v", name, err)
		}
	}
	if paths := fake.requested(); len(paths) != 0 {
		t.Errorf("upstream called without the grant: %v", paths)
	}
}

func TestDashboardSourceSelection(t *testing.T) {
	fake := &fakeGrafana{dashboard: shopDashboard}
	identity := dashboardIdentity(dashboardsGrant)
	one := newDashboardService(t, fake, "")
	if _, err := one.Dashboard(context.Background(), identity, "shop-api", ""); err != nil {
		t.Errorf("the only grafana source by default: %v", err)
	}
	if _, err := one.Dashboard(context.Background(), identity, "shop-api", "loki"); !isCode(err, api.CodeNotFound) {
		t.Errorf("a source of another type: %v", err)
	}

	two := newDashboardService(t, fake, `  grafana-ops: { type: grafana, url: "http://grafana-ops:3000" }`)
	_, err := two.Dashboard(context.Background(), identity, "shop-api", "")
	if !isCode(err, api.CodeInvalidRequest) || !strings.Contains(err.Error(), "grafana, grafana-ops") {
		t.Errorf("two sources without a name: %v", err)
	}
	if _, err := two.Dashboard(context.Background(), identity, "shop-api", "grafana"); err != nil {
		t.Errorf("a named source: %v", err)
	}
	if _, err := two.Dashboard(context.Background(), identity, "shop-api", "nope"); !isCode(err, api.CodeNotFound) {
		t.Errorf("an unknown source: %v", err)
	}

	cfg, err := config.Parse([]byte(`
sources:
  loki: { type: loki, url: "http://loki:3100" }
projects:
  shop:
    services:
      shop-api:
        environments:
          production:
            logs: { source: loki, selector: '{app="shop"}' }
`), func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	none, err := New(cfg, authz.New(cfg, nil), Connectors{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := none.Dashboard(context.Background(), identity, "shop-api", ""); !isCode(err, api.CodeNotFound) {
		t.Errorf("no grafana source: %v", err)
	}
}

func TestDashboardRejectsInvalidUIDs(t *testing.T) {
	fake := &fakeGrafana{dashboard: shopDashboard}
	s := newDashboardService(t, fake, "")
	for _, uid := range []string{"", "../ds/query", "shop api", "a/b", "x?y", strings.Repeat("a", 41), "ünicode"} {
		if _, err := s.Dashboard(context.Background(), dashboardIdentity(dashboardsGrant), uid, ""); !isCode(err, api.CodeInvalidRequest) {
			t.Errorf("uid %q: %v", uid, err)
		}
	}
	if _, err := s.Dashboard(context.Background(), dashboardIdentity(dashboardsGrant), strings.Repeat("a", 40), ""); !isCode(err, api.CodeNotFound) {
		t.Errorf("a 40-character UID is valid: %v", err)
	}
	if paths := fake.requested(); !reflect.DeepEqual(paths, []string{"/api/dashboards/uid/" + strings.Repeat("a", 40)}) {
		t.Errorf("upstream paths = %v", paths)
	}
}

func TestDashboardTruncatesPanelsToTheResponseLimit(t *testing.T) {
	var panels []string
	for i := range 200 {
		panels = append(panels, fmt.Sprintf(`{"id":%d,"type":"stat","title":"Panel %d","targets":[{"refId":"A","expr":"sum(rate(http_requests_total{code=\"%d\"}[5m]))"}]}`, i, i, i))
	}
	fake := &fakeGrafana{dashboard: `{"dashboard":{"uid":"shop-api","title":"Big","panels":[` + strings.Join(panels, ",") + `]}}`}
	s := newDashboardService(t, fake, "")
	identity := dashboardIdentity(dashboardsGrant)
	identity.Limits.MaxResponseBytes = 8000
	resp, err := s.Dashboard(context.Background(), identity, "shop-api", "")
	if err != nil {
		t.Fatal(err)
	}
	if !resp.Meta.Truncated || len(resp.Data.Panels) == 0 || len(resp.Data.Panels) >= 200 || resp.Data.Panels[0].ID != 0 {
		t.Errorf("truncated = %v, %d panels", resp.Meta.Truncated, len(resp.Data.Panels))
	}
	if size := encodedSize(resp.Data); size > 6000 {
		t.Errorf("data has %d bytes, budget 6000", size)
	}
}

// A target without a query field can hold data itself: only its field names and queryType
// are returned, never a value.
func TestDashboardReportsOnlyFieldNamesOfUnknownTargets(t *testing.T) {
	fake := &fakeGrafana{dashboard: `{"dashboard":{"uid":"shop-api","panels":[{"id":1,"type":"table","targets":[
		{"refId":"A","scenarioId":"csv_content","csvContent":"email,card\nalice@example.com,4111111111111111","key":"Q-1"},
		{"refId":"B","datasource":{"type":"datasource","uid":"grafana"},"queryType":"snapshot",
		 "snapshot":[{"schema":{"fields":[{"name":"customer"}]},"data":{"values":[["bob@example.com"]]}}]}]}]}}`}
	s := newDashboardService(t, fake, "")
	resp, err := s.Dashboard(context.Background(), dashboardIdentity(dashboardsGrant), "shop-api", "")
	if err != nil {
		t.Fatal(err)
	}
	want := []api.DashboardTarget{
		{RefID: "A", Fields: []string{"csvContent", "scenarioId"}},
		{RefID: "B", Datasource: &api.DashboardDatasource{Type: "datasource", UID: "grafana"}, Fields: []string{"queryType", "snapshot"}, QueryType: "snapshot"},
	}
	if got := resp.Data.Panels[0].Targets; !reflect.DeepEqual(got, want) {
		t.Errorf("targets = %+v\nwant %+v", got, want)
	}
	body := encodedJSON(t, resp)
	for _, value := range []string{"alice@example.com", "4111111111111111", "bob@example.com", "csv_content", "customer"} {
		if strings.Contains(body, value) {
			t.Errorf("response holds %q:\n%s", value, body)
		}
	}
}

func encodedJSON(t *testing.T, v any) string {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// Only the first maxDatasourceLookups distinct UIDs are looked up, in dashboard order.
func TestDashboardCapsDatasourceLookups(t *testing.T) {
	var panels []string
	for i := range maxDatasourceLookups + 5 {
		ds := fmt.Sprintf(`{"type":"prometheus","uid":"prom-%d"}`, i)
		panels = append(panels, fmt.Sprintf(`{"id":%d,"type":"stat","datasource":%s,"targets":[{"refId":"A","expr":"up","datasource":%s}]}`, i, ds, ds))
	}
	fake := &fakeGrafana{dashboard: `{"dashboard":{"uid":"shop-api","panels":[` + strings.Join(panels, ",") + `]}}`}
	s := newDashboardService(t, fake, "")
	if _, err := s.Dashboard(context.Background(), dashboardIdentity(dashboardsGrant), "shop-api", ""); err != nil {
		t.Fatal(err)
	}
	var lookups []string
	for _, p := range fake.requested() {
		if uid, ok := strings.CutPrefix(p, "/api/datasources/uid/"); ok {
			lookups = append(lookups, uid)
		}
	}
	if len(lookups) != maxDatasourceLookups || lookups[0] != "prom-0" || lookups[maxDatasourceLookups-1] != fmt.Sprintf("prom-%d", maxDatasourceLookups-1) {
		t.Errorf("lookups = %v", lookups)
	}
}

// A library panel UID that Grafana could not have written is neither looked up nor echoed.
func TestDashboardHidesInvalidLibraryUIDs(t *testing.T) {
	fake := &fakeGrafana{dashboard: `{"dashboard":{"uid":"shop-api","panels":[{"id":1,"title":"Odd","libraryPanel":{"uid":"../ds/query?x=<b>","name":"Odd"}}]}}`}
	s := newDashboardService(t, fake, "")
	resp, err := s.Dashboard(context.Background(), dashboardIdentity(dashboardsGrant), "shop-api", "")
	if err != nil {
		t.Fatal(err)
	}
	if lib := resp.Data.Panels[0].LibraryPanel; !reflect.DeepEqual(lib, &api.LibraryPanel{Name: "Odd", Unresolved: true}) {
		t.Errorf("library panel = %+v", lib)
	}
	if paths := fake.requested(); !reflect.DeepEqual(paths, []string{"/api/dashboards/uid/shop-api"}) {
		t.Errorf("upstream paths = %v", paths)
	}
}

// A cancelled request ends with context.Canceled after the lookup in flight; the remaining UIDs
// are neither requested nor audited. The HTTP client alone already ends it, so the loop's own
// ctx check is not observable here.
func TestDashboardStopsLookupsWhenCancelled(t *testing.T) {
	recorded, record := audit.WithRecord(context.Background())
	ctx, cancel := context.WithCancel(recorded)
	defer cancel()
	var lookups int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/grafana/api/dashboards/uid/shop-api" {
			_, _ = io.WriteString(w, `{"dashboard":{"uid":"shop-api","panels":[
				{"id":1,"datasource":{"type":"prometheus","uid":"prom-1"}},
				{"id":2,"datasource":{"type":"prometheus","uid":"prom-2"}}]}}`)
			return
		}
		lookups++
		cancel()
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(server.Close)
	s := newDashboardService(t, &fakeGrafana{}, "")
	src := s.cfg.Sources["grafana"]
	src.URL = server.URL + "/grafana"
	s.connectors.Grafana["grafana"] = grafana.New(src, upstream.HTTPClient(src, nil))
	if _, err := s.Dashboard(ctx, dashboardIdentity(dashboardsGrant), "shop-api", ""); !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want context.Canceled", err)
	}
	if lookups != 1 {
		t.Errorf("%d lookups after cancelling, want 1", lookups)
	}
	_, _, queries := record.Snapshot()
	var audited int
	for _, q := range queries {
		if strings.Contains(q, "/api/datasources/uid/") {
			audited++
		}
	}
	if audited != 1 {
		t.Errorf("audited lookups = %d (%v), want 1", audited, queries)
	}
}

func TestDashboardFailsOnOtherLookupErrors(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/grafana/api/dashboards/uid/shop-api" {
			_, _ = io.WriteString(w, `{"dashboard":{"uid":"shop-api","panels":[{"id":1,"datasource":{"type":"prometheus","uid":"prom-1"}}]}}`)
			return
		}
		w.WriteHeader(http.StatusBadGateway)
	}))
	t.Cleanup(server.Close)
	s := newDashboardService(t, &fakeGrafana{}, "")
	src := s.cfg.Sources["grafana"]
	src.URL = server.URL + "/grafana"
	s.connectors.Grafana["grafana"] = grafana.New(src, upstream.HTTPClient(src, nil))
	if _, err := s.Dashboard(context.Background(), dashboardIdentity(dashboardsGrant), "shop-api", ""); !isCode(err, api.CodeUpstreamError) {
		t.Errorf("datasource lookup answering 502: %v", err)
	}
}
