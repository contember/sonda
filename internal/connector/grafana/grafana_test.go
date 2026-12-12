package grafana

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/config"
	"github.com/contember/sonda/internal/connector/upstream"
)

func testClient(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	src := &config.Source{Name: "grafana", Type: config.SourceGrafana, URL: server.URL + "/grafana/", Auth: config.Auth{Type: config.AuthBearer, Token: "secret"}}
	return New(src, upstream.HTTPClient(src, nil))
}

const storedDashboard = `{
"meta": {"folderTitle": "Shop", "url": "/d/shop-api/shop-api"},
"dashboard": {
  "uid": "shop-api", "title": "Shop API", "version": 7, "tags": ["shop"],
  "templating": {"list": [
    {"name": "ds", "type": "datasource", "query": "prometheus", "current": {"text": "Prom", "value": "prom-1"}},
    {"name": "job", "type": "query", "datasource": {"type": "prometheus", "uid": "${ds}"},
     "query": {"query": "label_values(up, job)", "refId": "PrometheusVariableQueryEditor-VariableQuery"},
     "definition": "label_values(up, job)", "current": {"text": ["a", "b"], "value": ["a", "b"]}},
    {"name": "env", "type": "custom", "query": "prod,stage", "current": {"value": {"unexpected": true}}}
  ]},
  "panels": [
    {"id": 1, "type": "stat", "title": "Up", "datasource": null,
     "targets": [{"refId": "A", "expr": "up{job=\"$job\"}", "datasource": {"type": "prometheus", "uid": "prom-1"}}]},
    {"id": 2, "type": "row", "title": "Errors", "collapsed": false, "panels": []},
    {"id": 3, "type": "timeseries", "title": "5xx", "description": "Rate of 5xx",
     "datasource": "Loki", "targets": [
       {"refId": "A", "query": "", "expr": "", "rawSql": "SELECT 1", "hide": true},
       {"refId": "B", "key": "Q-1", "editorMode": "builder", "scenarioId": "random_walk", "datasource": "${ds}"}
     ]},
    {"id": 4, "type": "row", "title": "Hidden", "collapsed": true, "panels": [
      {"id": 5, "type": "table", "title": "Slow", "libraryPanel": {"uid": "lib-1", "name": "Slow queries"}}
    ]}
  ]
}}`

func TestDashboardParsesTheStoredModel(t *testing.T) {
	var path, auth string
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		path, auth = r.URL.Path, r.Header.Get("Authorization")
		_, _ = io.WriteString(w, storedDashboard)
	})
	d, err := c.Dashboard(context.Background(), "shop-api")
	if err != nil {
		t.Fatal(err)
	}
	if path != "/grafana/api/dashboards/uid/shop-api" || auth != "Bearer secret" {
		t.Errorf("request %s, auth %q", path, auth)
	}
	if d.UID != "shop-api" || d.Title != "Shop API" || d.Folder != "Shop" || d.Version != 7 || !reflect.DeepEqual(d.Tags, []string{"shop"}) {
		t.Errorf("dashboard = %+v", d)
	}
	vars := d.Variables
	if len(vars) != 3 ||
		vars[0].QueryText() != "prometheus" || !reflect.DeepEqual([]string(vars[0].Current), []string{"prom-1"}) ||
		vars[1].QueryText() != "label_values(up, job)" || *vars[1].Datasource != (DatasourceRef{Type: "prometheus", UID: "${ds}"}) ||
		!reflect.DeepEqual([]string(vars[1].Current), []string{"a", "b"}) ||
		vars[2].QueryText() != "prod,stage" || vars[2].Current != nil {
		t.Errorf("variables = %+v", vars)
	}
	if len(d.Panels) != 4 {
		t.Fatalf("panels = %+v", d.Panels)
	}
	up := d.Panels[0]
	if up.Datasource != nil || len(up.Targets) != 1 || up.Targets[0].Field != "expr" || up.Targets[0].Query != `up{job="$job"}` ||
		*up.Targets[0].Datasource != (DatasourceRef{Type: "prometheus", UID: "prom-1"}) {
		t.Errorf("panel 1 = %+v", up)
	}
	errs := d.Panels[2]
	if *errs.Datasource != (DatasourceRef{Name: "Loki"}) || errs.Description != "Rate of 5xx" {
		t.Errorf("panel 3 = %+v", errs)
	}
	// Empty query fields are skipped; a target without any keeps its JSON minus the noise.
	if sql := errs.Targets[0]; sql.Field != "rawSql" || sql.Query != "SELECT 1" || !sql.Hide || sql.Raw != nil {
		t.Errorf("SQL target = %+v", sql)
	}
	if unknown := errs.Targets[1]; unknown.Field != "" || string(unknown.Raw) != `{"scenarioId":"random_walk"}` || *unknown.Datasource != (DatasourceRef{Name: "${ds}"}) {
		t.Errorf("unknown target = %+v, raw %s", unknown, unknown.Raw)
	}
	collapsed := d.Panels[3]
	if collapsed.Type != "row" || len(collapsed.Panels) != 1 || *collapsed.Panels[0].LibraryPanel != (LibraryRef{UID: "lib-1", Name: "Slow queries"}) {
		t.Errorf("collapsed row = %+v", collapsed)
	}
}

func TestDashboardOfTheOldSchemaHasRowPanels(t *testing.T) {
	c := testClient(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"dashboard":{"uid":"old","title":"Old","rows":[{"title":"Top","panels":[{"id":1,"type":"graph","title":"Load","targets":[{"refId":"A","target":"stats.load"}]}]}]}}`)
	})
	d, err := c.Dashboard(context.Background(), "old")
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Panels) != 1 || d.Panels[0].Type != "row" || d.Panels[0].Title != "Top" || d.Panels[0].Panels[0].Targets[0].Query != "stats.load" {
		t.Errorf("panels = %+v", d.Panels)
	}
}

func TestDashboardErrors(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
		code   api.ErrorCode
	}{
		{"missing", http.StatusNotFound, `{"message":"Dashboard not found"}`, api.CodeNotFound},
		{"no access", http.StatusForbidden, `{"message":"Access denied to this dashboard"}`, api.CodeUpstreamError},
		{"other dashboard", http.StatusOK, `{"dashboard":{"uid":"other"}}`, api.CodeUpstreamError},
		{"malformed datasource", http.StatusOK, `{"dashboard":{"uid":"shop-api","panels":[{"datasource":42}]}}`, api.CodeUpstreamError},
		{"malformed target", http.StatusOK, `{"dashboard":{"uid":"shop-api","panels":[{"targets":["up"]}]}}`, api.CodeUpstreamError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := testClient(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tt.status)
				_, _ = io.WriteString(w, tt.body)
			})
			_, err := c.Dashboard(context.Background(), "shop-api")
			if e, ok := apierr.As(err); !ok || e.Code != tt.code {
				t.Errorf("error = %v, want %s", err, tt.code)
			}
		})
	}
}

func TestLookupsDegradeOnlyOnForbiddenAndMissing(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusNotFound} {
		c := testClient(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
		})
		if _, err := c.Datasource(context.Background(), "prom-1"); !errors.Is(err, ErrNotReadable) {
			t.Errorf("datasource with %d: %v", status, err)
		}
		if _, _, err := c.LibraryPanel(context.Background(), "lib-1"); !errors.Is(err, ErrNotReadable) {
			t.Errorf("library panel with %d: %v", status, err)
		}
	}
	c := testClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	if _, err := c.Datasource(context.Background(), "prom-1"); errors.Is(err, ErrNotReadable) || err == nil {
		t.Errorf("datasource with 500: %v", err)
	}
}

func TestLookupsReadOnlyNameAndModel(t *testing.T) {
	var paths []string
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		switch {
		case strings.HasPrefix(r.URL.Path, "/grafana/api/datasources/uid/"):
			_, _ = io.WriteString(w, `{"uid":"prom-1","name":"Prometheus","type":"prometheus","url":"http://prom:9090","basicAuthUser":"reader"}`)
		default:
			_, _ = io.WriteString(w, `{"result":{"uid":"lib-1","name":"Slow queries","model":{"type":"table","title":"Slow","targets":[{"refId":"A","rawSql":"SELECT 2"}]}}}`)
		}
	})
	ds, err := c.Datasource(context.Background(), "prom-1")
	if err != nil || ds != (Datasource{UID: "prom-1", Name: "Prometheus", Type: "prometheus"}) {
		t.Errorf("datasource = %+v, %v", ds, err)
	}
	ref, model, err := c.LibraryPanel(context.Background(), "lib-1")
	if err != nil || ref.Name != "Slow queries" || model.Targets[0].Query != "SELECT 2" {
		t.Errorf("library panel = %+v %+v, %v", ref, model, err)
	}
	// A UID from the dashboard that is not a Grafana UID is never put into a path.
	if _, err := c.Datasource(context.Background(), "../ds/query"); !errors.Is(err, ErrNotReadable) {
		t.Errorf("invalid UID: %v", err)
	}
	want := []string{"/grafana/api/datasources/uid/prom-1", "/grafana/api/library-elements/lib-1"}
	if !reflect.DeepEqual(paths, want) {
		t.Errorf("paths = %v", paths)
	}
}
