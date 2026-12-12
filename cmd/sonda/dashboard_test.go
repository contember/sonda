package main

import (
	"slices"
	"strings"
	"testing"
)

const dashboardJSON = `{"data":{"uid":"shop-api","title":"Shop API","folder":"Shop","version":3,"link":"https://grafana.example.com/d/shop-api",
"variables":[{"name":"ds","type":"datasource","query":"prometheus","current":["prom-1"]},
{"name":"job","type":"query","datasource":{"type":"prometheus","variable":"${ds}"},"query":"label_values(up, job)"}],
"panels":[{"id":1,"title":"Up","type":"stat","datasource":{"type":"prometheus","uid":"prom-1","name":"Prometheus"},
"targets":[{"refId":"A","field":"expr","query":"up{job=\"$job\"}"},{"refId":"B","hide":true,"datasource":{"type":"postgres","uid":"pg-1"},"field":"rawSql","query":"SELECT 1"}]},
{"row":"Library","id":6,"title":"Gone","type":"","libraryPanel":{"uid":"lib-gone","unresolved":true},"targets":[]},
{"id":7,"title":"Snapshot","type":"table","targets":[{"refId":"A","fields":["queryType","snapshot"],"queryType":"snapshot"}]}]},
"meta":{"sources":[{"kind":"grafana","url":"https://grafana.example.com/d/shop-api"}],"truncated":true}}`

func TestRenderDashboard(t *testing.T) {
	want := []string{
		"# Shop API (shop-api) v3  folder Shop",
		"# grafana: https://grafana.example.com/d/shop-api",
		"# result truncated",
		"$ds (datasource): prometheus = prom-1",
		"$job (query) ${ds}: label_values(up, job)",
		"",
		"## Up [stat] Prometheus (prometheus)",
		`  A expr: up{job="$job"}`,
		"  B (hidden) postgres/pg-1 rawSql: SELECT 1",
		"",
		"## Library / Gone [] (library panel lib-gone not resolved: 403/404, invalid UID or the lookup cap)",
		"",
		"## Snapshot [table]",
		"  A queryType snapshot fields: queryType,snapshot",
	}
	got := renderBoth(t, dashboardJSON, renderDashboard)
	if !slices.Equal(got, want) {
		t.Errorf("output:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
