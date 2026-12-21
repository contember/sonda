package main

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/contember/sonda/api"
)

func TestRenderDataSQL(t *testing.T) {
	resp := api.Response[api.DataSQLResult]{
		Data: api.DataSQLResult{
			Columns: []api.DataSQLColumn{{Name: "id"}, {Name: "note\tx"}, {Name: "empty"}},
			Rows: []json.RawMessage{
				json.RawMessage(`[1,"a\tb\nc\\d\u001b[2J",""]`),
				json.RawMessage(`[2,null,null]`),
			},
			ExecutionMs: 1.5,
		},
		Meta: api.Meta{Service: "db", Environment: "production"},
	}
	var out bytes.Buffer
	renderDataSQL(&out, resp)
	want := "# db/production: 2 rows in 1.5 ms\n" +
		"id\tnote\\tx\tempty\n" +
		"1\ta\\tb\\nc\\\\d\\x1b[2J\t\n" +
		"2\t\\N\t\\N\n"
	if out.String() != want {
		t.Errorf("got\n%q\nwant\n%q", out.String(), want)
	}
}
