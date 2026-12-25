package query

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/config"
	"github.com/contember/sonda/internal/connector/aws"
	"github.com/contember/sonda/internal/identities"
	"github.com/contember/sonda/internal/store"
)

const (
	secretValue = "hunter2"
	// streamLines of about 1 kB do not fit into one response, so the query stores its result.
	streamLines = 80
)

// redactService builds a service whose logs and metrics come from fake upstreams that return
// secretValue in labels, fields and errors.
func redactService(t *testing.T) (*Service, *authz.Identity, *store.Store) {
	t.Helper()
	reply := func(w http.ResponseWriter, body string) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, body)
	}
	at := time.Now().Add(-time.Minute)
	stream := `{"app":"web","db_password":"` + secretValue + `","input_token":"12"}`
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query := r.FormValue("query")
		switch {
		case r.URL.Path == "/loki/api/v1/series":
			reply(w, `{"status":"success","data":[`+stream+`]}`)
		case r.URL.Path == "/loki/api/v1/detected_fields":
			reply(w, `{"fields":[{"label":"db_password","type":"string","cardinality":1}]}`)
		case r.URL.Path == "/loki/api/v1/query":
			reply(w, fmt.Sprintf(`{"data":{"resultType":"vector","result":[{"metric":{},"value":[%d,"%d"]}]}}`, at.Unix(), streamLines))
		case strings.Contains(query, "rejected"):
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `bad value db_password="`+secretValue+`"`)
		case strings.Contains(query, "count_over_time"), strings.HasPrefix(r.URL.Path, "/api/v1/"):
			reply(w, fmt.Sprintf(`{"status":"success","data":{"resultType":"matrix","result":[{"metric":%s,"values":[[%d,"1"]]}]}}`, stream, at.Unix()))
		default:
			values := make([][2]string, streamLines)
			for i := range values {
				values[i] = [2]string{fmt.Sprint(at.Add(time.Duration(i) * time.Millisecond).UnixNano()), fmt.Sprintf(`{"db_password":%q,"i":%d,"pad":%q}`, secretValue, i, strings.Repeat("x", 900))}
			}
			encoded, err := json.Marshal(values)
			if err != nil {
				t.Error(err)
			}
			reply(w, `{"data":{"resultType":"streams","result":[{"stream":`+stream+`,"values":`+string(encoded)+`}]}}`)
		}
	}))
	t.Cleanup(upstream.Close)

	field := func(name, value string) string { return fmt.Sprintf(`{"field":%q,"value":%q}`, name, value) }
	insights := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch r.Header.Get("X-Amz-Target") {
		case "Logs_20140328.StartQuery":
			id := "events"
			if strings.Contains(string(body), "count(db_password)") {
				id = "numeric"
			} else if strings.Contains(string(body), "first_token") {
				id = "measured"
			} else if strings.Contains(string(body), "latest(") {
				id = "lines"
			} else if strings.Contains(string(body), "stats") {
				id = "series"
			}
			reply(w, `{"queryId":"`+id+`"}`)
		case "Logs_20140328.GetQueryResults":
			var in struct{ QueryID string }
			_ = json.Unmarshal(body, &in)
			var rows string
			switch in.QueryID {
			case "events":
				rows = "[" + field("@timestamp", "2026-12-05 20:30:00.000") + "," + field("@message", "db_password="+secretValue) + "," + field("@logStream", "redis://:"+secretValue+"@cache") + "]"
			case "lines":
				rows = "[" + field("country", "CZ") + "," + field("latest(db_password)", secretValue+"&tail") + "]"
			case "numeric":
				rows = "[" + field("db_password", "482913") + "," + field("count(db_password)", "3") + "]"
			case "measured":
				rows = "[" + field("country", "CZ") + "," + field("avg(time_to_first_token)", "230.5") + "," + field("sum(usage.input.token)", "1200") + "]"
			case "series":
				rows = "[" + field("db_password", secretValue) + "," + field("country", "CZ") + "," + field("count(*)", "3") + "]"
			}
			reply(w, `{"status":"Complete","results":[`+rows+`],"statistics":{"recordsMatched":1}}`)
		case "Logs_20140328.ListLogGroupsForQuery":
			reply(w, `{"logGroupIdentifiers":["example"]}`)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	t.Cleanup(insights.Close)

	cfg, err := config.Parse([]byte(`
sources:
  loki: { type: loki, url: "`+upstream.URL+`" }
  prometheus: { type: prometheus, url: "`+upstream.URL+`" }
  aws: { type: aws, region: eu-west-1 }
projects:
  web:
    services:
      web:
        environments:
          production:
            logs: { source: loki, selector: '{app="web"}' }
            metrics: { source: prometheus, selector: '{app="web"}' }
      firewall:
        environments:
          production:
            logs: { source: aws, log_groups: [example] }
`), func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	connectors, err := NewConnectors(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	connectors.AWS = map[string]*aws.Client{"aws": aws.New(cfg.Sources["aws"], sdkaws.Config{
		Region:           "eu-west-1",
		Credentials:      credentials.NewStaticCredentialsProvider("AKIDTEST", "secret", ""),
		BaseEndpoint:     sdkaws.String(insights.URL),
		RetryMaxAttempts: 1,
	})}
	st, err := store.Open(filepath.Join(t.TempDir(), "sonda.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	s, err := New(cfg, authz.New(cfg, nil), connectors, st)
	if err != nil {
		t.Fatal(err)
	}
	identity := &authz.Identity{Name: "agent", Limits: cfg.Limits, Grants: []identities.Grant{
		{Project: "web", Environment: "production", Capability: api.CapabilityLogs},
		{Project: "web", Environment: "production", Capability: api.CapabilityMetrics},
	}}
	return s, identity, st
}

func encode(t *testing.T, v any) string {
	t.Helper()
	encoded, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

// redactedOnly checks that the encoded response shows that a value was there, but not the value.
func redactedOnly(t *testing.T, what, encoded string) {
	t.Helper()
	if strings.Contains(encoded, secretValue) || !strings.Contains(encoded, "[REDACTED]") {
		t.Errorf("%s = %.600s, want the value redacted", what, encoded)
	}
}

func TestLogLabelsAreRedacted(t *testing.T) {
	s, identity, st := redactService(t)
	ctx := context.Background()
	window := api.Window{Since: "1h"}
	stored := func(t *testing.T, id string) string {
		t.Helper()
		_, payload, err := st.LoadResult(ctx, identity.Name, id)
		if err != nil {
			t.Fatal(err)
		}
		return string(payload)
	}

	t.Run("Loki lines", func(t *testing.T) {
		resp, err := s.QueryLogs(ctx, identity, "web", api.LogQueryRequest{Window: window, Query: `{app="web"} | json`, Limit: streamLines})
		if err != nil {
			t.Fatal(err)
		}
		redactedOnly(t, "streams", encode(t, resp.Data.Streams))
		if got := resp.Data.Streams[0]; got["app"] != "web" || got["input_token"] != "12" {
			t.Errorf("stream = %v, want the other labels unchanged", got)
		}
		redactedOnly(t, "stored result", stored(t, resp.Meta.ResultID))
		page, err := s.Result(ctx, identity, resp.Meta.ResultID, nil, 0, 5)
		if err != nil {
			t.Fatal(err)
		}
		redactedOnly(t, "result page", encode(t, page.Data))
	})
	t.Run("Loki search", func(t *testing.T) {
		resp, err := s.SearchLogs(ctx, identity, "web", api.LogSearchRequest{Window: window, Pipeline: "| json"})
		if err != nil {
			t.Fatal(err)
		}
		redactedOnly(t, "groups", encode(t, resp.Data.Groups))
		redactedOnly(t, "stored result", stored(t, resp.Meta.ResultID))
	})
	t.Run("Loki series", func(t *testing.T) {
		resp, err := s.QueryLogs(ctx, identity, "web", api.LogQueryRequest{Window: window, Query: `sum by (app, db_password, input_token) (count_over_time({app="web"} | json [1m]))`})
		if err != nil {
			t.Fatal(err)
		}
		redactedOnly(t, "series", encode(t, resp.Data.Series))
		if got := resp.Data.Series[0].Labels; got["app"] != "web" || got["input_token"] != "12" {
			t.Errorf("labels = %v, want the other labels unchanged", got)
		}
	})
	t.Run("Loki label values", func(t *testing.T) {
		resp, err := s.LogFields(ctx, identity, "web", window)
		if err != nil {
			t.Fatal(err)
		}
		redactedOnly(t, "labels", encode(t, resp.Data.Labels))
	})
	for _, tt := range []struct{ name, query string }{
		{"CloudWatch events", "fields @timestamp, @message, @logStream"},
		{"CloudWatch stats without numbers", "stats latest(db_password) by country"},
		{"CloudWatch series", `parse @message "db_password=*" as db_password | stats count(*) by db_password, country`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			resp, err := s.QueryLogs(ctx, identity, "firewall", api.LogQueryRequest{Window: window, Query: tt.query})
			if err != nil {
				t.Fatal(err)
			}
			redactedOnly(t, "result", encode(t, []any{resp.Data.Streams, resp.Data.Lines, resp.Data.Series}))
		})
	}
	t.Run("CloudWatch values", func(t *testing.T) {
		query := func(text string) api.LogQueryResult {
			resp, err := s.QueryLogs(ctx, identity, "firewall", api.LogQueryRequest{Window: window, Query: text})
			if err != nil {
				t.Fatal(err)
			}
			return resp.Data
		}
		if got := query("stats latest(db_password) by country").Lines[0].Line; got != `country=CZ latest(db_password)="[REDACTED]"` {
			t.Errorf("line = %q, want the whole value redacted", got)
		}
		// A number under the name of a secret is a label, not the value of a series.
		series := query("stats count(db_password) by db_password").Series
		if len(series) != 1 || series[0].Labels["__name__"] != "count(db_password)" || series[0].Labels["db_password"] != "[REDACTED]" || *series[0].Summary.Max != 3 {
			t.Errorf("series = %s, want one with the group redacted", encode(t, series))
		}
		if got := query("stats avg(time_to_first_token), sum(usage.input.token) by country").Series; len(got) != 2 || *got[0].Summary.Max != 230.5 || *got[1].Summary.Max != 1200 {
			t.Errorf("series = %s, want the token metrics as values", encode(t, got))
		}
	})
	t.Run("CloudWatch search", func(t *testing.T) {
		resp, err := s.SearchLogs(ctx, identity, "firewall", api.LogSearchRequest{Window: window})
		if err != nil {
			t.Fatal(err)
		}
		redactedOnly(t, "stored result", stored(t, resp.Meta.ResultID))
	})
}

func TestMetricLabelsAreNotRedacted(t *testing.T) {
	s, identity, _ := redactService(t)
	resp, err := s.QueryMetrics(context.Background(), identity, "web", api.MetricQueryRequest{Window: api.Window{Since: "1h"}, Query: "up"}, true)
	if err != nil {
		t.Fatal(err)
	}
	if got := resp.Data.Series[0].Labels["db_password"]; got != secretValue {
		t.Errorf("metric label = %q, want it unchanged", got)
	}
}

func TestErrorTextsAreRedacted(t *testing.T) {
	s, identity, _ := redactService(t)
	_, err := s.QueryLogs(context.Background(), identity, "web", api.LogQueryRequest{Window: api.Window{Since: "1h"}, Query: `{app="web"} |= "rejected"`})
	if err == nil {
		t.Fatal("want an error")
	}
	redactedOnly(t, "part error", s.partError(err))
}
