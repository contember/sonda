package query

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/config"
	"github.com/contember/sonda/internal/connector/aws"
	"github.com/contember/sonda/internal/identities"
	"github.com/contember/sonda/internal/store"
)

// fakeLogsAPI answers GetLogGroupFields with the fields of a web firewall log group and
// records every operation.
type fakeLogsAPI struct {
	mu         sync.Mutex
	operations []string
}

func (f *fakeLogsAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	_, _ = io.ReadAll(r.Body)
	operation := r.Header.Get("X-Amz-Target")
	f.mu.Lock()
	f.operations = append(f.operations, operation)
	f.mu.Unlock()
	if operation != "Logs_20140328.GetLogGroupFields" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	_, _ = io.WriteString(w, `{"logGroupFields":[`+
		`{"name":"@timestamp","percent":100},{"name":"@message","percent":100},{"name":"@logStream","percent":100},`+
		`{"name":"action","percent":100},{"name":"httpRequest.clientIp","percent":100},{"name":"httpRequest.country","percent":100},`+
		`{"name":"labels.0.name","percent":40},{"name":"httpRequest.headers.0.value","percent":100}]}`)
}

func TestAggregateOnlyCloudWatchLogs(t *testing.T) {
	fake := &fakeLogsAPI{}
	server := httptest.NewServer(fake)
	t.Cleanup(server.Close)
	cfg, err := config.Parse([]byte(`
sources:
  aws: { type: aws, region: eu-west-1 }
projects:
  edge:
    services:
      firewall:
        environments:
          production:
            logs: { source: aws, log_groups: [aws-waf-logs-example], aggregate_fields: [action, httpRequest.country, labels.*.name] }
`), func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	sdk := sdkaws.Config{
		Region:           "eu-west-1",
		Credentials:      credentials.NewStaticCredentialsProvider("AKIDTEST", "secret", ""),
		BaseEndpoint:     sdkaws.String(server.URL),
		RetryMaxAttempts: 1,
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "sonda.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	s, err := New(cfg, authz.New(cfg, nil), Connectors{AWS: map[string]*aws.Client{"aws": aws.New(cfg.Sources["aws"], sdk)}}, st)
	if err != nil {
		t.Fatal(err)
	}
	identity := &authz.Identity{Name: "agent", Limits: cfg.Limits, Grants: []identities.Grant{{Project: "edge", Environment: "production", Capability: api.CapabilityLogs}}}
	from, to := time.Date(2026, 12, 5, 20, 0, 0, 0, time.UTC), time.Date(2026, 12, 5, 21, 0, 0, 0, time.UTC)
	window := api.Window{Environment: "production", From: &from, To: &to}
	ctx := context.Background()

	fields, err := s.LogFields(ctx, identity, "firewall", window)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range fields.Data.Fields {
		names = append(names, f.Name)
	}
	if want := []string{"@timestamp", "action", "httpRequest.country", "labels.0.name"}; !slices.Equal(names, want) {
		t.Errorf("fields = %q, want %q", names, want)
	}

	fake.operations = nil
	_, err = s.SearchLogs(ctx, identity, "firewall", api.LogSearchRequest{Window: window, Contains: []string{"192.0.2.1"}})
	if e, ok := apierr.As(err); !ok || e.Code != api.CodeInvalidRequest || !strings.Contains(e.Message, "aggregate-only") {
		t.Errorf("search: error = %v", err)
	}
	_, err = s.QueryLogs(ctx, identity, "firewall", api.LogQueryRequest{Window: window, Query: "fields @timestamp, @message | limit 10"})
	if e, ok := apierr.As(err); !ok || e.Code != api.CodeInvalidQuery || !strings.Contains(e.Message, "aggregate-only") {
		t.Errorf("raw query: error = %v", err)
	}
	if len(fake.operations) != 0 {
		t.Errorf("refused requests called AWS: %v", fake.operations)
	}

	detail, err := s.DescribeService(identity, "firewall")
	if err != nil {
		t.Fatal(err)
	}
	if got := detail.Data.Environments[0].Backends[api.CapabilityLogs].AggregateFields; !slices.Equal(got, []string{"action", "httpRequest.country", "labels.*.name"}) {
		t.Errorf("describe aggregate fields = %q", got)
	}
}
