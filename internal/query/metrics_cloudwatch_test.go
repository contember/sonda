package query

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/smithy-go/encoding/cbor"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/config"
	"github.com/contember/sonda/internal/connector/aws"
	"github.com/contember/sonda/internal/identities"
	"github.com/contember/sonda/internal/store"
)

// fakeAWS answers DescribeDBInstances (awsQuery) and GetResourceMetrics (rpc-v2-cbor), and
// records every operation.
type fakeAWS struct {
	mu         sync.Mutex
	operations []string
}

func (f *fakeAWS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	operation := r.Header.Get("X-Amz-Target")
	if operation == "" {
		form, _ := url.ParseQuery(string(body))
		operation = form.Get("Action")
	}
	if operation == "" {
		operation = r.URL.Path
	}
	f.mu.Lock()
	f.operations = append(f.operations, operation)
	f.mu.Unlock()
	switch {
	case operation == "DescribeDBInstances":
		w.Header().Set("Content-Type", "text/xml")
		_, _ = io.WriteString(w, `<DescribeDBInstancesResponse xmlns="http://rds.amazonaws.com/doc/2014-10-31/"><DescribeDBInstancesResult><DBInstances><DBInstance>`+
			`<DBInstanceIdentifier>db-1</DBInstanceIdentifier><DbiResourceId>db-RES1</DbiResourceId><PerformanceInsightsEnabled>true</PerformanceInsightsEnabled>`+
			`</DBInstance></DBInstances></DescribeDBInstancesResult></DescribeDBInstancesResponse>`)
	case operation == "/service/PerformanceInsightsv20180227/operation/GetResourceMetrics":
		w.Header().Set("Smithy-Protocol", "rpc-v2-cbor")
		w.Header().Set("Content-Type", "application/cbor")
		at := float64(time.Date(2026, 12, 5, 20, 0, 0, 0, time.UTC).Unix())
		_, _ = w.Write(cbor.Encode(cbor.Map{"MetricList": cbor.List{cbor.Map{
			"Key":        cbor.Map{"Metric": cbor.String("db.load.avg")},
			"DataPoints": cbor.List{cbor.Map{"Timestamp": &cbor.Tag{ID: 1, Value: cbor.Float64(at)}, "Value": cbor.Float64(1.5)}},
		}}}))
	default:
		w.WriteHeader(http.StatusBadRequest)
	}
}

func TestPerformanceInsightsQueryRouting(t *testing.T) {
	fake := &fakeAWS{}
	server := httptest.NewServer(fake)
	t.Cleanup(server.Close)
	cfg, err := config.Parse([]byte(`
sources:
  aws: { type: aws, region: eu-west-1 }
projects:
  db:
    services:
      db:
        environments:
          production:
            metrics: { source: aws, namespace: AWS/RDS, dimensions: { DBInstanceIdentifier: db-1 } }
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
	identity := &authz.Identity{Name: "agent", Limits: cfg.Limits, Grants: []identities.Grant{{Project: "db", Environment: "production", Capability: api.CapabilityMetrics}}}
	from, to := time.Date(2026, 12, 5, 20, 0, 0, 0, time.UTC), time.Date(2026, 12, 5, 21, 0, 0, 0, time.UTC)
	window := api.Window{Environment: "production", From: &from, To: &to}

	resp, err := s.QueryMetrics(context.Background(), identity, "db", api.MetricQueryRequest{Window: window, Query: `{"metric":"db.load.avg"}`}, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Data.Series) != 1 || resp.Data.Series[0].Labels["DBInstanceIdentifier"] != "db-1" || len(resp.Meta.Sources) != 1 || resp.Meta.Sources[0].Kind != "performance-insights" {
		t.Errorf("response = %+v", resp)
	}
	if len(fake.operations) != 2 || fake.operations[0] != "DescribeDBInstances" || !strings.HasSuffix(fake.operations[1], "/GetResourceMetrics") {
		t.Errorf("operations = %v", fake.operations)
	}

	fake.operations = nil
	_, err = s.QueryMetrics(context.Background(), identity, "db", api.MetricQueryRequest{Window: window, Query: `{"metric":"DBLoad","stat":"Average"}`}, true)
	if err == nil || len(fake.operations) != 1 || !strings.Contains(fake.operations[0], "GetMetricData") {
		t.Errorf("CloudWatch metric: err = %v, operations = %v", err, fake.operations)
	}
}
