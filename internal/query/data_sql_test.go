package query

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/audit"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/config"
	"github.com/contember/sonda/internal/connector/aws"
	"github.com/contember/sonda/internal/identities"
	"github.com/contember/sonda/internal/issuer"
	"github.com/contember/sonda/internal/sqlrelay"
	"github.com/contember/sonda/internal/store"
)

const relayARN = "arn:aws:lambda:eu-west-1:123456789012:function:shop-sql-relay"

// fakeRelay stands for the Lambda function and STS: it verifies the request token as the relay
// does and answers with the response the test sets.
type fakeRelay struct {
	mu       sync.Mutex
	verifier *sqlrelay.Verifier
	calls    []sqlrelay.Request
	claims   []sqlrelay.Claims
	verify   []error
	answer   sqlrelay.Response
}

func (f *fakeRelay) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/" {
		// STS GetCallerIdentity, for the account of the function's ARN.
		_, _ = io.WriteString(w, `<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`)
		return
	}
	if r.URL.Path != "/2015-03-31/functions/"+relayARN+"/invocations" {
		http.Error(w, "unexpected path "+r.URL.Path, http.StatusNotFound)
		return
	}
	body, _ := io.ReadAll(r.Body)
	var req sqlrelay.Request
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	claims, err := f.verifier.Verify(r.Context(), relayARN, req)
	f.mu.Lock()
	f.calls, f.claims, f.verify = append(f.calls, req), append(f.claims, claims), append(f.verify, err)
	answer := f.answer
	f.mu.Unlock()
	if err != nil {
		answer = sqlrelay.Response{Error: &sqlrelay.Error{Code: sqlrelay.ErrUnauthorized, Message: err.Error()}}
	}
	_ = json.NewEncoder(w).Encode(answer)
}

func sqlService(t *testing.T) (*Service, *fakeRelay, *authz.Identity) {
	t.Helper()
	cfg, err := config.Parse([]byte(`
identity: { issuer: https://sonda.example.com }
sources:
  aws: { type: aws, region: eu-west-1 }
  blog: { type: contember, url: http://contember.invalid, auth: { type: bearer, token: x } }
projects:
  shop:
    services:
      shop-db:
        environments:
          production:
            data: { source: aws, sql_function: shop-sql-relay, database: shop }
      blog:
        environments:
          production:
            data: { source: blog, project: blog }
`), func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "sonda.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	// The issuer serves its JWKS; the fake relay verifies against it, as the Lambda does.
	jwks := http.NewServeMux()
	jwksServer := httptest.NewServer(jwks)
	t.Cleanup(jwksServer.Close)
	iss, err := issuer.Open(context.Background(), jwksServer.URL, st)
	if err != nil {
		t.Fatal(err)
	}
	if err := iss.Mount(jwks); err != nil {
		t.Fatal(err)
	}
	relay := &fakeRelay{verifier: sqlrelay.NewVerifier(jwksServer.URL, jwksServer.Client())}
	lambdaServer := httptest.NewServer(relay)
	t.Cleanup(lambdaServer.Close)
	sdk := sdkaws.Config{
		Region:           "eu-west-1",
		Credentials:      credentials.NewStaticCredentialsProvider("AKIDTEST", "secret", ""),
		BaseEndpoint:     sdkaws.String(lambdaServer.URL),
		RetryMaxAttempts: 1,
	}
	s, err := New(cfg, authz.New(cfg, nil), Connectors{AWS: map[string]*aws.Client{"aws": aws.New(cfg.Sources["aws"], sdk)}, Issuer: iss}, st)
	if err != nil {
		t.Fatal(err)
	}
	identity := &authz.Identity{Name: "agent-a", Limits: cfg.Limits, Grants: []identities.Grant{
		{Service: "shop-db", Environment: "production", Capability: api.CapabilityData},
		{Service: "blog", Environment: "production", Capability: api.CapabilityData},
	}}
	return s, relay, identity
}

func TestQuerySQL(t *testing.T) {
	s, relay, identity := sqlService(t)
	relay.answer = sqlrelay.Response{
		Columns:     []sqlrelay.Column{{Name: "id", Type: "int4"}, {Name: "note", Type: "text"}},
		Rows:        []json.RawMessage{json.RawMessage(`[1,"Authorization: Bearer abc.def.ghi"]`)},
		Truncated:   true,
		ExecutionMs: 1.25,
	}
	ctx, record := audit.WithRecord(context.Background())
	resp, err := s.QuerySQL(ctx, identity, "shop-db", api.DataSQLRequest{SQL: "SELECT id, note FROM orders ;", Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(relay.calls) != 1 || relay.verify[0] != nil {
		t.Fatalf("relay calls = %d, verify = %v", len(relay.calls), relay.verify)
	}
	call, claims := relay.calls[0], relay.claims[0]
	if call.Database != "shop" || call.SQL != "SELECT id, note FROM orders" || call.Limit != 1 || call.MaxBytes != identity.Limits.MaxResponseBytes {
		t.Errorf("request = %+v", call)
	}
	if claims.Identity != "agent-a" || claims.Service != "shop-db" || claims.Environment != "production" {
		t.Errorf("claims = %+v", claims)
	}
	if got := string(resp.Data.Rows[0]); strings.Contains(got, "abc.def.ghi") || !strings.Contains(got, "[REDACTED]") {
		t.Errorf("row is not redacted: %s", got)
	}
	if !resp.Data.Truncated || !resp.Meta.Truncated || resp.Data.ExecutionMs != 1.25 || resp.Data.Columns[0] != (api.DataSQLColumn{Name: "id", Type: "int4"}) {
		t.Errorf("result = %+v, meta = %+v", resp.Data, resp.Meta)
	}
	service, env, queries := record.Snapshot()
	want := "sql shop-sql-relay/shop id=" + claims.ID + " limit=1 outcome=ok rows=1 truncated=true SELECT id, note FROM orders"
	if service != "shop-db" || env != "production" || len(queries) != 1 || queries[0] != want {
		t.Errorf("audit = %s %s %q, want %q", service, env, queries, want)
	}
}

func TestQuerySQLRefusesBeforeTheRelay(t *testing.T) {
	s, relay, identity := sqlService(t)
	cases := map[string]struct {
		service string
		req     api.DataSQLRequest
		code    api.ErrorCode
	}{
		"a write":             {"shop-db", api.DataSQLRequest{SQL: "DELETE FROM orders"}, api.CodeInvalidQuery},
		"EXPLAIN of a write":  {"shop-db", api.DataSQLRequest{SQL: "EXPLAIN ANALYZE CREATE TABLE x AS SELECT 1"}, api.CodeInvalidQuery},
		"too many rows":       {"shop-db", api.DataSQLRequest{SQL: "SELECT 1", Limit: 501}, api.CodeLimitExceeded},
		"a GraphQL binding":   {"blog", api.DataSQLRequest{SQL: "SELECT 1"}, api.CodeInvalidRequest},
		"a service not given": {"orders", api.DataSQLRequest{SQL: "SELECT 1"}, api.CodeNotFound},
	}
	for name, c := range cases {
		_, err := s.QuerySQL(context.Background(), identity, c.service, c.req)
		if e, ok := apierr.As(err); !ok || e.Code != c.code {
			t.Errorf("%s: err = %v, want %s", name, err, c.code)
		}
	}
	if len(relay.calls) != 0 {
		t.Errorf("the relay was called %d times", len(relay.calls))
	}
	// A refused query of a granted service is in the audit too.
	ctx, record := audit.WithRecord(context.Background())
	_, _ = s.QuerySQL(ctx, identity, "shop-db", api.DataSQLRequest{SQL: "DELETE FROM orders"})
	if _, _, queries := record.Snapshot(); len(queries) != 1 || !strings.Contains(queries[0], "outcome=invalid_query rows=0 truncated=false DELETE FROM orders") {
		t.Errorf("audit of a refusal = %q", queries)
	}
}

func TestGraphQLRequestsOnSQLNameDataSQL(t *testing.T) {
	s, _, identity := sqlService(t)
	ctx := context.Background()
	_, queryErr := s.QueryData(ctx, identity, "shop-db", api.DataQueryRequest{Query: "{ listOrder { id } }"})
	_, schemaErr := s.DataSchema(ctx, identity, "shop-db", "production", nil)
	for name, err := range map[string]error{"query": queryErr, "schema": schemaErr} {
		e, ok := apierr.As(err)
		if !ok || e.Code != api.CodeInvalidRequest || !strings.Contains(e.Message, "use data sql") {
			t.Errorf("%s: err = %v, want an invalid request that names data sql", name, err)
			continue
		}
		if strings.Contains(e.Message, "aws") || strings.Contains(e.Message, "shop-sql-relay") {
			t.Errorf("%s: the message names the backend: %s", name, e.Message)
		}
	}
	ungranted := &authz.Identity{Name: "agent-b", Limits: identity.Limits}
	_, err := s.QueryData(ctx, ungranted, "shop-db", api.DataQueryRequest{Query: "{ listOrder { id } }"})
	if e, ok := apierr.As(err); !ok || e.Code != api.CodeNotFound {
		t.Errorf("without a grant: err = %v, want not_found", err)
	}
}

func TestQuerySQLMapsRelayErrors(t *testing.T) {
	s, relay, identity := sqlService(t)
	for code, want := range map[sqlrelay.ErrorCode]api.ErrorCode{
		sqlrelay.ErrInvalidQuery:  api.CodeInvalidQuery,
		sqlrelay.ErrLimitExceeded: api.CodeLimitExceeded,
		sqlrelay.ErrTimeout:       api.CodeTimeout,
		sqlrelay.ErrForbidden:     api.CodeUpstreamError,
		sqlrelay.ErrDatabase:      api.CodeUpstreamError,
	} {
		relay.answer = sqlrelay.Response{Error: &sqlrelay.Error{Code: code, Message: "from the relay"}}
		_, err := s.QuerySQL(context.Background(), identity, "shop-db", api.DataSQLRequest{SQL: "SELECT 1"})
		if e, ok := apierr.As(err); !ok || e.Code != want || !strings.Contains(e.Message, "from the relay") {
			t.Errorf("%s: err = %v, want %s", code, err, want)
		}
	}
	if call := relay.calls[0]; call.Limit != defaultSQLRows {
		t.Errorf("default limit = %d", call.Limit)
	}
	// The database's message can quote a value; the redaction rules apply to it as to rows.
	relay.answer = sqlrelay.Response{Error: &sqlrelay.Error{Code: sqlrelay.ErrInvalidQuery, Message: `invalid input syntax for type integer: "Bearer abc.def.ghi"`, SQLState: "22P02"}}
	_, err := s.QuerySQL(context.Background(), identity, "shop-db", api.DataSQLRequest{SQL: "SELECT note::int FROM orders"})
	if e, ok := apierr.As(err); !ok || strings.Contains(e.Message, "abc.def.ghi") || !strings.Contains(e.Message, "[REDACTED]") {
		t.Errorf("relay error is not redacted: %v", err)
	}
}
