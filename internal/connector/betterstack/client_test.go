package betterstack

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/config"
	"github.com/contember/sonda/internal/connector/upstream"
	"github.com/contember/sonda/internal/identities"
)

var (
	testRange = api.TimeRange{From: time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC), To: time.Date(2026, 3, 2, 10, 0, 0, 0, time.UTC)}
	lastSeen  = time.Date(2026, 3, 2, 9, 30, 0, 0, time.UTC)
)

type request struct {
	path   string
	query  url.Values
	auth   string
	method string
	body   string
}

// fake is one Better Stack host: it answers each request with the next response, repeating the
// last, and records the requests.
type fake struct {
	status    int
	responses []string
	requests  []request
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.requests = append(f.requests, request{path: r.URL.Path, query: r.URL.Query(), auth: r.Header.Get("Authorization"), method: r.Method, body: string(body)})
	w.Header().Set("Content-Type", "application/json")
	if f.status != 0 {
		w.WriteHeader(f.status)
	}
	_, _ = io.WriteString(w, f.responses[min(len(f.requests), len(f.responses))-1])
}

// setup binds service shop-web to application 2001 in production, on a source with team t123.
func setup(t *testing.T, errorsAPI, telemetryAPI *fake) (*Client, authz.BetterStackErrorScope) {
	t.Helper()
	errorsServer := httptest.NewServer(errorsAPI)
	t.Cleanup(errorsServer.Close)
	telemetryServer := httptest.NewServer(telemetryAPI)
	t.Cleanup(telemetryServer.Close)
	cfg, err := config.Parse([]byte(fmt.Sprintf(`
sources:
  bs: { type: betterstack, url: %q, telemetry_url: %q, team_id: t123, auth: { type: bearer, token: secret } }
projects:
  shop:
    services:
      shop-web:
        environments:
          production:
            errors: { source: bs, application: "2001", environment: production }
`, errorsServer.URL, telemetryServer.URL)), func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	identity := &authz.Identity{Name: "agent", Grants: []identities.Grant{{Project: "shop", Environment: "production", Capability: api.CapabilityErrors}}}
	errorScope, err := authz.New(cfg, nil).ErrorScope(identity, "shop-web", "production")
	if err != nil {
		t.Fatal(err)
	}
	scope, ok := errorScope.BetterStack()
	if !ok {
		t.Fatal("not a Better Stack scope")
	}
	src := cfg.Sources["bs"]
	return New(src, upstream.HTTPClient(src, nil)), scope
}

func errorJSON(id, application string, environments []string) string {
	envs, _ := json.Marshal(environments)
	return fmt.Sprintf(`{"id":%q,"type":"error","attributes":{"application_id":%q,"type":"TypeError","message":"Cannot read properties of undefined","call_site_function":"loadCart","call_site_file":"src/cart.ts","environments":%s,"state":"unhandled","first_seen_at":"2026-03-01T12:00:00Z","last_seen_at":"2026-03-02T09:30:00Z","occurrences":7,"affected_users":3,"resolved_in_release_id":null,"ignored_until_count":null,"url":"https://errors.example/errors/%s"}}`,
		id, application, envs, id)
}

func errorPage(next string, items ...string) string {
	nextJSON := "null"
	if next != "" {
		nextJSON = fmt.Sprintf("%q", next)
	}
	return fmt.Sprintf(`{"data":[%s],"pagination":{"first":"f","last":"l","prev":null,"next":%s,"total_count":%d}}`, strings.Join(items, ","), nextJSON, len(items))
}

func hasCode(err error, code api.ErrorCode) bool {
	e, ok := apierr.As(err)
	return ok && e.Code == code
}

func TestListErrorsPagesAndKeepsTheScope(t *testing.T) {
	errorsAPI := &fake{responses: []string{
		errorPage("https://errors.example/api/v6/applications/2001/errors?page=2",
			errorJSON("aa01", "2001", []string{"production", "staging"}),
			errorJSON("aa02", "2001", []string{"staging"})),
		errorPage("",
			errorJSON("aa03", "2002", []string{"production"}),
			errorJSON("aa04", "2001", []string{"production"})),
	}}
	client, scope := setup(t, errorsAPI, &fake{})
	errs, err := client.ListErrors(context.Background(), scope, testRange, "undefined", 25)
	if err != nil {
		t.Fatal(err)
	}
	if len(errs) != 2 || errs[0].ID != "aa01" || errs[1].ID != "aa04" {
		t.Fatalf("errors = %+v", errs)
	}
	e := errs[0]
	if e.Type != "TypeError" || e.CallSiteFile != "src/cart.ts" || e.Occurrences != 7 || e.AffectedUsers != 3 || !e.LastSeen.Equal(lastSeen) || e.URL != "https://errors.example/errors/aa01" {
		t.Errorf("parsed error = %+v", e)
	}
	if len(errorsAPI.requests) != 2 {
		t.Fatalf("requests = %+v", errorsAPI.requests)
	}
	for i, r := range errorsAPI.requests {
		want := url.Values{
			"state": {"unresolved"}, "from": {"2026-03-01T10:00:00Z"}, "to": {"2026-03-02T10:00:00Z"},
			"environment": {"production"}, "order_by": {"exceptions_count"}, "query": {"undefined"},
			"team_id": {"t123"}, "per_page": {"25"}, "page": {fmt.Sprint(i + 1)},
		}
		if r.path != "/api/v6/applications/2001/errors" || r.query.Encode() != want.Encode() || r.auth != "Bearer secret" {
			t.Errorf("request %d = %s %s auth %q", i, r.path, r.query.Encode(), r.auth)
		}
	}
}

func TestListErrorsStopsAtTheLimitAndThePageBound(t *testing.T) {
	more := errorPage("https://errors.example/next", errorJSON("aa01", "2001", []string{"production"}), errorJSON("aa02", "2001", []string{"production"}))
	errorsAPI := &fake{responses: []string{more}}
	client, scope := setup(t, errorsAPI, &fake{})
	errs, err := client.ListErrors(context.Background(), scope, testRange, "", 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(errs) != 1 || len(errorsAPI.requests) != 1 || errorsAPI.requests[0].query.Has("query") {
		t.Errorf("limit 1: errors %d, requests %+v", len(errs), errorsAPI.requests)
	}

	// Every page announces another one, and every error is outside the scope.
	errorsAPI = &fake{responses: []string{errorPage("https://errors.example/next", errorJSON("aa01", "2001", []string{"staging"}))}}
	client, scope = setup(t, errorsAPI, &fake{})
	errs, err = client.ListErrors(context.Background(), scope, testRange, "", 25)
	if err != nil {
		t.Fatal(err)
	}
	if len(errs) != 0 || len(errorsAPI.requests) != maxPages {
		t.Errorf("unbounded paging: errors %d, requests %d", len(errs), len(errorsAPI.requests))
	}
}

func TestListErrorsRejectedParameter(t *testing.T) {
	client, scope := setup(t, &fake{status: http.StatusUnprocessableEntity, responses: []string{`{"errors":"invalid from"}`}}, &fake{})
	if _, err := client.ListErrors(context.Background(), scope, testRange, "", 25); !hasCode(err, api.CodeInvalidQuery) {
		t.Errorf("error = %v", err)
	}
	client, scope = setup(t, &fake{responses: []string{`{"data":`}}, &fake{})
	if _, err := client.ListErrors(context.Background(), scope, testRange, "", 25); !hasCode(err, api.CodeUpstreamError) {
		t.Errorf("malformed answer: error = %v", err)
	}
}

func TestGetErrorOutsideTheScopeIsNotFound(t *testing.T) {
	tests := []struct {
		name     string
		status   int
		response string
		code     api.ErrorCode
	}{
		{"in scope", 0, `{"data":` + errorJSON("aa01", "2001", []string{"staging", "production"}) + `}`, ""},
		{"other application", 0, `{"data":` + errorJSON("aa01", "2002", []string{"production"}) + `}`, api.CodeNotFound},
		{"other environment", 0, `{"data":` + errorJSON("aa01", "2001", []string{"staging"}) + `}`, api.CodeNotFound},
		{"missing", http.StatusNotFound, `{"errors":"Resource not found"}`, api.CodeNotFound},
		{"upstream failure", http.StatusInternalServerError, `{"errors":"oops"}`, api.CodeUpstreamError},
	}
	var notFound []string
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			errorsAPI := &fake{status: tt.status, responses: []string{tt.response}}
			client, scope := setup(t, errorsAPI, &fake{})
			e, err := client.GetError(context.Background(), scope, "aa01")
			if tt.code == "" {
				if err != nil || e.ID != "aa01" {
					t.Fatalf("error %+v, %v", e, err)
				}
			} else if !hasCode(err, tt.code) {
				t.Fatalf("error = %v, want %s", err, tt.code)
			}
			if tt.code == api.CodeNotFound {
				notFound = append(notFound, err.Error())
			}
			r := errorsAPI.requests[0]
			if r.path != "/api/v6/applications/2001/errors/aa01" || r.query.Get("team_id") != "t123" {
				t.Errorf("request %s %s", r.path, r.query.Encode())
			}
		})
	}
	for _, msg := range notFound {
		if msg != notFound[0] {
			t.Errorf("not found messages differ: %q", notFound)
		}
	}

	errorsAPI := &fake{responses: []string{"{}"}}
	client, scope := setup(t, errorsAPI, &fake{})
	if _, err := client.GetError(context.Background(), scope, "../2002/errors/aa01"); !hasCode(err, api.CodeInvalidRequest) || len(errorsAPI.requests) != 0 {
		t.Errorf("path in id: error %v, requests %d", err, len(errorsAPI.requests))
	}
}

// eventJSON is a Sentry protocol event with a chained exception; the outermost is the last.
func eventJSON(id, environment, outerType, outerValue string) string {
	return fmt.Sprintf(`{"event_id":%q,"timestamp":1772443800.25,"platform":"node","level":"error","environment":%q,"release":"shop-web@1.4.2","server_name":"web-1",
		"tags":[["browser","Firefox"],["route","/cart"]],"contexts":{"trace":{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736"}},
		"fingerprint":["{{ default }}"],
		"exception":{"values":[
			{"type":"FetchError","value":"request failed","stacktrace":{"frames":[{"function":"fetch","filename":"node_modules/lib/fetch.js","in_app":false}]}},
			{"type":%q,"value":%q,"stacktrace":{"frames":[
				{"function":"render","filename":"node_modules/react/index.js","lineno":5,"in_app":false},
				{"function":"loadCart","filename":"src/cart.ts","abs_path":"/app/src/cart.ts","lineno":42,"colno":7,"in_app":true}]}}]}}`,
		id, environment, outerType, outerValue)
}

// stringRow holds the event as JSON text, objectRow as an object.
func stringRow(dt, event string) string {
	text, _ := json.Marshal(event)
	return fmt.Sprintf(`{"dt":%q,"raw":%s}`, dt, text)
}

func objectRow(dt, event string) string {
	return fmt.Sprintf(`{"dt":%q,"raw":%s}`, dt, event)
}

func queryAnswer(rows ...string) string {
	return `{"data":{"attributes":{"query":"SELECT 1","rows":[` + strings.Join(rows, ",") + `],"notes":["synthetic note"]}}}`
}

func testError() Error {
	return Error{ID: "aa01", ApplicationID: "2001", Type: "TypeError", Message: "Cannot read properties of undefined",
		CallSiteFunction: "loadCart", CallSiteFile: "src/cart.ts", Environments: []string{"production"}, LastSeen: lastSeen}
}

func TestLatestEventKeepsTheEnvironmentAndSkipsMalformedRows(t *testing.T) {
	telemetryAPI := &fake{responses: []string{queryAnswer(
		`{"dt":"2026-03-02 09:30:00.000000","raw":"{not json"}`,
		objectRow("yesterday", eventJSON("e0", "production", "TypeError", "Cannot read properties of undefined")),
		`{"dt":"2026-03-02 09:29:59","raw":{"event_id":"e1","exception":{"values":"none"}}}`,
		stringRow("2026-03-02 09:29:58.5", eventJSON("e2", "staging", "TypeError", "Cannot read properties of undefined")),
		stringRow("2026-03-02 09:29:57", eventJSON("e3", "production", "RangeError", "Cannot read properties of undefined")),
		stringRow("2026-03-02 09:29:56.25", eventJSON("e4", "production", "TypeError", "Cannot read properties of undefined")),
		stringRow("2026-03-02 09:29:55", eventJSON("e5", "production", "TypeError", "Cannot read properties of undefined")),
	)}}
	client, scope := setup(t, &fake{}, telemetryAPI)
	event, found, err := client.LatestEvent(context.Background(), scope, testError())
	if err != nil || !found {
		t.Fatalf("found %v, error %v", found, err)
	}
	if event.ID != "e4" || !event.Time.Equal(time.Date(2026, 3, 2, 9, 29, 56, 250_000_000, time.UTC)) {
		t.Errorf("event %s at %s", event.ID, event.Time)
	}
	if event.Release != "shop-web@1.4.2" || event.Environment != "production" || event.ServerName != "web-1" || event.Level != "error" ||
		event.TraceID != "4bf92f3577b34da6a3ce929d0e0e4736" || event.Tags["route"] != "/cart" || event.Tags["browser"] != "Firefox" {
		t.Errorf("event = %+v", event)
	}
	if len(event.Exceptions) != 2 || event.Exceptions[1].Type != "TypeError" || len(event.Exceptions[1].Frames) != 2 ||
		event.Exceptions[1].Frames[1] != (Frame{Function: "loadCart", Filename: "src/cart.ts", AbsPath: "/app/src/cart.ts", LineNo: 42, ColNo: 7, InApp: true}) {
		t.Errorf("exceptions = %+v", event.Exceptions)
	}

	if len(telemetryAPI.requests) != 1 {
		t.Fatalf("requests = %+v", telemetryAPI.requests)
	}
	r := telemetryAPI.requests[0]
	var body queryRequest
	if err := json.Unmarshal([]byte(r.body), &body); err != nil {
		t.Fatal(err)
	}
	want := queryRequest{SourceID: "2001", SourceType: "exceptions", Query: eventsSQL, StartTime: "2026-03-01T09:30:00Z", Limit: eventRows}
	if r.method != http.MethodPost || r.path != "/api/v3/query" || r.query.Get("team_id") != "t123" || r.auth != "Bearer secret" || body != want || strings.Contains(r.body, `"end_time"`) {
		t.Errorf("request %s %s %s auth %q body %+v", r.method, r.path, r.query.Encode(), r.auth, body)
	}
}

func TestLatestEventMatchesTheCallSite(t *testing.T) {
	telemetryAPI := &fake{responses: []string{queryAnswer(
		objectRow("2026-03-02T09:30:00Z", eventJSON("e1", "production", "TypeError", "Cannot read properties of null")),
	)}}
	client, scope := setup(t, &fake{}, telemetryAPI)
	event, found, err := client.LatestEvent(context.Background(), scope, testError())
	if err != nil || !found || event.ID != "e1" {
		t.Errorf("event %+v, found %v, error %v", event, found, err)
	}

	other := testError()
	other.CallSiteFunction, other.CallSiteFile = "checkout", "src/checkout.ts"
	if _, found, err := client.LatestEvent(context.Background(), scope, other); err != nil || found {
		t.Errorf("event of another call site: found %v, error %v", found, err)
	}
}

func TestLatestEventMessageOnly(t *testing.T) {
	telemetryAPI := &fake{responses: []string{queryAnswer(
		objectRow("2026-03-02T09:30:00Z", `{"event_id":"e1","environment":"production","message":{"formatted":"cache miss storm"},"tags":{"region":"eu"}}`),
	)}}
	client, scope := setup(t, &fake{}, telemetryAPI)
	event, found, err := client.LatestEvent(context.Background(), scope, Error{Message: "cache miss storm", LastSeen: lastSeen})
	if err != nil || !found || event.Message != "cache miss storm" || event.Tags["region"] != "eu" {
		t.Errorf("event %+v, found %v, error %v", event, found, err)
	}
}

func TestLatestEventWithoutOccurrenceSkipsTheQuery(t *testing.T) {
	telemetryAPI := &fake{responses: []string{queryAnswer()}}
	client, scope := setup(t, &fake{}, telemetryAPI)
	if _, found, err := client.LatestEvent(context.Background(), scope, Error{Type: "TypeError"}); err != nil || found || len(telemetryAPI.requests) != 0 {
		t.Errorf("found %v, error %v, requests %d", found, err, len(telemetryAPI.requests))
	}
}

func TestLatestEventUpstreamFailure(t *testing.T) {
	client, scope := setup(t, &fake{}, &fake{status: http.StatusForbidden, responses: []string{`{"errors":"forbidden"}`}})
	if _, _, err := client.LatestEvent(context.Background(), scope, testError()); !hasCode(err, api.CodeUpstreamError) {
		t.Errorf("error = %v", err)
	}
}

func TestReleasesKeepTheScope(t *testing.T) {
	release := func(version string, application int, environments string) string {
		return fmt.Sprintf(`{"id":"1","type":"release","attributes":{"version":%q,"application_id":%d,"environments":%s,"origin":"detected","first_seen_at":"2026-03-01T15:00:00Z","last_seen_at":null,"created_at":"2026-03-01T15:00:00Z","updated_at":"2026-03-01T15:00:00Z"}}`,
			version, application, environments)
	}
	errorsAPI := &fake{responses: []string{errorPage("",
		release("1.4.2", 2001, `["production"]`),
		release("1.4.1", 2001, `["staging"]`),
		release("9.0.0", 2002, `["production"]`))}}
	client, scope := setup(t, errorsAPI, &fake{})
	releases, err := client.Releases(context.Background(), scope, testRange, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(releases) != 1 || releases[0].Version != "1.4.2" || !releases[0].FirstSeen.Equal(time.Date(2026, 3, 1, 15, 0, 0, 0, time.UTC)) {
		t.Errorf("releases = %+v", releases)
	}
	r := errorsAPI.requests[0]
	want := url.Values{"application_id": {"2001"}, "environment[]": {"production"}, "from": {"2026-03-01T10:00:00Z"}, "to": {"2026-03-02T10:00:00Z"}, "per_page": {"10"}, "page": {"1"}}
	if r.path != "/api/v2/releases" || r.query.Encode() != want.Encode() {
		t.Errorf("request %s %s", r.path, r.query.Encode())
	}
}
