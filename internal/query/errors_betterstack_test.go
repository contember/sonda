package query

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/audit"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/config"
	"github.com/contember/sonda/internal/connector/betterstack"
	"github.com/contember/sonda/internal/connector/upstream"
	"github.com/contember/sonda/internal/identities"
	"github.com/contember/sonda/internal/shape"
)

var betterStackNow = time.Date(2026, 3, 2, 10, 0, 0, 0, time.UTC)

const betterStackError = `{"id":"aa01","type":"error","attributes":{"application_id":"2001","type":"AuthError",
	"message":"login failed password=hunter2","call_site_function":"login","call_site_file":"src/auth.ts",
	"environments":["production"],"state":"unresolved","first_seen_at":"2026-03-02T08:00:00Z","last_seen_at":"2026-03-02T09:30:00Z",
	"occurrences":4,"affected_users":2,"url":"https://errors.example/errors/aa01"}}`

const betterStackEventJSON = `{"event_id":"e1","level":"error","environment":"production","release":"shop-web@2.0.0","server_name":"web-1",
	"message":"token Bearer abc.def-123 rejected","tags":{"session":"password=hunter2","db_password":"two words"},
	"exception":{"values":[{"type":"AuthError","value":"login failed password=hunter2","stacktrace":{"frames":[
		{"function":"handle","filename":"node_modules/express/router.js","lineno":3,"in_app":false},
		{"function":"authenticate","filename":"src/auth.ts","lineno":20,"in_app":true},
		{"function":"login","filename":"src/auth.ts","lineno":31,"in_app":true}]}}]}}`

// betterStackService serves service shop-web, bound to application 2001 in production, from a
// fake that plays both Better Stack hosts.
func betterStackService(t *testing.T) (*Service, *authz.Identity, func() []string) {
	t.Helper()
	// Overview loads errors and releases concurrently.
	var mu sync.Mutex
	var paths []string
	recorded := func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(paths)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		switch r.URL.Path {
		case "/api/v6/applications/2001/errors":
			_, _ = io.WriteString(w, `{"data":[`+betterStackError+`],"pagination":{"next":null}}`)
		case "/api/v6/applications/2001/errors/aa01":
			_, _ = io.WriteString(w, `{"data":`+betterStackError+`}`)
		case "/api/v2/releases":
			_, _ = io.WriteString(w, `{"data":[{"id":"1","type":"release","attributes":{"version":"shop-web@2.0.0","application_id":2001,"environments":["production"],"first_seen_at":"2026-03-02T07:00:00Z"}}],"pagination":{"next":null}}`)
		case "/api/v3/query":
			raw, _ := json.Marshal(betterStackEventJSON)
			_, _ = fmt.Fprintf(w, `{"data":{"attributes":{"query":"SELECT 1","rows":[{"dt":"2026-03-02 09:30:00.000","raw":%s}],"notes":[]}}}`, raw)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	cfg, err := config.Parse([]byte(fmt.Sprintf(`
sources:
  bs: { type: betterstack, url: %[1]q, telemetry_url: %[1]q, auth: { type: bearer, token: secret } }
projects:
  shop:
    services:
      shop-web:
        environments:
          production:
            errors: { source: bs, application: "2001", environment: production }
`, server.URL)), func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	redactor, err := shape.NewRedactor(nil)
	if err != nil {
		t.Fatal(err)
	}
	src := cfg.Sources["bs"]
	s := &Service{
		cfg:        cfg,
		authz:      authz.New(cfg, nil),
		connectors: Connectors{BetterStack: map[string]*betterstack.Client{"bs": betterstack.New(src, upstream.HTTPClient(src, nil))}},
		redactor:   redactor,
		now:        func() time.Time { return betterStackNow },
	}
	identity := &authz.Identity{Name: "agent", Limits: cfg.Limits, Grants: []identities.Grant{{Project: "shop", Environment: "production", Capability: api.CapabilityErrors}}}
	return s, identity, recorded
}

func TestBetterStackListErrorsRedactsAndMarksUntrusted(t *testing.T) {
	s, identity, _ := betterStackService(t)
	ctx, record := audit.WithRecord(context.Background())
	resp, err := s.ListErrors(ctx, identity, "shop-web", api.Window{Since: "6h"}, "login", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Data) != 1 {
		t.Fatalf("issues = %+v", resp.Data)
	}
	issue := resp.Data[0]
	if issue.Title != "AuthError: login failed password=[REDACTED]" || issue.Culprit != "src/auth.ts in login" ||
		issue.Count != 4 || issue.Users != 2 || !issue.New || issue.Link != "https://errors.example/errors/aa01" {
		t.Errorf("issue = %+v", issue)
	}
	if !slices.Equal(resp.Meta.Untrusted, issueUntrusted) || len(resp.Meta.Sources) != 1 || resp.Meta.Sources[0] != (api.SourceRef{Kind: "betterstack", Query: "login"}) {
		t.Errorf("meta = %+v", resp.Meta)
	}
	if _, _, queries := record.Snapshot(); len(queries) != 1 || !strings.HasPrefix(queries[0], "betterstack errors: ") || !strings.Contains(queries[0], "query=login") {
		t.Errorf("recorded %q", queries)
	}
}

func TestBetterStackGetErrorRendersTheLatestEvent(t *testing.T) {
	s, identity, paths := betterStackService(t)
	resp, err := s.GetError(context.Background(), identity, "shop-web", "production", "aa01")
	if err != nil {
		t.Fatal(err)
	}
	if got := paths(); !slices.Equal(got, []string{"/api/v6/applications/2001/errors/aa01", "/api/v3/query"}) {
		t.Errorf("paths = %v", got)
	}
	if resp.Data.Issue.Title != "AuthError: login failed password=[REDACTED]" || resp.Data.Issue.New {
		t.Errorf("issue = %+v", resp.Data.Issue)
	}
	e := resp.Data.LatestEvent
	if e == nil {
		t.Fatal("no latest event")
	}
	if e.ID != "e1" || e.Release != "shop-web@2.0.0" || e.Message != "token Bearer [REDACTED] rejected" ||
		e.Tags["session"] != "password=[REDACTED]" || e.Tags["db_password"] != "[REDACTED]" || e.Tags["environment"] != "production" || e.Tags["server_name"] != "web-1" || e.Tags["level"] != "error" {
		t.Errorf("event = %+v", e)
	}
	if len(e.Exceptions) != 1 || e.Exceptions[0].Value != "login failed password=[REDACTED]" {
		t.Fatalf("exceptions = %+v", e.Exceptions)
	}
	// Newest first, library frames dropped.
	if frames := e.Exceptions[0].Frames; len(frames) != 2 || frames[0].Function != "login" || frames[1].Function != "authenticate" {
		t.Errorf("frames = %+v", frames)
	}
	if !slices.Equal(resp.Meta.Untrusted, []string{"data.issue.title", "data.issue.culprit", "data.latestEvent"}) ||
		resp.Meta.Sources[0] != (api.SourceRef{Kind: "betterstack", URL: "https://errors.example/errors/aa01"}) {
		t.Errorf("meta = %+v", resp.Meta)
	}
}

func TestBetterStackReleasesDescribeAndOverview(t *testing.T) {
	s, identity, _ := betterStackService(t)
	releases, err := s.Releases(context.Background(), identity, "shop-web", api.Window{})
	if err != nil {
		t.Fatal(err)
	}
	if len(releases.Data) != 1 || releases.Data[0].Version != "shop-web@2.0.0" || releases.Data[0].LastDeploy != nil {
		t.Errorf("releases = %+v", releases.Data)
	}

	detail, err := s.DescribeService(identity, "shop-web")
	if err != nil {
		t.Fatal(err)
	}
	if got := detail.Data.Environments[0].Backends[api.CapabilityErrors]; got.Source != "betterstack" || got.Dialect != api.DialectBetterStackSearch {
		t.Errorf("errors backend = %+v", got)
	}

	overview, err := s.Overview(context.Background(), identity, "shop-web", api.Window{})
	if err != nil {
		t.Fatal(err)
	}
	if o := overview.Data; o.Issues == nil || len(o.Issues.Items) != 1 || o.Issues.Error != "" || o.Releases == nil || len(o.Releases.Items) != 1 {
		t.Errorf("overview = %+v", o)
	}
}
