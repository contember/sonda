package cloudflare

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/config"
	"github.com/contember/sonda/internal/connector/upstream"
	"github.com/contember/sonda/internal/identities"
	"github.com/contember/sonda/internal/policy"
)

const instanceDetailJSONFixture = `{
  "status": "errored", "trigger": {"source": "api"}, "versionId": "6f1c2b9e-3d4a-4e5f-8a7b-0c1d2e3f4a5b",
  "queued": "2026-12-05T20:00:00.000Z", "start": "2026-12-05T20:00:01.000Z", "end": "2026-12-05T20:00:09.500Z",
  "success": false, "error": {"name": "Error", "message": "build failed"},
  "params": {"repo": "acme/shop-web"}, "output": null, "rollback": null, "step_count": 3,
  "steps": [
    {"name": "checkout", "type": "step", "start": "2026-12-05T20:00:01.000Z", "end": "2026-12-05T20:00:02.000Z", "success": true,
     "attempts": [{"start": "2026-12-05T20:00:01.000Z", "end": "2026-12-05T20:00:02.000Z", "success": true, "error": null}],
     "config": {"retries": {"limit": 3, "delay": 1000}, "timeout": "10 minutes"}, "output": "{\"sha\":\"abc\"}"},
    {"name": "wait", "type": "sleep", "start": "2026-12-05T20:00:02.000Z", "end": "2026-12-05T20:00:03.000Z", "finished": true},
    {"name": "build", "type": "step", "start": "2026-12-05T20:00:03.000Z", "end": "2026-12-05T20:00:09.000Z", "success": false,
     "attempts": [{"start": "2026-12-05T20:00:03.000Z", "end": null, "success": false, "error": {"name": "Error", "message": "exit 1"}}],
     "config": {}, "output": null}
  ]
}`

// fakeWorkflows serves the account's workflows on two pages: 100 of another script on the
// first, and deploy (of deploy-runner) and site-build (of another script) on the second.
type fakeWorkflows struct {
	requests []string
	// instancePages are the bodies of consecutive instance list calls.
	instancePages []string
}

func (f *fakeWorkflows) handler(w http.ResponseWriter, r *http.Request) {
	f.requests = append(f.requests, r.URL.Path+"?"+r.URL.RawQuery)
	w.Header().Set("Content-Type", "application/json")
	path := strings.TrimPrefix(r.URL.Path, "/client/v4/accounts/acc-1")
	switch {
	case path == "/workflows" && r.URL.Query().Get("page") == "1":
		items := make([]string, 100)
		for i := range items {
			items[i] = fmt.Sprintf(`{"name":"other-%d","script_name":"other-worker","class_name":"X","created_on":"2026-01-01T00:00:00Z","modified_on":"2026-01-01T00:00:00Z","triggered_on":null,"instances":{}}`, i)
		}
		_, _ = io.WriteString(w, `{"success":true,"errors":[],"result":[`+strings.Join(items, ",")+`],"result_info":{"page":1,"per_page":100,"total_pages":2}}`)
	case path == "/workflows" && r.URL.Query().Get("page") == "2":
		_, _ = io.WriteString(w, `{"success":true,"errors":[],"result":[
			{"name":"deploy","script_name":"deploy-runner","class_name":"Deploy","created_on":"2026-11-01T00:00:00Z","modified_on":"2026-12-01T00:00:00Z","triggered_on":"2026-12-05T20:00:00Z","instances":{"complete":12,"errored":1,"running":0}},
			{"name":"site-build","script_name":"site-worker","class_name":"Build","created_on":"2026-11-01T00:00:00Z","modified_on":"2026-12-01T00:00:00Z","triggered_on":null,"instances":{}}
		],"result_info":{"page":2,"per_page":100,"total_pages":2}}`)
	case path == "/workflows/deploy/instances":
		page := f.instancePages[0]
		f.instancePages = f.instancePages[1:]
		_, _ = io.WriteString(w, page)
	case path == "/workflows/deploy/instances/run-1":
		_, _ = io.WriteString(w, `{"success":true,"errors":[],"result":`+instanceDetailJSONFixture+`}`)
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"success":false,"errors":[{"code":10000,"message":"not found"}],"result":null}`)
	}
}

func workflowSetup(t *testing.T, f *fakeWorkflows) (*Client, authz.CloudflareScope) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(f.handler))
	t.Cleanup(server.Close)
	cfg, err := config.Parse([]byte(`
sources:
  cf: { type: cloudflare, url: "`+server.URL+`/client/v4", account_id: acc-1, auth: { type: bearer, token: secret } }
projects:
  deploy:
    services:
      deploy-runner:
        environments:
          staging:
            workflows: { source: cf, script: deploy-runner }
`), func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	identity := &authz.Identity{Name: "agent", Grants: []identities.Grant{{Project: "deploy", Environment: "staging", Capability: api.CapabilityWorkflows}}}
	scope, err := authz.New(cfg, nil).WorkflowScope(identity, "deploy-runner", "staging")
	if err != nil {
		t.Fatal(err)
	}
	src := cfg.Sources["cf"]
	return New(src, upstream.HTTPClient(src, nil)), scope
}

func mustWorkflow(t *testing.T, name string) policy.WorkflowName {
	t.Helper()
	n, err := policy.ParseWorkflowName(name)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func mustInstance(t *testing.T, id string) policy.WorkflowInstanceID {
	t.Helper()
	i, err := policy.ParseWorkflowInstanceID(id)
	if err != nil {
		t.Fatal(err)
	}
	return i
}

func TestWorkflowsOfTheScript(t *testing.T) {
	f := &fakeWorkflows{}
	client, scope := workflowSetup(t, f)
	workflows, err := client.Workflows(context.Background(), scope)
	if err != nil {
		t.Fatal(err)
	}
	if len(workflows) != 1 || workflows[0].Name != "deploy" || workflows[0].Instances["complete"] != 12 || workflows[0].TriggeredOn == nil {
		t.Errorf("workflows = %+v", workflows)
	}
	if len(f.requests) != 2 || !strings.Contains(f.requests[0], "per_page=100") {
		t.Errorf("requests = %q", f.requests)
	}
}

func TestWorkflowOfAnotherScriptIsNotFound(t *testing.T) {
	ctx := context.Background()
	r := api.TimeRange{From: time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC), To: time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)}
	for _, name := range []string{"site-build", "other-7", "unknown"} {
		f := &fakeWorkflows{}
		client, scope := workflowSetup(t, f)
		_, _, errList := client.WorkflowInstances(ctx, scope, mustWorkflow(t, name), "", r, 10)
		_, errGet := client.WorkflowInstance(ctx, scope, mustWorkflow(t, name), mustInstance(t, "run-1"), false)
		for _, err := range []error{errList, errGet} {
			e, ok := apierr.As(err)
			if !ok || e.Code != api.CodeNotFound || e.Message != fmt.Sprintf("workflow %q not found for service \"deploy-runner\"", name) {
				t.Errorf("%s: err = %v", name, err)
			}
		}
		for _, req := range f.requests {
			if strings.Contains(req, "/instances") {
				t.Errorf("%s: instance request sent: %s", name, req)
			}
		}
	}
}

func TestWorkflowListIsCached(t *testing.T) {
	f := &fakeWorkflows{instancePages: []string{
		`{"success":true,"errors":[],"result":[],"result_info":{"count":0,"per_page":10}}`,
		`{"success":true,"errors":[],"result":[],"result_info":{"count":0,"per_page":10}}`,
		`{"success":true,"errors":[],"result":[],"result_info":{"count":0,"per_page":10}}`,
	}}
	client, scope := workflowSetup(t, f)
	now := time.Date(2026, 12, 5, 20, 0, 0, 0, time.UTC)
	client.workflows.now = func() time.Time { return now }
	r := api.TimeRange{From: now.Add(-time.Hour), To: now}
	lists := func() int {
		n := 0
		for _, req := range f.requests {
			if strings.HasSuffix(strings.Split(req, "?")[0], "/workflows") {
				n++
			}
		}
		return n
	}
	for range 2 {
		if _, _, err := client.WorkflowInstances(context.Background(), scope, mustWorkflow(t, "deploy"), "", r, 10); err != nil {
			t.Fatal(err)
		}
	}
	if lists() != 2 {
		t.Errorf("workflow list pages read = %d, want one listing of 2 pages", lists())
	}
	now = now.Add(2 * workflowListTTL)
	if _, _, err := client.WorkflowInstances(context.Background(), scope, mustWorkflow(t, "deploy"), "", r, 10); err != nil {
		t.Fatal(err)
	}
	if lists() != 4 {
		t.Errorf("workflow list pages read after the TTL = %d, want 4", lists())
	}
}

func TestWorkflowInstancesFollowTheCursor(t *testing.T) {
	instance := func(id string) string {
		return `{"id":"` + id + `","status":"complete","created_on":"2026-12-05T20:00:00Z","started_on":"2026-12-05T20:00:01Z","ended_on":null,"modified_on":"2026-12-05T20:00:02Z","trigger_source":"api","version_id":"v","workflow_id":"w"}`
	}
	f := &fakeWorkflows{instancePages: []string{
		`{"success":true,"errors":[],"result":[` + instance("a") + `,` + instance("b") + `],"result_info":{"count":2,"cursor":"next-1","per_page":3}}`,
		`{"success":true,"errors":[],"result":[` + instance("c") + `,` + instance("d") + `],"result_info":{"count":2,"cursor":"next-2","per_page":3}}`,
	}}
	client, scope := workflowSetup(t, f)
	r := api.TimeRange{From: time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC), To: time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)}
	instances, more, err := client.WorkflowInstances(context.Background(), scope, mustWorkflow(t, "deploy"), "errored", r, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(instances) != 3 || instances[2].ID != "c" || !more || instances[0].StartedOn == nil || instances[0].EndedOn != nil {
		t.Errorf("instances = %+v, more %v", instances, more)
	}
	var calls []string
	for _, req := range f.requests {
		if strings.Contains(req, "/instances") {
			calls = append(calls, req)
		}
	}
	if len(calls) != 2 || strings.Contains(calls[0], "cursor") || !strings.Contains(calls[1], "cursor=next-1") {
		t.Fatalf("instance calls = %q", calls)
	}
	for _, param := range []string{"status=errored", "direction=desc", "per_page=3", "date_start=2026-12-05T00%3A00%3A00Z", "date_end=2026-12-06T00%3A00%3A00Z"} {
		if !strings.Contains(calls[0], param) {
			t.Errorf("first call %s lacks %s", calls[0], param)
		}
	}
}

func TestWorkflowInstanceDetail(t *testing.T) {
	f := &fakeWorkflows{}
	client, scope := workflowSetup(t, f)
	d, err := client.WorkflowInstance(context.Background(), scope, mustWorkflow(t, "deploy"), mustInstance(t, "run-1"), false)
	if err != nil {
		t.Fatal(err)
	}
	if d.Status != "errored" || d.Error == nil || d.Error.Message != "build failed" || d.StepCount != 3 || len(d.Steps) != 3 || string(d.Params) != `{"repo": "acme/shop-web"}` {
		t.Errorf("detail = %+v", d)
	}
	build := d.Steps[2]
	if build.Name != "build" || len(build.Attempts) != 1 || build.Attempts[0].Error == nil || build.Attempts[0].End != nil || build.Success == nil || *build.Success {
		t.Errorf("build step = %+v", build)
	}
	if string(d.Steps[0].Output) != `"{\"sha\":\"abc\"}"` {
		t.Errorf("checkout output = %s", d.Steps[0].Output)
	}
	_, err = client.WorkflowInstance(context.Background(), scope, mustWorkflow(t, "deploy"), mustInstance(t, "run-2"), true)
	if e, ok := apierr.As(err); !ok || e.Code != api.CodeNotFound {
		t.Errorf("missing instance: %v", err)
	}
	if last := f.requests[len(f.requests)-1]; last != "/client/v4/accounts/acc-1/workflows/deploy/instances/run-2?simple=true" {
		t.Errorf("last request = %s", last)
	}
}

func TestWorkflowInstanceRejectsMalformedUpstream(t *testing.T) {
	client, _ := workflowSetup(t, &fakeWorkflows{})
	_, err := client.instanceDetail(instanceDetailJSON{Start: new("yesterday")})
	if e, ok := apierr.As(err); !ok || e.Code != api.CodeUpstreamError {
		t.Errorf("err = %v", err)
	}
}
