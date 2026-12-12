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
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/config"
	"github.com/contember/sonda/internal/connector/cloudflare"
	"github.com/contember/sonda/internal/connector/upstream"
	"github.com/contember/sonda/internal/identities"
)

// fakeWorkflowAPI serves two workflows, deploy of deploy-runner and site-build of another
// script, and the instances of deploy.
type fakeWorkflowAPI struct {
	mu       sync.Mutex
	detail   string
	requests []string
	// moved makes deploy a workflow of another script.
	moved bool
	// errored lists that many errored instances of deploy instead of run-1 and run-2.
	errored int
}

func (f *fakeWorkflowAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, r.URL.Path+"?"+r.URL.RawQuery)
	path := strings.TrimPrefix(r.URL.Path, "/accounts/acc/workflows")
	write := func(result string) {
		_, _ = io.WriteString(w, `{"success":true,"errors":[],"result":`+result+`,"result_info":{"page":1,"total_pages":1}}`)
	}
	deployScript := "deploy-runner"
	if f.moved {
		deployScript = "site-worker"
	}
	if f.errored > 0 {
		if path == "/deploy/instances" {
			runs := make([]string, f.errored)
			for i := range runs {
				runs[i] = fmt.Sprintf(`{"id":"run-e%d","status":"errored","created_on":"2026-12-05T20:%02d:00Z","trigger_source":"api","version_id":"v1"}`, i, i)
			}
			write("[" + strings.Join(runs, ",") + "]")
			return
		}
		if strings.HasPrefix(path, "/deploy/instances/run-e") {
			write(f.detail)
			return
		}
	}
	switch path {
	case "":
		write(`[
			{"name":"deploy","script_name":"` + deployScript + `","class_name":"Deploy","created_on":"2026-11-01T00:00:00Z","modified_on":"2026-12-01T00:00:00Z","triggered_on":null,"instances":{"errored":1}},
			{"name":"site-build","script_name":"site-worker","class_name":"Build","created_on":"2026-11-01T00:00:00Z","modified_on":"2026-12-01T00:00:00Z","triggered_on":null,"instances":{}}]`)
	case "/deploy/instances":
		write(`[
			{"id":"run-2","status":"complete","created_on":"2026-12-05T20:10:00Z","started_on":"2026-12-05T20:10:01Z","ended_on":"2026-12-05T20:11:00Z","trigger_source":"api","version_id":"v1"},
			{"id":"run-1","status":"errored","created_on":"2026-12-05T20:00:00Z","started_on":"2026-12-05T20:00:01Z","ended_on":"2026-12-05T20:00:09Z","trigger_source":"api","version_id":"v1"}]`)
	case "/deploy/instances/run-1":
		write(f.detail)
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"success":false,"errors":[{"code":10000,"message":"not found"}],"result":null}`)
	}
}

func workflowDetail(output string) string {
	return `{"status":"errored","trigger":{"source":"api"},"versionId":"v1",
		"queued":"2026-12-05T20:00:00Z","start":"2026-12-05T20:00:01Z","end":"2026-12-05T20:00:09Z","success":false,
		"error":{"name":"Error","message":"push failed: token=ghp_secretvalue"},
		"params":{"repo":"acme/shop-web","password":"hunter2"},"output":null,"step_count":2,
		"steps":[
			{"name":"build","type":"step","start":"2026-12-05T20:00:01Z","end":"2026-12-05T20:00:07.5Z","success":true,
			 "attempts":[{"start":"2026-12-05T20:00:01Z","end":"2026-12-05T20:00:07.5Z","success":true,"error":null}],"config":{},"output":` + output + `},
			{"name":"push with token=ghp_stepsecret ` + strings.Repeat("and more ", 40) + `","type":"step","start":"2026-12-05T20:00:07.5Z","end":"2026-12-05T20:00:09Z","success":false,
			 "attempts":[{"start":"2026-12-05T20:00:07.5Z","end":"2026-12-05T20:00:08Z","success":false,"error":{"name":"Error","message":"timeout"}},
			             {"start":"2026-12-05T20:00:08Z","end":"2026-12-05T20:00:09Z","success":false,"error":{"name":"Error","message":"denied"}}],"config":{},"output":null}
		]}`
}

func workflowService(t *testing.T, fake *fakeWorkflowAPI, grants ...identities.Grant) (*Service, *authz.Identity) {
	t.Helper()
	server := httptest.NewServer(fake)
	t.Cleanup(server.Close)
	cfg, err := config.Parse([]byte(`
sources:
  cf: { type: cloudflare, url: "`+server.URL+`", account_id: acc, auth: { type: bearer, token: t } }
projects:
  deploy:
    services:
      deploy-runner:
        environments:
          staging:
            workflows: { source: cf, script: deploy-runner }
            logs: { source: cf, script: deploy-runner }
`), func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	src := cfg.Sources["cf"]
	connectors := Connectors{Cloudflare: map[string]*cloudflare.Client{"cf": cloudflare.New(src, upstream.HTTPClient(src, nil))}}
	s, err := New(cfg, authz.New(cfg, nil), connectors, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return time.Date(2026, 12, 5, 21, 0, 0, 0, time.UTC) }
	if grants == nil {
		grants = []identities.Grant{{Project: "deploy", Environment: "staging", Capability: api.CapabilityWorkflows}}
	}
	return s, &authz.Identity{Name: "agent", Limits: cfg.Limits, Grants: grants}
}

func TestDescribeListsWorkflows(t *testing.T) {
	s, identity := workflowService(t, &fakeWorkflowAPI{})
	resp, err := s.DescribeService(identity, "deploy-runner")
	if err != nil {
		t.Fatal(err)
	}
	env := resp.Data.Environments[0]
	if !slices.Equal(env.Capabilities, []api.Capability{api.CapabilityWorkflows}) || env.Backends[api.CapabilityWorkflows].Source != "cloudflare" {
		t.Errorf("environment = %+v", env)
	}
	// A wildcard capability grant covers workflows, as it covers the other non-data capabilities.
	s, identity = workflowService(t, &fakeWorkflowAPI{}, identities.Grant{Project: "deploy", Environment: identities.Wildcard, Capability: identities.AnyCapability})
	services := s.ListServices(identity).Data
	if len(services) != 1 || !slices.ContainsFunc(services[0].Capabilities, func(c api.CapabilitySummary) bool { return c.Name == api.CapabilityWorkflows }) {
		t.Errorf("services = %+v", services)
	}
	if !slices.Contains(api.Capabilities, api.CapabilityWorkflows) {
		t.Error("workflows is not in api.Capabilities")
	}
}

func TestWorkflowsNeedTheGrant(t *testing.T) {
	fake := &fakeWorkflowAPI{}
	s, identity := workflowService(t, fake, identities.Grant{Project: "deploy", Environment: "staging", Capability: api.CapabilityLogs})
	_, err := s.Workflows(context.Background(), identity, "deploy-runner", "")
	if e, ok := apierr.As(err); !ok || e.Code != api.CodeNotFound {
		t.Errorf("err = %v", err)
	}
	if len(fake.requests) != 0 {
		t.Errorf("requests = %q", fake.requests)
	}
}

func TestWorkflowsOfTheService(t *testing.T) {
	s, identity := workflowService(t, &fakeWorkflowAPI{})
	resp, err := s.Workflows(context.Background(), identity, "deploy-runner", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Data) != 1 || resp.Data[0].Name != "deploy" || resp.Data[0].Instances["errored"] != 1 {
		t.Errorf("workflows = %+v", resp.Data)
	}
}

func TestWorkflowInstancesWithErrors(t *testing.T) {
	fake := &fakeWorkflowAPI{detail: workflowDetail(`null`)}
	s, identity := workflowService(t, fake)
	resp, err := s.WorkflowInstances(context.Background(), identity, "deploy-runner", "deploy", api.WorkflowInstancesRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Data) != 2 || resp.Data[0].ID != "run-2" || resp.Data[0].Error != nil || resp.Data[1].Error == nil || resp.Meta.Truncated {
		t.Fatalf("instances = %+v, truncated %v", resp.Data, resp.Meta.Truncated)
	}
	if msg := resp.Data[1].Error.Message; !strings.HasPrefix(msg, "push failed: token=") || strings.Contains(msg, "ghp_secretvalue") {
		t.Errorf("error message = %q", msg)
	}
	if !slices.Contains(resp.Meta.Untrusted, "data[].error.message") || !slices.Contains(resp.Meta.Untrusted, "data[].id") {
		t.Errorf("untrusted = %v", resp.Meta.Untrusted)
	}
	if !slices.Contains(fake.requests, "/accounts/acc/workflows/deploy/instances/run-1?simple=true") {
		t.Errorf("requests = %q", fake.requests)
	}
	for _, req := range []api.WorkflowInstancesRequest{{Status: "failed"}, {Window: api.Window{Since: "30d"}}} {
		if _, err := s.WorkflowInstances(context.Background(), identity, "deploy-runner", "deploy", req); err == nil {
			t.Errorf("%+v accepted", req)
		}
	}
}

func TestWorkflowOfAnotherScriptIsRefused(t *testing.T) {
	fake := &fakeWorkflowAPI{detail: workflowDetail(`null`)}
	s, identity := workflowService(t, fake)
	_, errList := s.WorkflowInstances(context.Background(), identity, "deploy-runner", "site-build", api.WorkflowInstancesRequest{})
	_, errGet := s.WorkflowInstance(context.Background(), identity, "deploy-runner", "site-build", "run-1", "")
	for _, err := range []error{errList, errGet} {
		if e, ok := apierr.As(err); !ok || e.Code != api.CodeNotFound {
			t.Errorf("err = %v", err)
		}
	}
	for _, req := range fake.requests {
		if strings.Contains(req, "site-build") {
			t.Errorf("request for another script's workflow: %s", req)
		}
	}
	for _, id := range []string{"../../other", "run-1/../x", ".."} {
		_, err := s.WorkflowInstance(context.Background(), identity, "deploy-runner", "deploy", id, "")
		if e, ok := apierr.As(err); !ok || e.Code != api.CodeInvalidRequest {
			t.Errorf("%q: err = %v", id, err)
		}
	}
}

func TestWorkflowInstanceStepsRedactedCutAndUntrusted(t *testing.T) {
	long := `"` + strings.Repeat("build output ", 400) + ` api_key=abcdef123456"`
	s, identity := workflowService(t, &fakeWorkflowAPI{detail: workflowDetail(long)})
	resp, err := s.WorkflowInstance(context.Background(), identity, "deploy-runner", "deploy", "run-1", "")
	if err != nil {
		t.Fatal(err)
	}
	d := resp.Data
	if d.Workflow != "deploy" || d.ID != "run-1" || d.Status != "errored" || d.StepCount != 2 || len(d.Steps) != 2 {
		t.Fatalf("detail = %+v", d)
	}
	if strings.Contains(d.Params, "hunter2") || !strings.Contains(d.Params, `"repo":"acme/shop-web"`) {
		t.Errorf("params = %s", d.Params)
	}
	if strings.Contains(d.Error.Message, "ghp_secretvalue") {
		t.Errorf("error = %+v", d.Error)
	}
	build, push := d.Steps[0], d.Steps[1]
	if build.Status != "success" || build.DurationMs == nil || *build.DurationMs != 6500 || build.Attempts != 1 {
		t.Errorf("build = %+v", build)
	}
	if !build.OutputCut || len(build.Output) > maxWorkflowValueBytes+len("…") || !strings.HasPrefix(build.Output, "build output") || !resp.Meta.Truncated {
		t.Errorf("build output cut %v, %d bytes, truncated %v", build.OutputCut, len(build.Output), resp.Meta.Truncated)
	}
	if push.Status != "failed" || push.Attempts != 2 || push.Error == nil || push.Error.Message != "denied" {
		t.Errorf("push = %+v", push)
	}
	if strings.Contains(push.Name, "ghp_stepsecret") || !strings.HasPrefix(push.Name, "push with token=") || len(push.Name) > maxWorkflowStepName+len("…") {
		t.Errorf("push name of %d bytes = %q", len(push.Name), push.Name)
	}
	for _, path := range []string{"data.id", "data.params", "data.output", "data.error.message", "data.steps[].output", "data.steps[].error.message", "data.steps[].name"} {
		if !slices.Contains(resp.Meta.Untrusted, path) {
			t.Errorf("untrusted lacks %s: %v", path, resp.Meta.Untrusted)
		}
	}

	// A short output stays whole and is redacted.
	s, identity = workflowService(t, &fakeWorkflowAPI{detail: workflowDetail(`"{\"sha\":\"abc\",\"token\":\"xyz\"}"`)})
	resp, err = s.WorkflowInstance(context.Background(), identity, "deploy-runner", "deploy", "run-1", "")
	if err != nil {
		t.Fatal(err)
	}
	if out := resp.Data.Steps[0].Output; resp.Data.Steps[0].OutputCut || !strings.Contains(out, `"sha":"abc"`) || strings.Contains(out, "xyz") {
		t.Errorf("output = %s", out)
	}
	// Only the push step's name is cut here, and that alone marks the response truncated.
	if !resp.Meta.Truncated {
		t.Error("a cut step name is not marked truncated")
	}
}

func TestWorkflowInstanceShrinksValuesToFit(t *testing.T) {
	long := `"` + strings.Repeat("x", 4000) + `"`
	s, identity := workflowService(t, &fakeWorkflowAPI{detail: workflowDetail(long)})
	identity.Limits.MaxResponseBytes = 2400
	resp, err := s.WorkflowInstance(context.Background(), identity, "deploy-runner", "deploy", "run-1", "")
	if err != nil {
		t.Fatal(err)
	}
	if out := resp.Data.Steps[0].Output; !resp.Data.Steps[0].OutputCut || len(out) >= maxWorkflowValueBytes {
		t.Errorf("output of %d bytes, cut %v", len(out), resp.Data.Steps[0].OutputCut)
	}
}

func TestWorkflowOwnershipIsCheckedOnEveryRequest(t *testing.T) {
	fake := &fakeWorkflowAPI{detail: workflowDetail(`null`)}
	s, identity := workflowService(t, fake)
	if _, err := s.WorkflowInstances(context.Background(), identity, "deploy-runner", "deploy", api.WorkflowInstancesRequest{}); err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	fake.moved = true
	fake.requests = nil
	fake.mu.Unlock()
	_, errList := s.WorkflowInstances(context.Background(), identity, "deploy-runner", "deploy", api.WorkflowInstancesRequest{})
	_, errGet := s.WorkflowInstance(context.Background(), identity, "deploy-runner", "deploy", "run-1", "")
	for _, err := range []error{errList, errGet} {
		if e, ok := apierr.As(err); !ok || e.Code != api.CodeNotFound {
			t.Errorf("a workflow moved to another script: err = %v", err)
		}
	}
	for _, req := range fake.requests {
		if strings.Contains(req, "/instances") {
			t.Errorf("instance request after the move: %s", req)
		}
	}
}

func TestWorkflowInstancesSurviveAFailedErrorRead(t *testing.T) {
	// An instance body that does not parse fails the error read of run-1.
	s, identity := workflowService(t, &fakeWorkflowAPI{detail: `{"status":`})
	resp, err := s.WorkflowInstances(context.Background(), identity, "deploy-runner", "deploy", api.WorkflowInstancesRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Data) != 2 || resp.Data[1].ID != "run-1" || resp.Data[1].Error != nil || !resp.Meta.Truncated {
		t.Errorf("instances = %+v, truncated %v", resp.Data, resp.Meta.Truncated)
	}
}

func TestWorkflowInstancesPastTheErrorReadsAreTruncated(t *testing.T) {
	fake := &fakeWorkflowAPI{detail: workflowDetail(`null`), errored: maxWorkflowErrorReads + 1}
	s, identity := workflowService(t, fake)
	resp, err := s.WorkflowInstances(context.Background(), identity, "deploy-runner", "deploy", api.WorkflowInstancesRequest{Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	withError := 0
	for _, in := range resp.Data {
		if in.Error != nil {
			withError++
		}
	}
	if len(resp.Data) != maxWorkflowErrorReads+1 || withError != maxWorkflowErrorReads || !resp.Meta.Truncated {
		t.Errorf("%d instances, %d with an error, truncated %v", len(resp.Data), withError, resp.Meta.Truncated)
	}
}

func TestWorkflowInstanceTooLargeDropsOutputsThenSteps(t *testing.T) {
	steps := make([]string, 150)
	for i := range steps {
		steps[i] = fmt.Sprintf(`{"name":"step-%03d-%s","type":"step","start":"2026-12-05T20:00:01Z","end":"2026-12-05T20:00:02Z","success":true,"attempts":[],"config":{},"output":"%s"}`, i, strings.Repeat("n", 100), strings.Repeat("o", 300))
	}
	fake := &fakeWorkflowAPI{detail: `{"status":"complete","trigger":{"source":"api"},"versionId":"v1","success":true,"error":null,
		"params":{},"output":"done","step_count":150,"steps":[` + strings.Join(steps, ",") + `]}`}
	s, identity := workflowService(t, fake)
	identity.Limits.MaxResponseBytes = 8000
	resp, err := s.WorkflowInstance(context.Background(), identity, "deploy-runner", "deploy", "run-1", "")
	if err != nil {
		t.Fatal(err)
	}
	d := resp.Data
	if !resp.Meta.Truncated || d.StepCount != 150 || len(d.Steps) == 0 || len(d.Steps) >= 150 || d.Steps[0].Name[:8] != "step-000" {
		t.Fatalf("truncated %v, stepCount %d, steps %d", resp.Meta.Truncated, d.StepCount, len(d.Steps))
	}
	if d.Output != "" || !d.OutputCut || d.Steps[0].Output != "" || !d.Steps[0].OutputCut {
		t.Errorf("outputs kept: %q %v, step %q %v", d.Output, d.OutputCut, d.Steps[0].Output, d.Steps[0].OutputCut)
	}
	encoded, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	if len(encoded) > s.lineBudget(identity) {
		t.Errorf("instance of %d bytes exceeds the budget of %d", len(encoded), s.lineBudget(identity))
	}
}
