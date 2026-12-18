package query

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/config"
	"github.com/contember/sonda/internal/identities"
)

const flyDigest = "sha256:0994af66bd88ce73c84ee33852b7a81a8ddef37e5c55187df223fb06d3b6deff"

// flyMachines has two Machines on one image: one healthy, one with a failing check that was
// OOM killed in the range. Their config carries an environment value and a file that must
// never reach the output.
var flyMachines = strings.NewReplacer("{digest}", flyDigest,
	"{in}", "1793006400000", // 2026-10-26T09:20:00Z, inside workloadRange
	"{before}", "1792998000000", // 2026-10-26T07:00:00Z, before the range
).Replace(`[
  {"id": "e2865013d1e183", "name": "web-1", "state": "started", "region": "ams",
   "image_ref": {"registry": "registry.fly.io", "repository": "web", "tag": "deployment-01", "digest": "{digest}", "labels": {"secret": "label-secret"}},
   "created_at": "2026-10-20T10:00:00Z", "updated_at": "2026-10-26T08:00:00Z",
   "config": {"env": {"DATABASE_URL": "postgres://env-secret@db"}, "files": [{"guest_path": "/x", "raw_value": "file-secret"}],
              "metadata": {"fly_process_group": "app"}},
   "checks": [{"name": "http", "status": "passing", "output": "OK"}],
   "events": [{"type": "start", "status": "started", "source": "flyd", "timestamp": {before},
               "request": {"config": {"env": {"DATABASE_URL": "postgres://event-secret@db"}}}},
              {"type": "update", "status": "replaced", "source": "user", "timestamp": {in},
               "request": {"config": {"env": {"DATABASE_URL": "postgres://update-secret@db"}}}}]},
  {"id": "3d8d413b29d089", "name": "web-2", "state": "started", "region": "fra",
   "image_ref": {"registry": "registry.fly.io", "repository": "web", "tag": "deployment-01", "digest": "{digest}"},
   "created_at": "2026-10-20T10:00:00Z", "updated_at": "2026-10-26T08:05:00Z",
   "config": {"env": {"DATABASE_URL": "postgres://env-secret@db"}, "metadata": {"fly_process_group": "app"}},
   "checks": [{"name": "http", "status": "critical", "output": "token=abc connection refused"}],
   "events": [
     {"type": "exit", "status": "stopped", "source": "flyd", "timestamp": {in},
      "request": {"exit_event": {"exit_code": 137, "oom_killed": true, "requested_stop": false}}},
     {"type": "start", "status": "started", "source": "flyd", "timestamp": {in}}
   ]}
]`)

func fakeFlyService(t *testing.T, status int, body string) (*Service, *authz.Identity, *[]*http.Request) {
	t.Helper()
	var requests []*http.Request
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r)
		if status >= 300 && status < 400 {
			w.Header().Set("Location", "/v1/apps/other-app/machines")
		}
		if status != 0 {
			w.WriteHeader(status)
		}
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(server.Close)
	cfg, err := config.Parse([]byte(`
sources:
  fly: { type: fly, url: "`+server.URL+`", auth: { type: bearer, token: "FlyV1 fm2_test" } }
projects:
  shop:
    services:
      web:
        environments:
          staging:
            workloads: { source: fly, app: shop-web }
`), func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	connectors, err := NewConnectors(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(cfg, authz.New(cfg, nil), connectors, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.redactor = testService(t, `token=\S+`).redactor
	s.now = func() time.Time { return workloadRange.To }
	identity := &authz.Identity{Name: "agent", Limits: cfg.Limits, Grants: []identities.Grant{
		{Project: "shop", Environment: "staging", Capability: api.CapabilityWorkloads},
	}}
	return s, identity, &requests
}

func TestFlyMachinesAsWorkloads(t *testing.T) {
	s, identity, requests := fakeFlyService(t, 0, flyMachines)
	resp, err := s.Workloads(context.Background(), identity, "web", api.Window{Environment: "staging", Since: "1h"})
	if err != nil {
		t.Fatal(err)
	}
	if len(*requests) != 1 {
		t.Fatalf("requests = %d", len(*requests))
	}
	if r := (*requests)[0]; r.Method != http.MethodGet || r.URL.Path != "/v1/apps/shop-web/machines" || r.Header.Get("Authorization") != "Bearer FlyV1 fm2_test" {
		t.Errorf("request = %s %s, auth %q", r.Method, r.URL.Path, r.Header.Get("Authorization"))
	}
	data := resp.Data
	if len(data.Pods) != 2 || data.Pods[0].Name != "web-1" || data.Pods[1].Name != "web-2" {
		t.Fatalf("pods = %+v", data.Pods)
	}
	healthy := data.Pods[0]
	if !healthy.Ready || healthy.Phase != "started" || healthy.Node != "ams" || healthy.Owner != "ProcessGroup/app" || healthy.Started == nil {
		t.Errorf("healthy machine = %+v", healthy)
	}
	if c := healthy.Containers[0]; c.Image != "registry.fly.io/web:deployment-01" || c.Digest != flyDigest || c.State != "running" || !c.Ready {
		t.Errorf("healthy container = %+v", c)
	}
	failing := data.Pods[1]
	if failing.Ready || failing.Reason != "checks http critical" {
		t.Errorf("failing machine = %+v", failing)
	}
	c := failing.Containers[0]
	if c.Message != "http: [REDACTED] connection refused" || c.LastTermination == nil || c.LastTermination.Reason != "OOMKilled" || c.LastTermination.ExitCode != 137 {
		t.Errorf("failing container = %+v, termination %+v", c, c.LastTermination)
	}
	if problem := podProblem(failing, workloadRange); !strings.Contains(problem, "OOMKilled") {
		t.Errorf("problem = %q", problem)
	}
	if len(data.Rollouts) != 1 || data.Rollouts[0].Replicas != 2 || data.Rollouts[0].ReadyReplicas != 1 || data.Rollouts[0].Name != flyDigest {
		t.Errorf("rollouts = %+v", data.Rollouts)
	}
	// The start of web-1 is before the range; its update and the exit and start of web-2 are
	// in it, ordered by Machine on equal times.
	if len(data.Events) != 3 || data.Events[0].Object != "Machine/3d8d413b29d089" || data.Events[2].Object != "Machine/e2865013d1e183" {
		t.Fatalf("events = %+v", data.Events)
	}
	var warning *api.WorkloadEvent
	for i := range data.Events {
		if data.Events[i].Reason == "exit" {
			warning = &data.Events[i]
		}
	}
	if warning == nil || warning.Type != "Warning" || warning.Message != "stopped (flyd), exit code 137, OOM killed" {
		t.Errorf("exit event = %+v", warning)
	}
	if src := resp.Meta.Sources[0]; src.Kind != "fly" || src.URL != "https://fly.io/apps/shop-web/machines" {
		t.Errorf("source = %+v", src)
	}
}

func TestFlyNeverReturnsMachineConfig(t *testing.T) {
	s, identity, _ := fakeFlyService(t, 0, flyMachines)
	resp, err := s.Workloads(context.Background(), identity, "web", api.Window{Environment: "staging", Since: "1h"})
	if err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(resp)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"env-secret", "event-secret", "update-secret", "file-secret", "label-secret", "DATABASE_URL"} {
		if strings.Contains(string(out), secret) {
			t.Errorf("output contains %q: %s", secret, out)
		}
	}
}

func TestFlyErrors(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		code   api.ErrorCode
	}{
		{"unknown app", http.StatusNotFound, `{"error":"app not found"}`, api.CodeNotFound},
		{"rejected token", http.StatusUnauthorized, `{"error":"unauthorized"}`, api.CodeUpstreamError},
		{"not a machine list", 0, `[{"id": "../other"}]`, api.CodeUpstreamError},
		// The token covers every app of the organization: a redirect is not followed.
		{"redirect to another app", http.StatusFound, flyMachines, api.CodeUpstreamError},
		{"error echoing the request", http.StatusBadRequest, `{"error":"bad request","headers":{"Authorization":"Bearer FlyV1 fm2_test"},"env":"env-secret"}`, api.CodeUpstreamError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, identity, requests := fakeFlyService(t, tc.status, tc.body)
			_, err := s.Workloads(context.Background(), identity, "web", api.Window{Environment: "staging", Since: "1h"})
			if !isCode(err, tc.code) {
				t.Errorf("err = %v, want %s", err, tc.code)
			}
			if len(*requests) != 1 {
				t.Errorf("requests = %d, want 1", len(*requests))
			}
			if err != nil && (strings.Contains(err.Error(), "fm2_test") || strings.Contains(err.Error(), "env-secret")) {
				t.Errorf("error carries the response body: %v", err)
			}
		})
	}
}

func TestFlyExitUnderMonitorEvent(t *testing.T) {
	body := strings.Replace(flyMachines, `"request": {"exit_event": {"exit_code": 137, "oom_killed": true, "requested_stop": false}}`,
		`"request": {"MonitorEvent": {"exit_event": {"exit_code": 137, "oom_killed": true}}}`, 1)
	if body == flyMachines {
		t.Fatal("fixture has no exit_event to move")
	}
	s, identity, _ := fakeFlyService(t, 0, body)
	resp, err := s.Workloads(context.Background(), identity, "web", api.Window{Environment: "staging", Since: "1h"})
	if err != nil {
		t.Fatal(err)
	}
	if term := resp.Data.Pods[1].Containers[0].LastTermination; term == nil || term.Reason != "OOMKilled" || term.ExitCode != 137 {
		t.Errorf("termination = %+v", term)
	}
}

func TestFlyRedactsCheckOutputBeforeCut(t *testing.T) {
	// The URL credentials cross the cut: cut first, the "@" would be gone and the rule miss them.
	output := strings.Repeat("x", maxCheckOutput-40) + " postgres://app:check-secret-long-value@db:5432/app refused"
	body := strings.Replace(flyMachines, `"output": "token=abc connection refused"`, `"output": "`+output+`"`, 1)
	s, identity, _ := fakeFlyService(t, 0, body)
	resp, err := s.Workloads(context.Background(), identity, "web", api.Window{Environment: "staging", Since: "1h"})
	if err != nil {
		t.Fatal(err)
	}
	if msg := resp.Data.Pods[1].Containers[0].Message; strings.Contains(msg, "check-secret") || len(msg) > maxCheckOutput+len("…") {
		t.Errorf("message = %q", msg)
	}
}

func TestFlyIdleMachineIsNoProblem(t *testing.T) {
	stopped := func(reason string) api.Pod {
		pod := api.Pod{Name: "web-1", Phase: "stopped", Containers: []api.Container{{Name: "app", State: "terminated"}}}
		if reason != "" {
			pod.Containers[0].LastTermination = &api.Termination{Reason: reason, Finished: workloadRange.From.Add(-time.Hour)}
		}
		return pod
	}
	for _, pod := range []api.Pod{stopped(""), stopped("Completed"), {Name: "web-2", Phase: "suspended"}, {Name: "web-3", Phase: "created"}} {
		if problem := podProblem(pod, workloadRange); problem != "" {
			t.Errorf("%s %s: problem = %q", pod.Name, pod.Phase, problem)
		}
	}
	// A Machine left stopped by a crash before the range stays a problem.
	if problem := podProblem(stopped("Error"), workloadRange); problem == "" {
		t.Error("crashed machine: no problem")
	}
}

func TestFlyHasNoObjects(t *testing.T) {
	s, identity, requests := fakeFlyService(t, 0, flyMachines)
	_, err := s.Objects(context.Background(), identity, "web", "staging")
	if !isCode(err, api.CodeInvalidRequest) || len(*requests) != 0 {
		t.Errorf("err = %v, requests = %d", err, len(*requests))
	}
}
