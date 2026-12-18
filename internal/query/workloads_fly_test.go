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
               "request": {"config": {"env": {"DATABASE_URL": "postgres://event-secret@db"}}}}]},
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
	// The start of web-1 is before the range; the exit and start of web-2 are in it.
	if len(data.Events) != 2 || data.Events[0].Object != "Machine/3d8d413b29d089" {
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
	for _, secret := range []string{"env-secret", "event-secret", "file-secret", "label-secret", "DATABASE_URL"} {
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
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, identity, _ := fakeFlyService(t, tc.status, tc.body)
			_, err := s.Workloads(context.Background(), identity, "web", api.Window{Environment: "staging", Since: "1h"})
			if !isCode(err, tc.code) {
				t.Errorf("err = %v, want %s", err, tc.code)
			}
		})
	}
}

func TestFlyHasNoObjects(t *testing.T) {
	s, identity, requests := fakeFlyService(t, 0, flyMachines)
	_, err := s.Objects(context.Background(), identity, "web", "staging")
	if !isCode(err, api.CodeInvalidRequest) || len(*requests) != 0 {
		t.Errorf("err = %v, requests = %d", err, len(*requests))
	}
}
