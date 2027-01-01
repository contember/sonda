package query

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	ecstypes "github.com/aws/aws-sdk-go-v2/service/ecs/types"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/config"
	"github.com/contember/sonda/internal/connector/aws"
	"github.com/contember/sonda/internal/identities"
)

func TestECSTasksAsPods(t *testing.T) {
	const digest = "sha256:0994af66bd88ce73c84ee33852b7a81a8ddef37e5c55187df223fb06d3b6deff"
	started := workloadRange.From
	tasks := []ecstypes.Task{{
		TaskArn:      sdkaws.String("arn:aws:ecs:eu-central-1:123456789012:task/shop-prod/b2"),
		LastStatus:   sdkaws.String("RUNNING"),
		HealthStatus: ecstypes.HealthStatusUnknown,
		StartedAt:    &started,
		StartedBy:    sdkaws.String("ecs-svc/123"),
		Containers: []ecstypes.Container{
			{Name: sdkaws.String("app"), Image: sdkaws.String("registry.example/shop:abc"), ImageDigest: sdkaws.String(digest), LastStatus: sdkaws.String("RUNNING"), HealthStatus: ecstypes.HealthStatusUnknown},
			{Name: sdkaws.String("migrate"), Image: sdkaws.String("registry.example/shop:abc"), LastStatus: sdkaws.String("STOPPED"), ExitCode: sdkaws.Int32(1)},
		},
	}, {
		TaskArn:      sdkaws.String("arn:aws:ecs:eu-central-1:123456789012:task/shop-prod/a1"),
		LastStatus:   sdkaws.String("RUNNING"),
		HealthStatus: ecstypes.HealthStatusUnhealthy,
		Containers:   []ecstypes.Container{{Name: sdkaws.String("app"), LastStatus: sdkaws.String("PENDING")}},
	}}
	pods := ecsWorkloads{redactor: testService(t).redactor}.shapeTasks(tasks)
	if len(pods) != 2 || pods[0].Name != "a1" || pods[1].Name != "b2" {
		t.Fatalf("pods = %+v", pods)
	}
	if pods[0].Ready || pods[0].Containers[0].State != "waiting" || pods[0].Containers[0].Reason != "" {
		t.Errorf("unhealthy pending task = %+v", pods[0])
	}
	if problem := podProblem(pods[0], workloadRange); problem != "not ready, running" {
		t.Errorf("problem of a starting task = %q", problem)
	}
	b2 := pods[1]
	if !b2.Ready || b2.Phase != "RUNNING" || b2.Owner != "Deployment/ecs-svc/123" || b2.Started == nil {
		t.Errorf("running task = %+v", b2)
	}
	if c := b2.Containers[0]; c.Digest != digest || c.State != "running" || !c.Ready {
		t.Errorf("app container = %+v", c)
	}
	if c := b2.Containers[1]; c.State != "terminated" || c.Reason != "exit code 1" || c.Digest != "" {
		t.Errorf("stopped container = %+v", c)
	}
}

func TestECSRolloutsAndEvents(t *testing.T) {
	older, newer := workloadRange.From.Add(-time.Hour), workloadRange.From.Add(10*time.Minute)
	svc := ecstypes.Service{
		ServiceName: sdkaws.String("web"),
		Deployments: []ecstypes.Deployment{
			{Id: sdkaws.String("ecs-svc/1"), TaskDefinition: sdkaws.String("arn:aws:ecs:eu-central-1:123456789012:task-definition/shop-web:7"), CreatedAt: &older, DesiredCount: 2, RunningCount: 1, RolloutState: ecstypes.DeploymentRolloutStateCompleted},
			{Id: sdkaws.String("ecs-svc/2"), TaskDefinition: sdkaws.String("arn:aws:ecs:eu-central-1:123456789012:task-definition/shop-web:8"), CreatedAt: &newer, DesiredCount: 2, RunningCount: 1, RolloutState: ecstypes.DeploymentRolloutStateInProgress},
		},
		Events: []ecstypes.ServiceEvent{
			{CreatedAt: &newer, Message: sdkaws.String("(service web) token=abc has started 1 tasks")},
			{CreatedAt: &older, Message: sdkaws.String("(service web) has reached a steady state.")},
		},
	}
	rollouts := ecsRollouts(svc)
	if len(rollouts) != 2 || rollouts[0].Name != "ecs-svc/2" || rollouts[0].Revision != "shop-web:8" || rollouts[0].State != "IN_PROGRESS" || rollouts[0].Owner != "Service/web" {
		t.Errorf("rollouts = %+v", rollouts)
	}
	if rollouts[0].Images == nil || rollouts[0].Replicas != 2 || rollouts[0].ReadyReplicas != 1 {
		t.Errorf("newest rollout = %+v", rollouts[0])
	}
	events := ecsWorkloads{redactor: testService(t, `token=\S+`).redactor}.serviceEvents(svc, workloadRange)
	if len(events) != 1 || events[0].Object != "Service/web" || events[0].Message != "(service web) [REDACTED] has started 1 tasks" || events[0].Count != 1 {
		t.Errorf("events = %+v", events)
	}
}

const ecsARN = "arn:aws:ecs:eu-central-1:123456789012:"

// ecsTask is a task of service web as the ECS API returns it, with fields added or replaced.
func ecsTask(id, desired, last string, fields map[string]any) map[string]any {
	task := map[string]any{
		"taskArn": ecsARN + "task/shop-prod/" + id, "clusterArn": ecsARN + "cluster/shop-prod", "group": "service:web",
		"taskDefinitionArn": ecsARN + "task-definition/shop-web:7", "startedBy": "ecs-svc/1", "desiredStatus": desired, "lastStatus": last,
	}
	for k, v := range fields {
		task[k] = v
	}
	return task
}

// ecsService serves one ECS service with the tasks ListTasks names for each desired status.
// DescribeTasks returns them as they are in the list asked for last, so a task can be in both
// with its state at that time.
func ecsService(t *testing.T, running, stopped []map[string]any) (*Service, *authz.Identity) {
	t.Helper()
	var mu sync.Mutex
	listed, runningDescribed := running, len(running) == 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			DesiredStatus string `json:"desiredStatus"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			t.Errorf("request body: %v", err)
		}
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		mu.Lock()
		defer mu.Unlock()
		switch target := r.Header.Get("X-Amz-Target"); {
		case strings.HasSuffix(target, ".DescribeServices"):
			json.NewEncoder(w).Encode(map[string]any{"services": []any{map[string]any{"serviceName": "web", "clusterArn": ecsARN + "cluster/shop-prod"}}})
		case strings.HasSuffix(target, ".ListTasks"):
			listed = running
			if in.DesiredStatus == "STOPPED" {
				listed = stopped
				if !runningDescribed {
					t.Error("stopped tasks listed before the running ones were read: a task that stops meanwhile is lost")
				}
			}
			arns := []any{}
			for _, task := range listed {
				arns = append(arns, task["taskArn"])
			}
			json.NewEncoder(w).Encode(map[string]any{"taskArns": arns})
		case strings.HasSuffix(target, ".DescribeTasks"):
			runningDescribed = true
			json.NewEncoder(w).Encode(map[string]any{"tasks": listed})
		default:
			t.Errorf("unexpected call %s", target)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	t.Cleanup(server.Close)
	cfg, err := config.Parse([]byte(`
redact: ['token=\S+']
sources:
  aws: { type: aws, region: eu-central-1 }
projects:
  shop:
    services:
      web:
        environments:
          production:
            workloads: { source: aws, cluster: shop-prod, service: web }
`), func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	sdk := sdkaws.Config{
		Region:           "eu-central-1",
		Credentials:      credentials.NewStaticCredentialsProvider("AKIDTEST", "secret", ""),
		BaseEndpoint:     sdkaws.String(server.URL),
		RetryMaxAttempts: 1,
	}
	s, err := New(cfg, authz.New(cfg, nil), Connectors{AWS: map[string]*aws.Client{"aws": aws.New(cfg.Sources["aws"], sdk)}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return s, &authz.Identity{Name: "agent", Limits: config.DefaultLimits, Grants: []identities.Grant{
		{Project: "shop", Environment: "production", Capability: api.CapabilityWorkloads},
	}}
}

func TestECSStoppedTasks(t *testing.T) {
	const stoppedAt = 1763800000
	s, identity := ecsService(t, []map[string]any{
		ecsTask("run", "RUNNING", "RUNNING", nil),
		// Listed as running, told to stop before it was described.
		ecsTask("late", "STOPPED", "DEPROVISIONING", nil),
		// Still running when it was read, stopped in the later list.
		ecsTask("oom", "RUNNING", "RUNNING", nil),
	}, []map[string]any{
		ecsTask("deploy", "STOPPED", "STOPPED", map[string]any{
			"stoppedAt": stoppedAt, "stopCode": "ServiceSchedulerInitiated", "stoppedReason": "Scaling activity initiated by token=abc",
			"containers": []any{map[string]any{"name": "app", "exitCode": 0}},
		}),
		ecsTask("oom", "STOPPED", "STOPPED", map[string]any{
			"startedAt": stoppedAt, "stoppedAt": stoppedAt + 60, "stopCode": "EssentialContainerExited", "stoppedReason": "Essential container in task exited",
			"containers": []any{
				map[string]any{"name": "app", "exitCode": 137, "reason": "OutOfMemoryError: Container killed due to memory usage token=abc"},
				map[string]any{"name": "sidecar"},
			},
		}),
	})
	window := api.Window{Environment: "production"}
	resp, err := s.Workloads(context.Background(), identity, "web", window)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Data.Pods) != 1 || resp.Data.Pods[0].Name != "run" || resp.Meta.Truncated {
		t.Errorf("pods = %+v, truncated = %v", resp.Data.Pods, resp.Meta.Truncated)
	}
	for _, path := range []string{"data.stoppedTasks[].reason", "data.stoppedTasks[].containers[].reason"} {
		if !slices.Contains(resp.Meta.Untrusted, path) {
			t.Errorf("untrusted = %v, want %s", resp.Meta.Untrusted, path)
		}
	}
	stopped := resp.Data.StoppedTasks
	if len(stopped) != 3 || stopped[0].Name != "late" || stopped[1].Name != "oom" || stopped[2].Name != "deploy" {
		t.Fatalf("stopped tasks = %+v", stopped)
	}
	if late := stopped[0]; late.Phase != "DEPROVISIONING" || late.Stopped != nil {
		t.Errorf("stopping task = %+v", late)
	}
	oom := stopped[1]
	if oom.StopCode != "EssentialContainerExited" || oom.Reason != "Essential container in task exited" || oom.Revision != "shop-web:7" ||
		oom.Owner != "Deployment/ecs-svc/1" || oom.Started == nil || oom.Stopped == nil || oom.Stopped.Unix() != stoppedAt+60 {
		t.Errorf("task out of memory = %+v", oom)
	}
	if app := oom.Containers[0]; app.ExitCode == nil || *app.ExitCode != 137 || app.Reason != "OutOfMemoryError: Container killed due to memory usage [REDACTED]" {
		t.Errorf("container out of memory = %+v", app)
	}
	if sidecar := oom.Containers[1]; sidecar.ExitCode != nil {
		t.Errorf("container without an exit code = %+v", sidecar)
	}
	deploy := stopped[2]
	if code := deploy.Containers[0].ExitCode; deploy.Reason != "Scaling activity initiated by [REDACTED]" || code == nil || *code != 0 {
		t.Errorf("task stopped by a deploy = %+v", deploy)
	}

	summary, err := s.WorkloadSummary(context.Background(), identity, "web", window)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Pods != 1 || summary.Ready != 1 || len(summary.Problems) != 0 || summary.Warnings != 0 {
		t.Errorf("stopped tasks change the summary of a healthy service: %+v", summary)
	}
}

func TestECSStoppedTasksKeepTheNewest(t *testing.T) {
	var tasks []map[string]any
	for i := range maxStoppedTasks + 1 {
		id := fmt.Sprintf("t%02d", i)
		tasks = append(tasks, ecsTask(id, "STOPPED", "STOPPED", map[string]any{"stoppedAt": 1763800000 + i}))
	}
	s, identity := ecsService(t, nil, tasks)
	resp, err := s.Workloads(context.Background(), identity, "web", api.Window{Environment: "production"})
	if err != nil {
		t.Fatal(err)
	}
	stopped := resp.Data.StoppedTasks
	if len(stopped) != maxStoppedTasks || stopped[0].Name != fmt.Sprintf("t%02d", maxStoppedTasks) || !resp.Meta.Truncated {
		t.Errorf("stopped = %d, newest %s, truncated = %v", len(stopped), stopped[0].Name, resp.Meta.Truncated)
	}
}

func TestECSWithoutStoppedTasksReturnsAnEmptyList(t *testing.T) {
	s, identity := ecsService(t, []map[string]any{ecsTask("run", "RUNNING", "RUNNING", nil)}, nil)
	resp, err := s.Workloads(context.Background(), identity, "web", api.Window{Environment: "production"})
	if err != nil {
		t.Fatal(err)
	}
	if encoded, err := json.Marshal(resp.Data); err != nil || !strings.Contains(string(encoded), `"stoppedTasks":[]`) {
		t.Errorf("data = %s, err = %v", encoded, err)
	}
}
