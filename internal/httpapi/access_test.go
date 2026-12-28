package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/store"
)

func TestAccessListAndRequest(t *testing.T) {
	env := newTestEnv(t)
	st, err := store.Open(env.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var list api.Response[api.Access]
	if status := env.call(t, "single-token", "GET", "/v1/access", nil, &list); status != http.StatusOK {
		t.Fatalf("list: status %d", status)
	}
	raw, _ := json.Marshal(list.Data)
	want := `{"requester":false,"targets":[{"project":"api","environment":"production","services":["api"],"capabilities":["logs"],"granted":["logs"]}],"requests":[]}`
	if string(raw) != want {
		t.Errorf("without the role:\n got %s\nwant %s", raw, want)
	}

	ask := func(project string) map[string]any {
		return map[string]any{"project": project, "environment": "production", "capabilities": []string{"logs"}, "reason": "on call", "days": 7}
	}
	// Without the role, a project that exists answers as one that does not.
	var existing, unknown api.ErrorResponse
	a := env.call(t, "single-token", "POST", "/v1/access/requests", ask("billing"), &existing)
	b := env.call(t, "single-token", "POST", "/v1/access/requests", ask("nothing"), &unknown)
	if a != http.StatusNotFound || a != b || existing != unknown {
		t.Errorf("existing: %d %+v, unknown: %d %+v", a, existing, b, unknown)
	}
	if status := env.call(t, "single-token", "GET", "/v1/access?project=billing", nil, &existing); status != http.StatusNotFound {
		t.Errorf("list of a project that is not granted: status %d", status)
	}

	if err := st.SetRequester(context.Background(), "single", true); err != nil {
		t.Fatal(err)
	}
	env.call(t, "single-token", "GET", "/v1/access", nil, &list)
	i := slices.IndexFunc(list.Data.Targets, func(target api.AccessTarget) bool { return target.Project == "billing" })
	if !list.Data.Requester || i < 0 || !slices.Equal(list.Data.Targets[i].Requestable, []api.Capability{api.CapabilityLogs}) || len(list.Data.Targets[i].Granted) != 0 || !slices.Equal(list.Data.Targets[i].Capabilities, []api.Capability{api.CapabilityLogs}) {
		t.Errorf("with the role: %+v", list.Data)
	}
	var refused api.ErrorResponse
	forOther := ask("billing")
	forOther["identity"] = "other"
	if status := env.call(t, "single-token", "POST", "/v1/access/requests", forOther, &refused); status != http.StatusBadRequest {
		t.Errorf("request naming an identity: status %d", status)
	}
	var created api.Response[api.AccessRequest]
	if status := env.call(t, "single-token", "POST", "/v1/access/requests", ask("billing"), &created); status != http.StatusOK || created.Data.Status != api.AccessPending {
		t.Fatalf("request: status %d, %+v", status, created)
	}
	stored, err := st.AccessRequestsOf(context.Background(), "single", 10)
	if err != nil || len(stored) != 1 || !stored[0].ViaToken || stored[0].ID != created.Data.ID {
		t.Errorf("stored %+v, %v", stored, err)
	}
	if status := env.call(t, "single-token", "GET", "/v1/services/billing", nil, &refused); status != http.StatusNotFound {
		t.Errorf("a waiting request opened the service: status %d", status)
	}
	env.call(t, "single-token", "GET", "/v1/access?project=api", nil, &list)
	if len(list.Data.Requests) != 0 || len(list.Data.Targets) != 1 {
		t.Errorf("only project api: %+v", list.Data)
	}
	var others api.Response[api.Access]
	env.call(t, "fine-token", "GET", "/v1/access", nil, &others)
	if len(others.Data.Requests) != 0 {
		t.Errorf("another identity sees the request: %+v", others.Data.Requests)
	}
	records, err := st.ListAudit(context.Background(), store.AuditFilter{Identity: "single", Limit: 100})
	if err != nil || !slices.ContainsFunc(records, func(r store.AuditRecord) bool {
		return strings.HasSuffix(r.Queries, "logs of billing in production, 7 days") && r.Status == http.StatusOK
	}) {
		t.Errorf("audit %+v, %v", records, err)
	}
}

func TestTimedAccessOpensAndEnds(t *testing.T) {
	env := newTestEnv(t)
	st, err := store.Open(env.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	// The grant is approved so long ago that it ends in three seconds.
	approvedAt := time.Now().Add(-7*24*time.Hour + 3*time.Second)
	id, err := st.CreateAccessRequest(ctx, store.AccessRequest{Identity: "single", Project: "billing", Environment: "production", Capabilities: []api.Capability{api.CapabilityLogs}, DurationDays: 7, Reason: "x", CreatedAt: approvedAt}, 1)
	if err != nil {
		t.Fatal(err)
	}
	request, err := st.AccessRequest(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	describe := func() int { return env.call(t, "single-token", "GET", "/v1/services/billing", nil, nil) }
	if status := describe(); status != http.StatusNotFound {
		t.Errorf("before the approval: status %d", status)
	}
	if err := st.ApproveAccessRequest(ctx, request, store.AccessApproval{Capabilities: request.Capabilities, DurationDays: 7, By: "x", At: approvedAt}); err != nil {
		t.Fatal(err)
	}
	if status := describe(); status != http.StatusOK {
		t.Errorf("while it lasts: status %d", status)
	}
	time.Sleep(time.Until(approvedAt.Add(7*24*time.Hour)) + 10*time.Millisecond)
	if status := describe(); status != http.StatusNotFound {
		t.Errorf("after its end: status %d", status)
	}
}

func TestRequesterRoleOpensNamesOnly(t *testing.T) {
	env := newTestEnv(t)
	st, err := store.Open(env.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.SetRequester(context.Background(), "single", true); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"", "/overview", "/errors", "/metrics", "/logs/fields", "/data/schema"} {
		if status := env.call(t, "single-token", "GET", "/v1/services/billing"+path, nil, nil); status != http.StatusNotFound {
			t.Errorf("GET %s: status %d", path, status)
		}
	}
}
