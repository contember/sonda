package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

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
	want := `{"requester":false,"targets":[{"project":"api","environment":"production","services":["api"],"granted":["logs"]}],"requests":[]}`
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
	if !list.Data.Requester || i < 0 || !slices.Equal(list.Data.Targets[i].Requestable, []api.Capability{api.CapabilityLogs}) || len(list.Data.Targets[i].Granted) != 0 {
		t.Errorf("with the role: %+v", list.Data)
	}
	// The role opens names only.
	var refused api.ErrorResponse
	for _, path := range []string{"/v1/services/billing/overview", "/v1/services/billing/logs/fields"} {
		if status := env.call(t, "single-token", "GET", path, nil, &refused); status != http.StatusNotFound {
			t.Errorf("GET %s with the role: status %d", path, status)
		}
	}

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
