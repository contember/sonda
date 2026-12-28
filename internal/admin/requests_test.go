package admin

import (
	"context"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/identities"
	"github.com/contember/sonda/internal/store"
)

// asBreakGlass signs in with the admin token in a browser of its own.
func (e *testEnv) asBreakGlass(t *testing.T) *testEnv {
	t.Helper()
	other := *e
	jar, _ := cookiejar.New(nil)
	other.client = &http.Client{Jar: jar, CheckRedirect: e.client.CheckRedirect}
	other.login(t)
	return &other
}

// redirectOf posts the form and returns where the answer leads, empty when it is a page.
func (e *testEnv) redirectOf(t *testing.T, path string, form url.Values) string {
	t.Helper()
	resp, err := e.client.PostForm(e.server.URL+path, form)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.Header.Get("Location")
}

func (e *testEnv) requests(t *testing.T, name string) []store.AccessRequest {
	t.Helper()
	list, err := e.store.AccessRequestsOf(context.Background(), name, 100)
	if err != nil {
		t.Fatal(err)
	}
	return list
}

func (e *testEnv) identity(t *testing.T, name string) identities.Identity {
	t.Helper()
	identity, err := e.store.Get(context.Background(), name)
	if err != nil {
		t.Fatal(err)
	}
	return identity
}

var apiLogs = identities.Grant{Project: "api", Environment: "production", Capability: api.CapabilityLogs}

func askForAlerts(days string) url.Values {
	return url.Values{"project": {"api"}, "environment": {"production"}, "capability": {"alerts"}, "days": {days}, "reason": {"on call"}}
}

func TestOnlyARequesterSeesTheCatalogueAndRequests(t *testing.T) {
	env, idp := newSignInEnv(t)
	env.addPerson(t, "alice", "principal-alice", false, apiLogs)
	idp.SignIn("principal-alice", "alice@example.com")
	env.signIn(t)
	admin := env.asBreakGlass(t)

	for _, path := range []string{"/admin/me/access", "/admin/me/access/request?project=api&environment=production"} {
		if status, body := env.get(t, path); status != http.StatusSeeOther || strings.Contains(body, "worker") {
			t.Errorf("GET %s without the role: status %d\n%s", path, status, body)
		}
	}
	if to := env.redirectOf(t, "/admin/me/access/request", askForAlerts("0")); to != "/admin/me" || len(env.requests(t, "alice")) != 0 {
		t.Errorf("a request without the role: to %q, stored %+v", to, env.requests(t, "alice"))
	}
	if _, body := env.get(t, "/admin/me"); strings.Contains(body, "worker") || strings.Contains(body, "/admin/me/access") {
		t.Errorf("my access names what the person may not read:\n%s", body)
	}
	if status, _ := env.post(t, "/admin/identities/alice/requester", url.Values{"requester": {"on"}}); status != http.StatusForbidden {
		t.Errorf("a person gave themselves the role: status %d", status)
	}

	before := env.identity(t, "alice").ActiveGrants()
	admin.post(t, "/admin/identities/alice/requester", url.Values{"requester": {"on"}})
	_, body := env.get(t, "/admin/me/access")
	if !strings.Contains(body, "worker") || !strings.Contains(body, `<span class="pill">data</span>`) || strings.Contains(body, "app=") || strings.Contains(body, "loki") {
		t.Errorf("catalogue:\n%s", body)
	}
	if after := env.identity(t, "alice").ActiveGrants(); !slices.Equal(before, after) {
		t.Errorf("the role changed what the identity may read: %+v", after)
	}

	// The identity in the form must not matter.
	form := askForAlerts("0")
	form.Set("identity", "bob")
	if to := env.redirectOf(t, "/admin/me/access/request", form); to != "/admin/me" {
		t.Fatalf("request: to %q", to)
	}
	if got := env.requests(t, "alice"); len(got) != 1 || got[0].ViaToken || got[0].Reason != "on call" || !slices.Equal(got[0].Capabilities, []api.Capability{api.CapabilityAlerts}) {
		t.Fatalf("stored %+v", got)
	}
	if status, body := env.post(t, "/admin/me/access/request", askForAlerts("0")); status != http.StatusUnprocessableEntity || !strings.Contains(body, "already waiting") {
		t.Errorf("second request: status %d\n%s", status, body)
	}

	admin.post(t, "/admin/identities/alice/requester", nil)
	if status, _ := env.get(t, "/admin/me/access"); status != http.StatusSeeOther {
		t.Errorf("catalogue after the role was taken: status %d", status)
	}
}

func TestRejectsInvalidAccessRequests(t *testing.T) {
	env, idp := newSignInEnv(t)
	env.addPerson(t, "alice", "principal-alice", false, apiLogs)
	if err := env.store.SetRequester(context.Background(), "alice", true); err != nil {
		t.Fatal(err)
	}
	idp.SignIn("principal-alice", "alice@example.com")
	env.signIn(t)
	for name, change := range map[string]url.Values{
		"data":               {"capability": {"data"}},
		"everything":         {"capability": {"*"}},
		"server-wide":        {"capability": {"handshake"}},
		"not configured":     {"capability": {"traces"}},
		"already granted":    {"capability": {"logs"}},
		"no capability":      {"capability": {}},
		"no reason":          {"reason": {"  "}},
		"long reason":        {"reason": {strings.Repeat("a", 1001)}},
		"undocumented days":  {"days": {"8"}},
		"every project":      {"project": {"*"}},
		"control characters": {"reason": {"on\x1b[2Jcall"}},
		"reordered text":     {"reason": {"on \u202ecall"}},
		"unknown env":        {"environment": {"*"}},
		"unparsable request": {"days": {"soon"}},
	} {
		t.Run(name, func(t *testing.T) {
			form := askForAlerts("7")
			for key, values := range change {
				form[key] = values
			}
			want := http.StatusUnprocessableEntity
			switch name {
			case "every project", "unknown env":
				want = http.StatusSeeOther // back to the catalogue
			case "unparsable request":
				want = http.StatusBadRequest
			}
			if status, body := env.post(t, "/admin/me/access/request", form); status != want {
				t.Errorf("status %d, want %d\n%s", status, want, body)
			}
			if got := env.requests(t, "alice"); len(got) != 0 {
				t.Errorf("stored %+v", got)
			}
		})
	}
	// The form the cases change is valid, and a line break counts as one character.
	form := askForAlerts("7")
	form.Set("reason", strings.Repeat("a", 998)+"\r\nb")
	if to := env.redirectOf(t, "/admin/me/access/request", form); to != "/admin/me" || len(env.requests(t, "alice")) != 1 {
		t.Errorf("valid request: to %q", to)
	}
}

func TestDecidingARequest(t *testing.T) {
	setup := func(t *testing.T, days string) (person, admin *testEnv) {
		t.Helper()
		env, idp := newSignInEnv(t)
		env.addPerson(t, "alice", "principal-alice", false, apiLogs)
		if err := env.store.SetRequester(context.Background(), "alice", true); err != nil {
			t.Fatal(err)
		}
		idp.SignIn("principal-alice", "alice@example.com")
		env.signIn(t)
		if to := env.redirectOf(t, "/admin/me/access/request", askForAlerts(days)); to != "/admin/me" {
			t.Fatalf("request: to %q", to)
		}
		return env, env.asBreakGlass(t)
	}
	alerts := identities.Grant{Project: "api", Environment: "production", Capability: api.CapabilityAlerts}

	t.Run("a person cannot decide", func(t *testing.T) {
		person, _ := setup(t, "0")
		for _, path := range []string{"/admin/requests/1/approve", "/admin/requests/1/refuse"} {
			if status, _ := person.post(t, path, url.Values{"capability": {"alerts"}, "days": {"0"}, "refusal": {"no"}}); status != http.StatusForbidden {
				t.Errorf("POST %s: status %d", path, status)
			}
		}
		if status, _ := person.get(t, "/admin/requests/1"); status != http.StatusForbidden {
			t.Errorf("GET: status %d", status)
		}
		if got := person.identity(t, "alice").ActiveGrants(); !slices.Equal(got, []identities.Grant{apiLogs}) {
			t.Errorf("grants %+v", got)
		}
	})
	t.Run("permanent", func(t *testing.T) {
		person, admin := setup(t, "0")
		if to := admin.redirectOf(t, "/admin/requests/1/approve", url.Values{"capability": {"alerts"}, "days": {"0"}}); to != "/admin/requests" {
			t.Fatalf("approve: to %q", to)
		}
		if got := storedGrants(t, person, "alice"); !slices.Contains(got, alerts) {
			t.Errorf("grants %+v", got)
		}
		if _, body := person.get(t, "/admin/me"); !strings.Contains(body, "approved") {
			t.Errorf("my access:\n%s", body)
		}
		records, err := person.store.ListAudit(context.Background(), store.AuditFilter{Limit: 100})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(records, func(r store.AuditRecord) bool {
			return r.Identity == breakGlassIdentity && r.Queries == "approved for alice: access request 1: alerts of api in production, permanent"
		}) {
			t.Errorf("audit %+v", records)
		}
	})
	t.Run("shortened, then ended", func(t *testing.T) {
		person, admin := setup(t, "0")
		admin.post(t, "/admin/requests/1/approve", url.Values{"capability": {"alerts"}, "days": {"7"}})
		got := person.identity(t, "alice")
		if !slices.Equal(got.Grants, []identities.Grant{apiLogs}) || len(got.TimedGrants) != 1 || got.TimedGrants[0].Grant != alerts {
			t.Fatalf("identity %+v", got)
		}
		if left := time.Until(got.TimedGrants[0].ExpiresAt); left < 167*time.Hour || left > 168*time.Hour {
			t.Errorf("ends in %s", left)
		}
		if _, body := admin.get(t, "/admin/identities/alice"); !strings.Contains(body, "Opens 2 service environments today.") {
			t.Errorf("identity page:\n%s", body)
		}
		if _, body := person.get(t, "/admin/me"); !strings.Contains(body, "temporary") {
			t.Errorf("my access:\n%s", body)
		}
		admin.post(t, "/admin/identities/alice/timed/end", url.Values{"grant": {grantValue(alerts)}})
		if got := person.identity(t, "alice"); len(got.TimedGrants) != 0 {
			t.Errorf("after ending it: %+v", got.TimedGrants)
		}
		// Ending what is not there is not recorded as done.
		admin.post(t, "/admin/identities/alice/timed/end", url.Values{"grant": {grantValue(alerts)}})
		records, err := person.store.ListAudit(context.Background(), store.AuditFilter{Limit: 1})
		if err != nil || records[0].Path != "/admin/identities/alice/timed/end" || records[0].Queries != "" {
			t.Errorf("audit %+v, %v", records, err)
		}
	})
	t.Run("never more than was asked", func(t *testing.T) {
		person, admin := setup(t, "7")
		for name, form := range map[string]url.Values{
			"another capability": {"capability": {"alerts", "logs"}, "days": {"7"}},
			"data":               {"capability": {"data"}, "days": {"7"}},
			"longer":             {"capability": {"alerts"}, "days": {"30"}},
			"permanent":          {"capability": {"alerts"}, "days": {"0"}},
			"nothing":            {"days": {"7"}},
		} {
			if status, body := admin.post(t, "/admin/requests/1/approve", form); status != http.StatusUnprocessableEntity {
				t.Errorf("%s: status %d\n%s", name, status, body)
			}
		}
		if got := person.identity(t, "alice").ActiveGrants(); !slices.Equal(got, []identities.Grant{apiLogs}) {
			t.Errorf("grants %+v", got)
		}
	})
	t.Run("refused, decided once", func(t *testing.T) {
		person, admin := setup(t, "7")
		if status, _ := admin.post(t, "/admin/requests/1/refuse", url.Values{"refusal": {" "}}); status != http.StatusUnprocessableEntity {
			t.Errorf("refused without a reason: status %d", status)
		}
		admin.post(t, "/admin/requests/1/refuse", url.Values{"refusal": {"not your team"}})
		if _, body := person.get(t, "/admin/me"); !strings.Contains(body, "not your team") {
			t.Errorf("my access:\n%s", body)
		}
		if status, body := admin.post(t, "/admin/requests/1/approve", url.Values{"capability": {"alerts"}, "days": {"7"}}); status != http.StatusUnprocessableEntity || !strings.Contains(body, "already decided") {
			t.Errorf("approved after the refusal: status %d\n%s", status, body)
		}
		if got := person.identity(t, "alice").ActiveGrants(); !slices.Equal(got, []identities.Grant{apiLogs}) {
			t.Errorf("grants %+v", got)
		}
	})
	t.Run("no longer configured", func(t *testing.T) {
		person, admin := setup(t, "7")
		delete(person.cfg.Projects["api"].Services, "worker")
		if status, body := admin.post(t, "/admin/requests/1/approve", url.Values{"capability": {"alerts"}, "days": {"7"}}); status != http.StatusUnprocessableEntity || !strings.Contains(body, "no longer configured") {
			t.Errorf("status %d\n%s", status, body)
		}
		if got := person.identity(t, "alice").ActiveGrants(); !slices.Equal(got, []identities.Grant{apiLogs}) {
			t.Errorf("grants %+v", got)
		}
	})
}

func TestEditingAGrantKeepsATimedOneTimed(t *testing.T) {
	env, _ := newSignInEnv(t)
	env.addPerson(t, "alice", "principal-alice", false, apiLogs)
	ctx := context.Background()
	id, err := env.store.CreateAccessRequest(ctx, store.AccessRequest{Identity: "alice", Project: "api", Environment: "production", Capabilities: []api.Capability{api.CapabilityAlerts}, DurationDays: 7, Reason: "x", CreatedAt: time.Now()}, 1)
	if err != nil {
		t.Fatal(err)
	}
	request, err := env.store.AccessRequest(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if err := env.store.ApproveAccessRequest(ctx, request, store.AccessApproval{Capabilities: request.Capabilities, DurationDays: 7, By: "x", At: time.Now()}); err != nil {
		t.Fatal(err)
	}
	admin := env.asBreakGlass(t)
	status, page := admin.get(t, "/admin/identities/alice/grants/edit?c=logs&e=production")
	if status != http.StatusOK || strings.Contains(page, `value="alerts" checked`) {
		t.Errorf("edit form: status %d\n%s", status, page)
	}
	every := identities.Grant{Project: "api", Environment: "production", Capability: identities.AnyCapability}
	if to := admin.redirectOf(t, "/admin/identities/alice/grants", url.Values{"form": {"edit"}, "remove": {grantValue(apiLogs)}, "project": {"api"}, "environment": {"production"}, "capability": {"*"}}); to != "/admin/identities/alice" {
		t.Errorf("save: to %q", to)
	}
	got := env.identity(t, "alice")
	if !slices.Equal(got.Grants, []identities.Grant{every}) || len(got.TimedGrants) != 1 {
		t.Errorf("identity %+v", got)
	}
}
