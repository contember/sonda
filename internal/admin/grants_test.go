package admin

import (
	"context"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/identities"
	"github.com/contember/sonda/internal/store"
)

// newProjectsEnv configures five projects with logs and metrics in production; alpha also
// has stage, and alpha-web data.
func newProjectsEnv(t *testing.T) *testEnv {
	t.Helper()
	yaml := `
admin:
  token: ` + adminToken + `
sources:
  loki: { type: loki, url: "http://loki:3100" }
  prom: { type: prometheus, url: "http://prom:9090" }
  content: { type: contember, url: "http://engine:4000", auth: { type: bearer, token: t } }
projects:
`
	for _, p := range []string{"alpha", "bravo", "charlie", "delta", "echo"} {
		yaml += `  ` + p + `:
    services:
      ` + p + `-web:
        environments:
          production:
            logs: { source: loki, selector: '{app="` + p + `"}' }
            metrics: { source: prom, selector: '{job="` + p + `"}' }
`
		if p == "alpha" {
			yaml += `            data: { source: content, project: alpha }
          stage:
            logs: { source: loki, selector: '{app="alpha", env="stage"}' }
`
		}
	}
	return newTestEnvConfig(t, yaml)
}

func projectGrant(project, env string, capability api.Capability) identities.Grant {
	return identities.Grant{Project: project, Environment: env, Capability: capability}
}

func createWithGrants(t *testing.T, env *testEnv, name string, grants ...identities.Grant) {
	t.Helper()
	form := url.Values{"name": {name}}
	for _, g := range grants {
		form.Add("grant", grantValue(g))
	}
	if status, body := env.post(t, "/admin/identities", form); status != http.StatusOK {
		t.Fatalf("create %s: status %d\n%s", name, status, body)
	}
}

func TestGrantsViewGroupsRules(t *testing.T) {
	env := newProjectsEnv(t)
	h := &Handler{cfg: env.cfg}
	logsEverywhere := projectGrant(identities.Wildcard, "production", api.CapabilityLogs)
	data := identities.Grant{Service: "alpha-web", Environment: "production", Capability: api.CapabilityData}
	stored := []identities.Grant{
		projectGrant("alpha", "production", api.CapabilityMetrics),
		projectGrant("alpha", "production", api.CapabilityLogs),
		projectGrant("bravo", "production", api.CapabilityLogs),
		projectGrant("bravo", "production", api.CapabilityMetrics),
		projectGrant("charlie", "production", api.CapabilityLogs),
		logsEverywhere,
		projectGrant("gone", "production", api.CapabilityLogs),
		data,
		{Capability: api.CapabilityHandshake},
	}
	v := h.grantsView(stored)

	type row struct {
		any      bool
		projects string
		env      string
		caps     string
		covered  string
	}
	var got []row
	for _, r := range v.Rules {
		var caps []string
		for _, c := range r.Capabilities {
			caps = append(caps, string(c))
		}
		got = append(got, row{r.AnyProject, strings.Join(r.Projects, ","), r.Environment, strings.Join(caps, ","), strings.Join(r.CoveredBy, ",")})
	}
	// The * rule leads and stays apart from charlie, which has the same capability and
	// environment; charlie's grant is already covered by it, alpha's and bravo's metrics are not.
	want := []row{
		{any: true, env: "production", caps: "logs"},
		{projects: "alpha,bravo", env: "production", caps: "logs,metrics"},
		{projects: "charlie", env: "production", caps: "logs", covered: "* / production / logs"},
	}
	if !slices.Equal(got, want) {
		t.Errorf("rules = %+v\nwant %+v", got, want)
	}
	if n := len(v.Rules[1].Values); n != 4 {
		t.Errorf("alpha and bravo rule has %d grant values, want 4", n)
	}
	if v.Rules[0].Covers != 5 || v.Rules[1].Covers != 2 {
		t.Errorf("covers = %d and %d, want 5 and 2", v.Rules[0].Covers, v.Rules[1].Covers)
	}
	if len(v.Data) != 1 || v.Data[0].Value != grantValue(data) || !v.Handshake {
		t.Errorf("data = %+v, handshake = %v", v.Data, v.Handshake)
	}
	if len(v.Stale) != 1 || v.Stale[0].Name != "gone / production / logs" {
		t.Errorf("stale = %+v", v.Stale)
	}
	// Every stored grant is shown exactly once: in a rule, as data, as handshake or as stale.
	var shown []string
	for _, r := range v.Rules {
		shown = append(shown, r.Values...)
	}
	for _, d := range v.Data {
		shown = append(shown, d.Value)
	}
	for _, g := range v.Stale {
		shown = append(shown, g.Value)
	}
	if v.Handshake {
		shown = append(shown, grantValue(identities.Grant{Capability: api.CapabilityHandshake}))
	}
	var storedValues []string
	for _, g := range stored {
		storedValues = append(storedValues, grantValue(g))
	}
	slices.Sort(shown)
	slices.Sort(storedValues)
	if !slices.Equal(shown, storedValues) {
		t.Errorf("shown grants = %v\nwant %v", shown, storedValues)
	}
}

func TestCoveredByIgnoresTheRulesOwnGrants(t *testing.T) {
	env := newProjectsEnv(t)
	h := &Handler{cfg: env.cfg}
	// alpha's rule holds both grants; only the * grant outside it covers it.
	v := h.grantsView([]identities.Grant{
		projectGrant("alpha", "production", api.CapabilityLogs),
		projectGrant("alpha", "production", identities.AnyCapability),
		projectGrant(identities.Wildcard, "production", identities.AnyCapability),
	})
	i := slices.IndexFunc(v.Rules, func(r grantRule) bool { return !r.AnyProject })
	if got := v.Rules[i].CoveredBy; !slices.Equal(got, []string{"* / production / *"}) {
		t.Errorf("covered by %v", got)
	}
}

func TestOverviewSummarizesGrants(t *testing.T) {
	env := newProjectsEnv(t)
	env.login(t)
	var grants []identities.Grant
	for _, p := range []string{"alpha", "bravo", "charlie", "delta", "echo"} {
		grants = append(grants, projectGrant(p, "production", api.CapabilityLogs))
	}
	createWithGrants(t, env, "agent", grants...)
	createWithGrants(t, env, "everything", projectGrant(identities.Wildcard, identities.Wildcard, identities.AnyCapability))
	h := &Handler{cfg: env.cfg}
	s := h.accessSummary([]identities.Grant{
		{Service: "alpha-web", Environment: "production", Capability: api.CapabilityData},
		{Service: "alpha-web", Environment: "stage", Capability: api.CapabilityData},
	})
	if len(s.Shown) != 1 || s.Others != 0 {
		t.Errorf("data of one service in two environments: shown %+v and %d others", s.Shown, s.Others)
	}

	_, list := env.get(t, "/admin/identities")
	for _, want := range []string{
		// Five projects collapse to three names and the rest, with the full list behind it.
		"<strong>alpha</strong>, <strong>bravo</strong>, <strong>charlie</strong> and 2 others",
		"in production of alpha, bravo, charlie, delta, echo</li>",
		// A wildcard names no projects: it stays a wildcard.
		`<span class="pill pill-warning">*</span> <strong>every project</strong>`,
	} {
		if !strings.Contains(list, want) {
			t.Errorf("list lacks %q:\n%s", want, list)
		}
	}
	if strings.Count(list, `<details class="access">`) != 2 {
		t.Errorf("want one collapsed summary per identity:\n%s", list)
	}
}

func TestAddEditAndRemoveGrantRules(t *testing.T) {
	env := newProjectsEnv(t)
	env.login(t)
	createWithGrants(t, env, "agent",
		projectGrant("alpha", "production", api.CapabilityLogs),
		projectGrant("bravo", "production", api.CapabilityLogs),
	)

	// Adding charlie with the same capability joins the rule of alpha and bravo.
	if status, body := env.post(t, "/admin/identities/agent/grants", url.Values{"form": {"add"}, "project": {"charlie"}, "environment": {"production"}, "capability": {"logs"}}); status != http.StatusSeeOther {
		t.Fatalf("add: status %d\n%s", status, body)
	}
	_, page := env.get(t, "/admin/identities/agent")
	if strings.Count(page, `aria-label="Remove `) != 1 || !strings.Contains(page, "<strong>alpha</strong>, <strong>bravo</strong>, <strong>charlie</strong>") {
		t.Errorf("want one rule of alpha, bravo and charlie:\n%s", page)
	}

	// The edit page ticks the rule's projects and offers the others with the environment.
	editURL := "/admin/identities/agent/grants/edit?" + url.Values{"e": {"production"}, "c": {"logs"}}.Encode()
	status, edit := env.get(t, editURL)
	if status != http.StatusOK {
		t.Fatalf("edit page: status %d", status)
	}
	for _, want := range []string{
		`name="project" value="charlie" checked`,
		`name="project" value="delta">`,
		`name="capability" value="logs" checked`,
	} {
		if !strings.Contains(edit, want) {
			t.Errorf("edit page lacks %q", want)
		}
	}

	// Editing drops bravo, adds delta and metrics; nothing else of the identity changes.
	form := url.Values{"form": {"edit"}, "environment": {"production"}, "project": {"alpha", "charlie", "delta"}, "capability": {"logs", "metrics"}}
	for _, p := range []string{"alpha", "bravo", "charlie"} {
		form.Add("remove", grantValue(projectGrant(p, "production", api.CapabilityLogs)))
	}
	if status, body := env.post(t, "/admin/identities/agent/grants", url.Values{"grant": {grantValue(identities.Grant{Capability: api.CapabilityHandshake})}}); status != http.StatusSeeOther {
		t.Fatalf("grant handshake: status %d\n%s", status, body)
	}
	if status, body := env.post(t, "/admin/identities/agent/grants", form); status != http.StatusSeeOther {
		t.Fatalf("edit: status %d\n%s", status, body)
	}
	wantDetail := `removed bravo / production / logs
added alpha / production / metrics
added charlie / production / metrics
added delta / production / logs
added delta / production / metrics`
	if records, err := env.store.ListAudit(context.Background(), store.AuditFilter{Limit: 1}); err != nil || len(records) != 1 || records[0].Queries != wantDetail {
		t.Errorf("audit of the edit = %+v, %v\nwant %s", records, err, wantDetail)
	}
	// Adding what the identity has and removing what it lacks is no change.
	same := url.Values{"grant": {grantValue(identities.Grant{Capability: api.CapabilityHandshake})}, "remove": {grantValue(projectGrant("bravo", "production", api.CapabilityLogs))}}
	if status, body := env.post(t, "/admin/identities/agent/grants", same); status != http.StatusSeeOther {
		t.Fatalf("no change: status %d\n%s", status, body)
	}
	if records, err := env.store.ListAudit(context.Background(), store.AuditFilter{Limit: 1}); err != nil || len(records) != 1 || records[0].Queries != "no grant changed" {
		t.Errorf("audit without a change = %+v, %v", records, err)
	}
	want := []identities.Grant{{Capability: api.CapabilityHandshake}}
	for _, p := range []string{"alpha", "charlie", "delta"} {
		want = append(want, projectGrant(p, "production", api.CapabilityLogs), projectGrant(p, "production", api.CapabilityMetrics))
	}
	if got := storedGrants(t, env, "agent"); !sameGrants(got, want) {
		t.Errorf("grants after edit = %+v\nwant %+v", got, want)
	}

	// An edit that names a capability some project does not configure changes nothing and
	// shows the edit page again with what was posted.
	form.Set("project", "alpha")
	form.Set("capability", "logs")
	form.Add("capability", "errors")
	status, body := env.post(t, "/admin/identities/agent/grants", form)
	if status != http.StatusUnprocessableEntity || !strings.Contains(body, "errors is not configured in production of alpha") || !strings.Contains(body, `name="capability" value="errors" checked`) {
		t.Errorf("unconfigured edit: status %d\n%s", status, body)
	}
	if got := storedGrants(t, env, "agent"); !sameGrants(got, want) {
		t.Errorf("a refused edit changed the grants: %+v", got)
	}

	// Remove posts the rule's grants.
	remove := url.Values{}
	for _, g := range want[1:] {
		remove.Add("remove", grantValue(g))
	}
	if status, body := env.post(t, "/admin/identities/agent/grants", remove); status != http.StatusSeeOther {
		t.Fatalf("remove: status %d\n%s", status, body)
	}
	if got := storedGrants(t, env, "agent"); !sameGrants(got, want[:1]) {
		t.Errorf("grants after remove = %+v", got)
	}

	// The last grant stays: an identity without grants is deleted instead.
	status, body = env.post(t, "/admin/identities/agent/grants", url.Values{"remove": {grantValue(want[0])}})
	if status != http.StatusUnprocessableEntity || !strings.Contains(body, "an identity needs at least one grant") {
		t.Errorf("remove last grant: status %d", status)
	}
	if got := storedGrants(t, env, "agent"); !sameGrants(got, want[:1]) {
		t.Errorf("grants after refusing to remove the last one = %+v", got)
	}

	// An edit link of a rule that no longer exists leads back to the identity.
	resp, err := env.client.Get(env.server.URL + editURL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/admin/identities/agent" {
		t.Errorf("stale edit link: status %d, location %q", resp.StatusCode, resp.Header.Get("Location"))
	}
}

// A refused edit shows the edit page for the grants it was opened with, not for the rule as
// stored now: saving it again must not remove grants another change added meanwhile.
func TestRefusedEditKeepsItsGrants(t *testing.T) {
	env := newProjectsEnv(t)
	env.login(t)
	alpha := projectGrant("alpha", "production", api.CapabilityLogs)
	bravo := projectGrant("bravo", "production", api.CapabilityLogs)
	createWithGrants(t, env, "agent", alpha)
	// Another administrator adds bravo to the same rule while the edit page of alpha is open.
	if status, _ := env.post(t, "/admin/identities/agent/grants", url.Values{"grant": {grantValue(bravo)}}); status != http.StatusSeeOther {
		t.Fatalf("add bravo: status %d", status)
	}
	form := url.Values{"form": {"edit"}, "environment": {"production"}, "remove": {grantValue(alpha)}, "project": {"alpha"}, "capability": {"logs", "errors"}}
	status, body := env.post(t, "/admin/identities/agent/grants", form)
	if status != http.StatusUnprocessableEntity || !strings.Contains(body, "errors is not configured") {
		t.Fatalf("refused edit: status %d\n%s", status, body)
	}
	if strings.Contains(body, `value="`+template.HTMLEscapeString(grantValue(bravo))+`"`) {
		t.Errorf("the edit page shown again removes bravo:\n%s", body)
	}
	form.Set("capability", "metrics")
	if status, body := env.post(t, "/admin/identities/agent/grants", form); status != http.StatusSeeOther {
		t.Fatalf("corrected edit: status %d\n%s", status, body)
	}
	want := []identities.Grant{bravo, projectGrant("alpha", "production", api.CapabilityMetrics)}
	if got := storedGrants(t, env, "agent"); !sameGrants(got, want) {
		t.Errorf("grants = %+v, want %+v", got, want)
	}
}

func TestEditPageOfAWildcardRule(t *testing.T) {
	env := newProjectsEnv(t)
	env.login(t)
	createWithGrants(t, env, "agent", projectGrant(identities.Wildcard, "production", api.CapabilityLogs))
	status, page := env.get(t, "/admin/identities/agent/grants/edit?"+url.Values{"p": {"*"}, "e": {"production"}, "c": {"logs"}}.Encode())
	if status != http.StatusOK {
		t.Fatalf("status %d", status)
	}
	// The wildcard is posted as itself, never as a list of today's projects.
	if !strings.Contains(page, `<input type="hidden" name="project" value="*">`) || strings.Contains(page, `name="project" value="alpha"`) {
		t.Errorf("edit page of the * rule:\n%s", page)
	}
}

func TestAddGrantShowsErrorAtTheForm(t *testing.T) {
	env := newProjectsEnv(t)
	env.login(t)
	createWithGrants(t, env, "agent", projectGrant("alpha", "production", api.CapabilityLogs))
	status, body := env.post(t, "/admin/identities/agent/grants", url.Values{"form": {"add"}, "project": {"bravo"}, "environment": {"production"}})
	if status != http.StatusUnprocessableEntity {
		t.Fatalf("status %d", status)
	}
	// The error sits at the add form, which keeps the chosen project.
	if !strings.Contains(body, `<p class="field-error" role="alert">tick at least one capability</p>`) || !strings.Contains(body, `<option value="bravo" selected>`) {
		t.Errorf("add form lacks the error or the chosen project:\n%s", body)
	}
}

func TestAddFormOffersWhatTheProjectConfigures(t *testing.T) {
	env := newProjectsEnv(t)
	env.login(t)
	createWithGrants(t, env, "agent", projectGrant("alpha", "production", api.CapabilityLogs))
	// htmx requests the page again with the chosen project when it changes.
	_, page := env.get(t, "/admin/identities/agent?"+url.Values{"project": {"bravo"}}.Encode())
	for _, want := range []string{
		// bravo has one environment, so it is chosen.
		`<option value="production" selected>production</option>`,
		`name="capability" value="metrics">`,
		`name="capability" value="errors" disabled>`,
		"Reaches 1 service environment today: bravo-web / production.",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(page, `<option value="stage"`) {
		t.Error("page offers an environment bravo does not have")
	}
	if !strings.Contains(page, `value="`+template.HTMLEscapeString(grantValue(identities.Grant{Service: "alpha-web", Environment: "production", Capability: api.CapabilityData}))+`"`) {
		t.Error("page does not offer the data of alpha-web")
	}
}

func sameGrants(a, b []identities.Grant) bool {
	return len(a) == len(b) && !slices.ContainsFunc(a, func(g identities.Grant) bool { return !slices.Contains(b, g) })
}

func TestWildcardCapabilityDoesNotSubsumeNamedOnly(t *testing.T) {
	wildcard := identities.Grant{Project: "*", Environment: "*", Capability: identities.AnyCapability}
	if subsumes(wildcard, identities.Grant{Project: "shop", Environment: "production", Capability: api.CapabilityAudit}) {
		t.Error("the * capability must not cover audit")
	}
	if !subsumes(wildcard, identities.Grant{Project: "shop", Environment: "production", Capability: api.CapabilityLogs}) {
		t.Error("the * capability must cover logs")
	}
}
