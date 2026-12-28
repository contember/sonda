package admin

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/identities"
	"github.com/contember/sonda/internal/store"
	"github.com/contember/sonda/internal/token"
)

var logsOfAPI = identities.Grant{Project: "api", Environment: "production", Capability: api.CapabilityLogs}

func newCLIRequest(name string) (string, token.Request) {
	secret, hash := token.New()
	return secret, token.Request{Hash: hash, Name: name}
}

func approval(request token.Request, code string, replace bool) url.Values {
	form := request.Values()
	form.Set("code", code)
	if replace {
		form.Set("replace", "on")
	}
	return form
}

// code is what the terminal shows for the request.
func (e *testEnv) code(t *testing.T, request token.Request) string {
	t.Helper()
	code, err := request.Code(e.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	return code
}

// opens names the identity a token authenticates as, empty for none.
func (e *testEnv) opens(secret string) string {
	identity, err := e.authz.Authenticate(context.Background(), secret)
	if err != nil {
		return ""
	}
	return identity.Name
}

// The whole way of a person without a session: link, login page, sign-in, back to the request.
func TestCLISignInSurvivesThePersonsSignIn(t *testing.T) {
	env, idp := newSignInEnv(t)
	env.addPerson(t, "alice", "principal-alice", false, logsOfAPI)
	idp.SignIn("principal-alice", "alice@example.com")
	secret, request := newCLIRequest(`alice & "bob" <laptop>`)

	login := env.redirect(t, env.server.URL+cliSignInURL(request), http.StatusSeeOther)
	if login != "/admin/login?"+request.Values().Encode() {
		t.Fatalf("without a session: redirect to %q", login)
	}
	_, body := env.get(t, login)
	if !strings.Contains(body, `name="hash" value="`+request.EncodedHash()+`"`) || strings.Contains(body, "<laptop>") {
		t.Fatalf("login page:\n%s", body)
	}
	resp, err := env.client.PostForm(env.server.URL+"/admin/oauth/start", request.Values())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	status, body := env.getURL(t, env.redirect(t, resp.Header.Get("Location"), http.StatusFound))
	if status != http.StatusOK || !strings.Contains(body, `url=/admin/cli?hash=`+request.EncodedHash()) || strings.Contains(body, "<laptop>") {
		t.Fatalf("callback: status %d\n%s", status, body)
	}
	if status, body := env.get(t, cliSignInURL(request)); status != http.StatusOK || !strings.Contains(body, `name="code"`) || strings.Contains(body, env.code(t, request)) {
		t.Fatalf("the page must ask for the code and not show it: status %d\n%s", status, body)
	}
	if env.opens(secret) != "" {
		t.Fatal("the token works before the approval")
	}
	if location := env.redirect(t, env.server.URL+login, http.StatusSeeOther); location != cliSignInURL(request) {
		t.Errorf("login page with a session redirects to %q", location)
	}

	status, body = env.post(t, CLISignInPath, approval(request, strings.ToLower(env.code(t, request)), false))
	if status != http.StatusOK || !strings.Contains(body, "Go back to your terminal") {
		t.Fatalf("approve: status %d\n%s", status, body)
	}
	if env.opens(secret) != "alice" {
		t.Error("the approved token does not work")
	}
	records, err := env.store.ListAudit(context.Background(), store.AuditFilter{Limit: 1})
	if err != nil || records[0].Identity != "person:alice" || records[0].Path != CLISignInPath || records[0].Queries != "token "+request.Name {
		t.Errorf("audit: %+v, %v", records, err)
	}
	if status, body := env.post(t, CLISignInPath, approval(request, env.code(t, request), true)); status != http.StatusUnprocessableEntity || !strings.Contains(body, "already approved") || env.opens(secret) != "alice" {
		t.Errorf("approved twice: status %d", status)
	}
}

func TestCLISignInRefuses(t *testing.T) {
	env, idp := newSignInEnv(t)
	env.addPerson(t, "alice", "principal-alice", false, logsOfAPI)
	env.addPerson(t, "bob", "principal-bob", false, logsOfAPI)
	idp.SignIn("principal-alice", "alice@example.com")
	secret, request := newCLIRequest("laptop")
	_, other := newCLIRequest("laptop")

	if status, _ := env.post(t, CLISignInPath, approval(request, env.code(t, request), false)); status != http.StatusSeeOther || env.opens(secret) != "" {
		t.Errorf("without a session: status %d", status)
	}
	env.signIn(t)
	// What the terminal shows when it was sent to another server, which relays its request here.
	relayed, err := request.Code("https://sonda.evil.example")
	if err != nil {
		t.Fatal(err)
	}
	for _, code := range []string{"", "AAAA", relayed, env.code(t, other)} {
		if status, body := env.post(t, CLISignInPath, approval(request, code, false)); status != http.StatusUnprocessableEntity || !strings.Contains(body, "does not match") || env.opens(secret) != "" {
			t.Errorf("code %q: status %d", code, status)
		}
	}
	for _, query := range []string{"", "?hash=" + request.EncodedHash(), "?name=laptop&hash=//evil.example.com"} {
		if status, _ := env.get(t, CLISignInPath+query); status != http.StatusBadRequest {
			t.Errorf("GET %q: status %d", query, status)
		}
		env.post(t, "/admin/logout", nil)
		if location := env.redirect(t, env.server.URL+CLISignInPath+query, http.StatusSeeOther); location != "/admin/login" {
			t.Errorf("GET %q without a session redirects to %q", query, location)
		}
		env.signIn(t)
	}
	env.clock.offset.Add(int64(16 * time.Minute))
	status, body := env.get(t, cliSignInURL(request))
	if status != http.StatusOK || strings.Contains(body, `name="code"`) || !strings.Contains(body, "Sign in again") || !strings.Contains(body, request.EncodedHash()) {
		t.Errorf("with an old sign-in: status %d\n%s", status, body)
	}
	if status, _ := env.post(t, CLISignInPath, approval(request, env.code(t, request), false)); status != http.StatusUnprocessableEntity || env.opens(secret) != "" {
		t.Errorf("approve with an old sign-in: status %d", status)
	}
	// The identity comes from the session, never from the form.
	env.signIn(t)
	form := approval(request, env.code(t, request), false)
	form.Set("identity", "bob")
	if status, _ := env.post(t, CLISignInPath, form); status != http.StatusOK || env.opens(secret) != "alice" {
		t.Errorf("status %d, the token opens %q", status, env.opens(secret))
	}
}

func TestCLISignInNeedsAnIdentity(t *testing.T) {
	check := func(t *testing.T, env *testEnv) {
		t.Helper()
		secret, request := newCLIRequest("laptop")
		if status, body := env.get(t, cliSignInURL(request)); status != http.StatusOK || !strings.Contains(body, "has no identity") || strings.Contains(body, `name="code"`) {
			t.Errorf("page: status %d\n%s", status, body)
		}
		if status, _ := env.post(t, CLISignInPath, approval(request, env.code(t, request), false)); status != http.StatusUnprocessableEntity || env.opens(secret) != "" {
			t.Errorf("approve: status %d", status)
		}
	}
	t.Run("break-glass", func(t *testing.T) {
		env, _ := newSignInEnv(t)
		env.login(t)
		check(t, env)
	})
	t.Run("administrator by role without a link", func(t *testing.T) {
		env, idp := newSignInEnv(t)
		idp.SignIn("principal-carol", "carol@example.com")
		idp.Tamper(func(_, claims map[string]any) { claims["roles"] = []string{"sonda-admin"} })
		env.signIn(t)
		check(t, env)
	})
}

func TestSignedInComputersCanBeEnded(t *testing.T) {
	env, idp := newSignInEnv(t)
	env.addPerson(t, "alice", "principal-alice", false, logsOfAPI)
	env.addPerson(t, "bob", "principal-bob", true, logsOfAPI)
	approve := func(t *testing.T, name string, replace bool) (string, token.Request) {
		t.Helper()
		secret, request := newCLIRequest(name)
		if status, body := env.post(t, CLISignInPath, approval(request, env.code(t, request), replace)); status != http.StatusOK {
			t.Fatalf("approve %s: status %d\n%s", name, status, body)
		}
		return secret, request
	}
	idp.SignIn("principal-alice", "alice@example.com")
	env.signIn(t)
	first, _ := approve(t, "laptop", false)
	_, again := newCLIRequest("laptop")
	if _, body := env.get(t, cliSignInURL(again)); !strings.Contains(body, `name="replace" checked`) {
		t.Errorf("signing in the same computer again offers no replacement:\n%s", body)
	}
	second, laptop := approve(t, "laptop", true)
	desktop, desktopRequest := approve(t, "desktop", false)
	if env.opens(first) != "" || env.opens(second) != "alice" {
		t.Error("the earlier sign-in of the same computer was not replaced")
	}
	if status, body := env.post(t, "/admin/me/token", nil); status != http.StatusOK || env.opens(second) != "alice" {
		t.Errorf("creating a token to copy ended a computer: status %d\n%s", status, body)
	}

	if _, body := env.get(t, "/admin/me"); !strings.Contains(body, laptop.EncodedHash()) || !strings.Contains(body, "desktop") || strings.Contains(body, second) {
		t.Errorf("my access:\n%s", body)
	}
	if status, _ := env.post(t, "/admin/identities/alice/tokens/end", url.Values{"hash": {laptop.EncodedHash()}}); status != http.StatusForbidden {
		t.Errorf("the administrators' form by a viewer: status %d", status)
	}
	if status, _ := env.post(t, "/admin/me/tokens/end", url.Values{"hash": {laptop.EncodedHash()}}); status != http.StatusSeeOther || env.opens(second) != "" || env.opens(desktop) != "alice" {
		t.Errorf("end: status %d", status)
	}

	idp.SignIn("principal-bob", "bob@example.com")
	env.signIn(t)
	env.post(t, "/admin/me/tokens/end", url.Values{"hash": {desktopRequest.EncodedHash()}})
	if env.opens(desktop) != "alice" {
		t.Error("a person ended another person's sign-in on My access")
	}
	if _, body := env.get(t, "/admin/identities/alice"); !strings.Contains(body, desktopRequest.EncodedHash()) {
		t.Errorf("an administrator does not see the computers:\n%s", body)
	}
	env.post(t, "/admin/identities/alice/tokens/end", url.Values{"hash": {desktopRequest.EncodedHash()}})
	if env.opens(desktop) != "" {
		t.Error("an administrator did not end the sign-in")
	}
}

// Without admin.oauth nobody signs in, but the approved tokens work and must stay visible.
func TestSignedInComputersCanBeEndedWithoutOAuth(t *testing.T) {
	env, _ := newSignInEnv(t)
	env.addPerson(t, "alice", "principal-alice", false, logsOfAPI)
	person, err := env.store.PersonByIdentity(context.Background(), "alice")
	if err != nil {
		t.Fatal(err)
	}
	secret, request := newCLIRequest("laptop")
	if err := env.store.AddToken(context.Background(), person, store.Token{Request: request, CreatedAt: time.Now()}, false); err != nil {
		t.Fatal(err)
	}
	env.cfg.Admin.OAuth = nil
	env.start(t)
	env.login(t)
	if _, body := env.get(t, "/admin/identities/alice"); !strings.Contains(body, request.EncodedHash()) {
		t.Errorf("the computer is not listed:\n%s", body)
	}
	env.post(t, "/admin/identities/alice/tokens/end", url.Values{"hash": {request.EncodedHash()}})
	if env.opens(secret) != "" {
		t.Error("the token still works")
	}
}

// Another site must not approve a token with the person's session.
func TestCLISignInRefusesCrossOriginPosts(t *testing.T) {
	env, idp := newSignInEnv(t)
	env.addPerson(t, "alice", "principal-alice", false, logsOfAPI)
	idp.SignIn("principal-alice", "alice@example.com")
	env.signIn(t)
	secret, request := newCLIRequest("laptop")
	req, err := http.NewRequest(http.MethodPost, env.server.URL+CLISignInPath, strings.NewReader(approval(request, env.code(t, request), false).Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	resp, err := env.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || env.opens(secret) != "" {
		t.Errorf("status %d", resp.StatusCode)
	}
}
