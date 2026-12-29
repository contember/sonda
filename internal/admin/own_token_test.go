package admin

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/identities"
	"github.com/contember/sonda/internal/token"
)

func (e *testEnv) identityTokenHash(t *testing.T, name string) [sha256.Size]byte {
	t.Helper()
	identity, err := e.store.Get(context.Background(), name)
	if err != nil {
		t.Fatal(err)
	}
	return identity.TokenSHA256
}

func TestPersonCreatesTheirOwnToken(t *testing.T) {
	env, idp := newSignInEnv(t)
	grant := identities.Grant{Project: "api", Environment: "production", Capability: api.CapabilityLogs}
	env.addPerson(t, "alice", "principal-alice", false, grant)
	env.addPerson(t, "bob", "principal-bob", false, grant)
	first, firstHash := token.New()
	if err := env.store.SetTokenHash(context.Background(), "alice", firstHash); err != nil {
		t.Fatal(err)
	}
	bobBefore := env.identityTokenHash(t, "bob")
	idp.SignIn("principal-alice", "alice@example.com")
	env.signIn(t)

	if _, body := env.get(t, "/admin/me"); !strings.Contains(body, `action="/admin/me/token"`) {
		t.Errorf("my access offers no token:\n%s", body)
	}
	// The identity in the form must not matter.
	status, body := env.post(t, "/admin/me/token", url.Values{"name": {"bob"}, "identity": {"bob"}})
	if status != http.StatusOK {
		t.Fatalf("create token: status %d\n%s", status, body)
	}
	second := shownToken(t, body)
	if !strings.Contains(body, "sonda auth login --with-token --url "+env.server.URL) || !strings.Contains(body, `hx-history="false"`) || strings.Contains(body, "/admin/identities") {
		t.Errorf("token page:\n%s", body)
	}
	identity, err := env.authz.Authenticate(context.Background(), second)
	if err != nil || identity.Name != "alice" || len(identity.Grants) != 1 || identity.Grants[0] != grant {
		t.Errorf("the new token opens %+v, %v", identity, err)
	}
	if _, err := env.authz.Authenticate(context.Background(), first); err == nil {
		t.Error("the old token still works")
	}
	if env.identityTokenHash(t, "bob") != bobBefore {
		t.Error("another identity's token changed")
	}
	if got := env.auditIdentities(t); got[0] != "person:alice POST /admin/me/token" {
		t.Errorf("audit: %q", got)
	}
}

func TestCreatingATokenNeedsARecentSignIn(t *testing.T) {
	env, idp := newSignInEnv(t)
	env.addPerson(t, "alice", "principal-alice", false, identities.Grant{Project: "api", Environment: "production", Capability: api.CapabilityLogs})
	idp.SignIn("principal-alice", "alice@example.com")
	env.signIn(t)
	env.clock.offset.Add(int64(14 * time.Minute))
	if status, body := env.post(t, "/admin/me/token", nil); status != http.StatusOK || !tokenPattern.MatchString(body) {
		t.Fatalf("14 minutes after signing in: status %d\n%s", status, body)
	}
	before := env.identityTokenHash(t, "alice")
	env.clock.offset.Add(int64(2 * time.Minute))

	if _, body := env.get(t, "/admin/me"); strings.Contains(body, `action="/admin/me/token"`) || !strings.Contains(body, "Sign in again") {
		t.Errorf("my access 16 minutes after signing in:\n%s", body)
	}
	status, body := env.post(t, "/admin/me/token", nil)
	if status != http.StatusUnprocessableEntity || tokenPattern.MatchString(body) || env.identityTokenHash(t, "alice") != before {
		t.Fatalf("an old sign-in created a token: status %d\n%s", status, body)
	}
	// The session's tokens were refreshed on the way, which must not make the sign-in recent.
	if redeemed, _ := idp.Refreshes(); redeemed == 0 {
		t.Error("the session was never refreshed")
	}

	env.signIn(t)
	if status, body := env.post(t, "/admin/me/token", nil); status != http.StatusOK || !tokenPattern.MatchString(body) {
		t.Errorf("after signing in again: status %d\n%s", status, body)
	}
}

func TestOwnTokenNeedsAPersonWithAnIdentity(t *testing.T) {
	refused := func(t *testing.T, env *testEnv, want string) {
		t.Helper()
		resp, err := env.client.PostForm(env.server.URL+"/admin/me/token", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if location := resp.Header.Get("Location"); resp.StatusCode != http.StatusSeeOther || location != want {
			t.Errorf("status %d, redirect to %q, want %q", resp.StatusCode, location, want)
		}
	}
	t.Run("signed out", func(t *testing.T) {
		env, _ := newSignInEnv(t)
		refused(t, env, "/admin/login")
	})
	t.Run("break-glass", func(t *testing.T) {
		env, _ := newSignInEnv(t)
		env.login(t)
		refused(t, env, "/admin/identities")
	})
	t.Run("administrator by role without a link", func(t *testing.T) {
		env, idp := newSignInEnv(t)
		idp.SignIn("principal-carol", "carol@example.com")
		idp.Tamper(func(_, claims map[string]any) { claims["roles"] = []string{"sonda-admin"} })
		env.signIn(t)
		refused(t, env, "/admin/identities")
		if _, body := env.get(t, "/admin/identities"); strings.Contains(body, `href="/admin/me"`) {
			t.Error("the navigation offers My access to a person without an identity")
		}
	})
}

func TestAnAdministratorWithAnIdentityReachesMyAccess(t *testing.T) {
	env, idp := newSignInEnv(t)
	env.addPerson(t, "bob", "principal-bob", true, identities.Grant{Project: "api", Environment: "production", Capability: api.CapabilityLogs})
	idp.SignIn("principal-bob", "bob@example.com")
	env.signIn(t)
	if _, body := env.get(t, "/admin/identities"); !strings.Contains(body, `href="/admin/me"`) {
		t.Errorf("no way from the first page to My access:\n%s", body)
	}
	if _, body := env.get(t, "/admin/me"); !strings.Contains(body, `href="/admin/identities"`) || !strings.Contains(body, `action="/admin/me/token"`) {
		t.Errorf("my access of an administrator:\n%s", body)
	}
}

func TestAdminPagesRefuseFraming(t *testing.T) {
	env, _ := newSignInEnv(t)
	resp, err := env.client.Get(env.server.URL + "/admin/login")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if got := resp.Header.Get("Content-Security-Policy"); got != "frame-ancestors 'none'" {
		t.Errorf("Content-Security-Policy: %q", got)
	}
}

func TestAnAdministratorNeedsARecentSignInForAnotherIdentitysToken(t *testing.T) {
	for _, tc := range []struct {
		name  string
		start func(t *testing.T) (*testEnv, func())
		again string
	}{
		{"person", func(t *testing.T) (*testEnv, func()) {
			env, idp := newSignInEnv(t)
			signInWithRoles(idp, "principal-carol", "carol@example.com", "sonda-admin")
			return env, func() { env.signIn(t) }
		}, `action="/admin/oauth/start"`},
		{"break-glass", func(t *testing.T) (*testEnv, func()) {
			env, _ := newSignInEnv(t)
			return env, func() { env.login(t) }
		}, `action="/admin/logout" hx-boost="false"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			env, signIn := tc.start(t)
			create := func(name string) (int, string) {
				return env.post(t, "/admin/identities", url.Values{"name": {name}, "project": {"api"}, "environment": {"production"}, "capability": {"logs"}})
			}
			signIn()
			env.clock.offset.Add(int64(14 * time.Minute))
			if status, body := create("agent"); status != http.StatusOK || !tokenPattern.MatchString(body) {
				t.Fatalf("create 14 minutes after signing in: status %d\n%s", status, body)
			}
			if status, body := env.post(t, "/admin/identities/agent/token", nil); status != http.StatusOK || !tokenPattern.MatchString(body) {
				t.Fatalf("rotate 14 minutes after signing in: status %d\n%s", status, body)
			}
			link := func(subject string) (int, string) {
				return env.post(t, "/admin/identities/agent/person", url.Values{"subject": {subject}, "admin": {"on"}})
			}
			if status, body := link("principal-first"); status != http.StatusSeeOther {
				t.Fatalf("link 14 minutes after signing in: status %d\n%s", status, body)
			}
			before := env.identityTokenHash(t, "agent")
			env.clock.offset.Add(int64(2 * time.Minute))

			if status, body := env.post(t, "/admin/identities/agent/token", nil); status != http.StatusUnprocessableEntity || tokenPattern.MatchString(body) || env.identityTokenHash(t, "agent") != before {
				t.Errorf("an old sign-in rotated a token: status %d", status)
			}
			status, body := create("late")
			if status != http.StatusUnprocessableEntity || tokenPattern.MatchString(body) || !strings.Contains(body, `value="late"`) {
				t.Errorf("an old sign-in created an identity, or lost what was typed: status %d", status)
			}
			if _, err := env.store.Get(ctx, "late"); !errors.Is(err, identities.ErrNotFound) {
				t.Errorf("identity of the refused request: %v, want not found", err)
			}
			if status, body := link("principal-mallory"); status != http.StatusUnprocessableEntity || !strings.Contains(body, signInTooOld) {
				t.Errorf("an old sign-in linked a person: status %d", status)
			}
			if person, err := env.store.PersonByIdentity(ctx, "agent"); err != nil || person.Subject != "principal-first" {
				t.Errorf("person after the refused link: %+v, %v", person, err)
			}
			for _, page := range []struct{ path, submit string }{
				{"/admin/identities/agent", `action="/admin/identities/agent/token"`},
				{"/admin/identities/agent", `action="/admin/identities/agent/person"`},
				{"/admin/identities/new", "Create and show token"},
			} {
				if status, body := env.get(t, page.path); status != http.StatusOK || strings.Contains(body, page.submit) || !strings.Contains(body, tc.again) {
					t.Errorf("%s with an old sign-in: status %d, want a new sign-in offered instead of %q", page.path, status, page.submit)
				}
			}
			// The rest of the administration does not need a new sign-in.
			if status, _ := env.post(t, "/admin/identities/agent/limits", url.Values{"requests_per_minute": {"30"}}); status != http.StatusSeeOther {
				t.Errorf("limits with an old sign-in: status %d", status)
			}
			if status, _ := env.post(t, "/admin/identities/agent/person/delete", nil); status != http.StatusSeeOther {
				t.Errorf("unlink with an old sign-in: status %d", status)
			}

			signIn()
			if status, body := env.post(t, "/admin/identities/agent/token", nil); status != http.StatusOK || !tokenPattern.MatchString(body) {
				t.Errorf("after signing in again: status %d", status)
			}
			if status, _ := link("principal-second"); status != http.StatusSeeOther {
				t.Errorf("link after signing in again: status %d", status)
			}
		})
	}
}
