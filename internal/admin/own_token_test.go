package admin

import (
	"context"
	"crypto/sha256"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/identities"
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
	aliceBefore, bobBefore := env.identityTokenHash(t, "alice"), env.identityTokenHash(t, "bob")
	idp.SignIn("principal-alice", "alice@example.com")
	env.signIn(t)

	if _, body := env.get(t, "/admin/me"); !strings.Contains(body, `action="/admin/me/token"`) {
		t.Errorf("my access offers no token:\n%s", body)
	}
	// The identity in the form must not matter.
	status, body := env.post(t, "/admin/me/token", url.Values{"name": {"bob"}, "identity": {"bob"}})
	match := tokenPattern.FindStringSubmatch(body)
	if status != http.StatusOK || match == nil {
		t.Fatalf("create token: status %d\n%s", status, body)
	}
	if !strings.Contains(body, "sonda auth login --url "+env.server.URL) || !strings.Contains(body, `hx-history="false"`) || strings.Contains(body, "/admin/identities") {
		t.Errorf("token page:\n%s", body)
	}
	identity, err := env.store.FindByTokenHash(context.Background(), sha256.Sum256([]byte(match[1])))
	if err != nil || identity.Name != "alice" || len(identity.Grants) != 1 || identity.Grants[0] != grant {
		t.Errorf("the new token opens %+v, %v", identity, err)
	}
	if env.identityTokenHash(t, "alice") == aliceBefore {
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
	before := env.identityTokenHash(t, "alice")
	idp.SignIn("principal-alice", "alice@example.com")
	env.signIn(t)
	// Refreshing the session's tokens must not make the sign-in recent again.
	for range 3 {
		env.clock.expireTokens()
		if status, _ := env.get(t, "/admin/me"); status != http.StatusOK {
			t.Fatalf("my access: status %d", status)
		}
	}

	if _, body := env.get(t, "/admin/me"); strings.Contains(body, `action="/admin/me/token"`) || !strings.Contains(body, "Sign in again") {
		t.Errorf("my access after %s:\n%s", 18*time.Minute, body)
	}
	status, body := env.post(t, "/admin/me/token", nil)
	if status != http.StatusUnprocessableEntity || tokenPattern.MatchString(body) || env.identityTokenHash(t, "alice") != before {
		t.Fatalf("an old sign-in created a token: status %d\n%s", status, body)
	}

	env.signIn(t)
	if status, body := env.post(t, "/admin/me/token", nil); status != http.StatusOK || !tokenPattern.MatchString(body) {
		t.Errorf("after signing in again: status %d\n%s", status, body)
	}
}

func TestOwnTokenNeedsAPersonWithAnIdentity(t *testing.T) {
	t.Run("signed out", func(t *testing.T) {
		env, _ := newSignInEnv(t)
		if status, body := env.post(t, "/admin/me/token", nil); status != http.StatusSeeOther || tokenPattern.MatchString(body) {
			t.Errorf("status %d\n%s", status, body)
		}
	})
	t.Run("break-glass", func(t *testing.T) {
		env, _ := newSignInEnv(t)
		env.login(t)
		if status, body := env.post(t, "/admin/me/token", nil); status != http.StatusSeeOther || tokenPattern.MatchString(body) {
			t.Errorf("status %d\n%s", status, body)
		}
	})
	t.Run("administrator by role without a link", func(t *testing.T) {
		env, idp := newSignInEnv(t)
		idp.SignIn("principal-carol", "carol@example.com")
		idp.Tamper(func(_, claims map[string]any) { claims["roles"] = []string{"sonda-admin"} })
		env.signIn(t)
		if status, body := env.post(t, "/admin/me/token", nil); status != http.StatusSeeOther || tokenPattern.MatchString(body) {
			t.Errorf("status %d\n%s", status, body)
		}
	})
}
