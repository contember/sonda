package admin

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/contember/sonda/internal/signin"
	"github.com/contember/sonda/internal/store"
)

// sessionHash is the store key of the browser's admin session cookie.
func (e *testEnv) sessionHash(t *testing.T) [32]byte {
	t.Helper()
	serverURL, _ := url.Parse(e.server.URL)
	for _, cookie := range e.client.Jar.Cookies(&url.URL{Scheme: "http", Host: serverURL.Host, Path: "/admin/"}) {
		if cookie.Name == sessionCookie {
			return sha256.Sum256([]byte(cookie.Value))
		}
	}
	t.Fatal("no admin session cookie")
	return [32]byte{}
}

func TestRefreshesAnExpiredTokenBeforeUsingTheRole(t *testing.T) {
	env, idp := newSignInEnv(t)
	env.addPerson(t, "carol", "principal-carol", false)
	signInWithRoles(idp, "principal-carol", "", signin.AdminRoleKey)
	idp.ExpireTokens()
	if status, _ := env.signIn(t); status != http.StatusOK {
		t.Fatalf("callback: status %d", status)
	}
	if status, _ := env.get(t, "/admin/identities"); status != http.StatusOK {
		t.Fatalf("administrator by role: status %d", status)
	}
	if redeemed, _ := idp.Refreshes(); redeemed != 1 {
		t.Errorf("an expired token was used without a refresh: %d refreshes", redeemed)
	}

	// The administrator role was removed at the authorization server; the viewer role stays.
	signInWithRoles(idp, "principal-carol", "", signin.ViewerRoleKey)
	if status, _ := env.get(t, "/admin/identities"); status != http.StatusForbidden {
		t.Errorf("after the administrator role was removed: status %d", status)
	}
	if status, _ := env.get(t, "/admin/me"); status != http.StatusOK {
		t.Errorf("my access of the viewer: status %d", status)
	}
	session, err := env.store.AdminSession(context.Background(), env.sessionHash(t))
	if err != nil || session.Kind != store.SessionPersonViewer {
		t.Errorf("session after the refresh: %+v, %v", session, err)
	}
}

func TestUsesAnUnexpiredTokenWithoutRefreshing(t *testing.T) {
	env, idp := newSignInEnv(t)
	signInWithRoles(idp, "principal-carol", "", signin.AdminRoleKey)
	if status, _ := env.signIn(t); status != http.StatusOK {
		t.Fatalf("callback: status %d", status)
	}
	for range 3 {
		if status, _ := env.get(t, "/admin/identities"); status != http.StatusOK {
			t.Fatalf("identities: status %d", status)
		}
	}
	if redeemed, _ := idp.Refreshes(); redeemed != 0 {
		t.Errorf("refreshed a token that had not expired: %d refreshes", redeemed)
	}
}

func TestRefusedRefreshEndsTheSession(t *testing.T) {
	env, idp := newSignInEnv(t)
	signInWithRoles(idp, "principal-carol", "", signin.AdminRoleKey)
	idp.ExpireTokens()
	if status, _ := env.signIn(t); status != http.StatusOK {
		t.Fatalf("callback: status %d", status)
	}
	id := env.sessionHash(t)

	// The person lost every Sonda role: the authorization server refuses the grant.
	idp.Refuse()
	if location := env.redirect(t, env.server.URL+"/admin/identities", http.StatusSeeOther); location != "/admin/login" {
		t.Errorf("after a refused refresh: redirect to %q", location)
	}
	if _, err := env.store.AdminSession(context.Background(), id); !errors.Is(err, store.ErrSessionNotFound) {
		t.Errorf("session outlived the refusal: %v", err)
	}
	if got := strings.Join(env.auditIdentities(t), "\n"); !strings.Contains(got, "(refused) principal-carol GET /admin/identities") {
		t.Errorf("audit:\n%s", got)
	}
}

func TestRefreshedTokenWithoutASondaRoleEndsTheSession(t *testing.T) {
	env, idp := newSignInEnv(t)
	env.addPerson(t, "carol", "principal-carol", true)
	signInWithRoles(idp, "principal-carol", "", signin.ViewerRoleKey)
	idp.ExpireTokens()
	if status, _ := env.signIn(t); status != http.StatusOK {
		t.Fatalf("callback: status %d", status)
	}
	id := env.sessionHash(t)
	signInWithRoles(idp, "principal-carol", "", "billing-admin")
	if location := env.redirect(t, env.server.URL+"/admin/me", http.StatusSeeOther); location != "/admin/login" {
		t.Errorf("refreshed token without a Sonda role: redirect to %q", location)
	}
	if _, err := env.store.AdminSession(context.Background(), id); !errors.Is(err, store.ErrSessionNotFound) {
		t.Errorf("session outlived the lost role: %v", err)
	}
}

func TestConcurrentRequestsShareOneRefresh(t *testing.T) {
	env, idp := newSignInEnv(t)
	signInWithRoles(idp, "principal-carol", "", signin.AdminRoleKey)
	idp.ExpireTokens()
	if status, _ := env.signIn(t); status != http.StatusOK {
		t.Fatalf("callback: status %d", status)
	}
	var wg sync.WaitGroup
	statuses := make([]int, 8)
	for i := range statuses {
		wg.Go(func() {
			resp, err := env.client.Get(env.server.URL + "/admin/identities")
			if err != nil {
				t.Error(err)
				return
			}
			resp.Body.Close()
			statuses[i] = resp.StatusCode
		})
	}
	wg.Wait()
	for i, status := range statuses {
		if status != http.StatusOK {
			t.Errorf("request %d: status %d", i, status)
		}
	}
	// A spent refresh token presented again would make the server revoke the grant.
	if redeemed, replayed := idp.Refreshes(); replayed != 0 || redeemed == 0 {
		t.Errorf("server saw %d refreshes, %d replays", redeemed, replayed)
	}
}

func TestUnreachableSignInServiceRefusesTheRequestButKeepsTheSession(t *testing.T) {
	env, idp := newSignInEnv(t)
	signInWithRoles(idp, "principal-carol", "", signin.AdminRoleKey)
	idp.ExpireTokens()
	if status, _ := env.signIn(t); status != http.StatusOK {
		t.Fatalf("callback: status %d", status)
	}
	idp.Close()
	if status, _ := env.get(t, "/admin/identities"); status != http.StatusServiceUnavailable {
		t.Errorf("role not confirmed: status %d", status)
	}
	if _, err := env.store.AdminSession(context.Background(), env.sessionHash(t)); err != nil {
		t.Errorf("session ended without a refusal: %v", err)
	}
}

func TestEndsAPersonSessionWithoutTokens(t *testing.T) {
	env, _ := newSignInEnv(t)
	// A Sonda that kept no tokens wrote this session; nothing tells whether its role still holds.
	cookieValue := "session-without-tokens"
	session := store.AdminSession{Kind: store.SessionPersonAdmin, Issuer: env.cfg.Admin.OAuth.Issuer, Subject: "principal-carol", ExpiresAt: time.Now().Add(time.Hour)}
	if err := env.store.CreateAdminSession(context.Background(), sha256.Sum256([]byte(cookieValue)), session); err != nil {
		t.Fatal(err)
	}
	serverURL, _ := url.Parse(env.server.URL)
	env.client.Jar.SetCookies(&url.URL{Scheme: "http", Host: serverURL.Host, Path: "/admin/"}, []*http.Cookie{{Name: sessionCookie, Value: cookieValue, Path: "/admin"}})
	if location := env.redirect(t, env.server.URL+"/admin/identities", http.StatusSeeOther); location != "/admin/login" {
		t.Errorf("person session without tokens: redirect to %q", location)
	}
}

func TestRefreshTokenOpensOnlyWithItsCookie(t *testing.T) {
	sealed, err := sealRefreshToken("cookie-a", "refresh-1")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(sealed), "refresh-1") {
		t.Error("the sealed token contains the refresh token")
	}
	if got, err := openRefreshToken("cookie-a", sealed); err != nil || got != "refresh-1" {
		t.Errorf("open with its cookie: %q, %v", got, err)
	}
	if _, err := openRefreshToken("cookie-b", sealed); err == nil {
		t.Error("opened with another cookie")
	}
}
