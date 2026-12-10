package admin

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/contember/sonda/internal/signin"
	"github.com/contember/sonda/internal/store"
)

// testClock runs with real time plus an offset a test moves forward.
type testClock struct{ offset atomic.Int64 }

func (c *testClock) now() time.Time { return time.Now().Add(time.Duration(c.offset.Load())) }

// expireTokens moves past the lifetime of every access token issued so far.
func (c *testClock) expireTokens() { c.offset.Add(int64(6 * time.Minute)) }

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
	if status, _ := env.signIn(t); status != http.StatusOK {
		t.Fatalf("callback: status %d", status)
	}
	env.clock.expireTokens()
	if status, _ := env.get(t, "/admin/identities"); status != http.StatusOK {
		t.Fatalf("administrator by role: status %d", status)
	}
	if redeemed, _ := idp.Refreshes(); redeemed != 1 {
		t.Errorf("an expired token was used without a refresh: %d refreshes", redeemed)
	}

	// The administrator role was removed at the authorization server; the viewer role stays.
	signInWithRoles(idp, "principal-carol", "", signin.ViewerRoleKey)
	if status, _ := env.get(t, "/admin/identities"); status != http.StatusOK {
		t.Errorf("before the token expired: status %d", status)
	}
	env.clock.expireTokens()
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
	if status, _ := env.signIn(t); status != http.StatusOK {
		t.Fatalf("callback: status %d", status)
	}
	env.clock.expireTokens()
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
	if status, _ := env.signIn(t); status != http.StatusOK {
		t.Fatalf("callback: status %d", status)
	}
	env.clock.expireTokens()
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
	if status, _ := env.signIn(t); status != http.StatusOK {
		t.Fatalf("callback: status %d", status)
	}
	env.clock.expireTokens()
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
	if redeemed, replayed := idp.Refreshes(); redeemed != 1 || replayed != 0 {
		t.Errorf("server saw %d refreshes, %d replays", redeemed, replayed)
	}
}

func TestUnreachableSignInServiceRefusesTheRequestButKeepsTheSession(t *testing.T) {
	env, idp := newSignInEnv(t)
	signInWithRoles(idp, "principal-carol", "", signin.AdminRoleKey)
	if status, _ := env.signIn(t); status != http.StatusOK {
		t.Fatalf("callback: status %d", status)
	}
	env.clock.expireTokens()
	idp.Close()
	if status, _ := env.get(t, "/admin/identities"); status != http.StatusServiceUnavailable {
		t.Errorf("role not confirmed: status %d", status)
	}
	if _, err := env.store.AdminSession(context.Background(), env.sessionHash(t)); err != nil {
		t.Errorf("session ended without a refusal: %v", err)
	}
}

func TestReusesARefreshedTokenUntilItExpires(t *testing.T) {
	env, idp := newSignInEnv(t)
	signInWithRoles(idp, "principal-carol", "", signin.AdminRoleKey)
	if status, _ := env.signIn(t); status != http.StatusOK {
		t.Fatalf("callback: status %d", status)
	}
	env.clock.expireTokens()
	for range 3 {
		if status, _ := env.get(t, "/admin/identities"); status != http.StatusOK {
			t.Fatalf("identities: status %d", status)
		}
	}
	if redeemed, _ := idp.Refreshes(); redeemed != 1 {
		t.Errorf("a refreshed token that had not expired was refreshed again: %d refreshes", redeemed)
	}
}

func TestRefreshedTokenForAnotherSubjectEndsTheSession(t *testing.T) {
	env, idp := newSignInEnv(t)
	signInWithRoles(idp, "principal-carol", "", signin.AdminRoleKey)
	if status, _ := env.signIn(t); status != http.StatusOK {
		t.Fatalf("callback: status %d", status)
	}
	env.clock.expireTokens()
	id := env.sessionHash(t)
	signInWithRoles(idp, "principal-mallory", "", signin.AdminRoleKey)
	if location := env.redirect(t, env.server.URL+"/admin/identities", http.StatusSeeOther); location != "/admin/login" {
		t.Errorf("refreshed token for another subject: redirect to %q", location)
	}
	if _, err := env.store.AdminSession(context.Background(), id); !errors.Is(err, store.ErrSessionNotFound) {
		t.Errorf("session outlived a token for another subject: %v", err)
	}
}

func TestServerErrorRefusesTheRequestButKeepsTheSession(t *testing.T) {
	env, idp := newSignInEnv(t)
	signInWithRoles(idp, "principal-carol", "", signin.AdminRoleKey)
	if status, _ := env.signIn(t); status != http.StatusOK {
		t.Fatalf("callback: status %d", status)
	}
	env.clock.expireTokens()
	idp.FailRefreshes(http.StatusBadGateway)
	if status, _ := env.get(t, "/admin/identities"); status != http.StatusServiceUnavailable {
		t.Errorf("role not confirmed: status %d", status)
	}
	idp.FailRefreshes(0)
	if status, _ := env.get(t, "/admin/identities"); status != http.StatusOK {
		t.Errorf("after the server recovered: status %d", status)
	}
}

func TestKeepsARotatedRefreshTokenWhoseAccessTokenFailsToVerify(t *testing.T) {
	env, idp := newSignInEnv(t)
	signInWithRoles(idp, "principal-carol", "", signin.AdminRoleKey)
	if status, _ := env.signIn(t); status != http.StatusOK {
		t.Fatalf("callback: status %d", status)
	}
	env.clock.expireTokens()
	// The server rotates the refresh token, but its access token names a key Sonda cannot find.
	idp.Tamper(func(header, claims map[string]any) {
		header["kid"] = "unknown-key"
		claims["roles"] = []string{signin.AdminRoleKey}
	})
	if status, _ := env.get(t, "/admin/identities"); status != http.StatusServiceUnavailable {
		t.Errorf("unverified token: status %d", status)
	}
	signInWithRoles(idp, "principal-carol", "", signin.AdminRoleKey)
	if status, _ := env.get(t, "/admin/identities"); status != http.StatusOK {
		t.Errorf("after a token that verifies: status %d", status)
	}
	if redeemed, replayed := idp.Refreshes(); redeemed != 2 || replayed != 0 {
		t.Errorf("server saw %d refreshes, %d replays", redeemed, replayed)
	}
}

func TestSignOutWorksWhileTheSignInServiceIsUnavailable(t *testing.T) {
	env, idp := newSignInEnv(t)
	signInWithRoles(idp, "principal-carol", "", signin.AdminRoleKey)
	if status, _ := env.signIn(t); status != http.StatusOK {
		t.Fatalf("callback: status %d", status)
	}
	env.clock.expireTokens()
	id := env.sessionHash(t)
	idp.Close()
	if status, _ := env.post(t, "/admin/logout", nil); status != http.StatusSeeOther {
		t.Errorf("sign-out: status %d", status)
	}
	if _, err := env.store.AdminSession(context.Background(), id); !errors.Is(err, store.ErrSessionNotFound) {
		t.Errorf("session outlived the sign-out: %v", err)
	}
	if got := strings.Join(env.auditIdentities(t), "\n"); !strings.Contains(got, "(unlinked) principal-carol POST /admin/logout") {
		t.Errorf("audit:\n%s", got)
	}
}

func TestStartingASignInDoesNotRefreshTheSessionItEnds(t *testing.T) {
	env, idp := newSignInEnv(t)
	signInWithRoles(idp, "principal-carol", "", signin.AdminRoleKey)
	if status, _ := env.signIn(t); status != http.StatusOK {
		t.Fatalf("callback: status %d", status)
	}
	env.clock.expireTokens()
	env.startSignIn(t)
	if redeemed, _ := idp.Refreshes(); redeemed != 0 {
		t.Errorf("refreshed a session that the new sign-in ends: %d refreshes", redeemed)
	}
}

func TestRefreshedTokenAlreadyPastItsExpiryEndsTheSession(t *testing.T) {
	env, idp := newSignInEnv(t)
	signInWithRoles(idp, "principal-carol", "", signin.AdminRoleKey)
	if status, _ := env.signIn(t); status != http.StatusOK {
		t.Fatalf("callback: status %d", status)
	}
	env.clock.expireTokens()
	id := env.sessionHash(t)
	// Expired by Sonda's clock, yet within the clock skew the verification tolerates.
	idp.Tamper(func(_, claims map[string]any) {
		claims["roles"] = []string{signin.AdminRoleKey}
		claims["exp"] = env.clock.now().Add(-10 * time.Second).Unix()
	})
	if location := env.redirect(t, env.server.URL+"/admin/identities", http.StatusSeeOther); location != "/admin/login" {
		t.Errorf("refreshed token already past its expiry: redirect to %q", location)
	}
	if _, err := env.store.AdminSession(context.Background(), id); !errors.Is(err, store.ErrSessionNotFound) {
		t.Errorf("session outlived a token already past its expiry: %v", err)
	}
}

func TestAnotherSiteCannotSignOut(t *testing.T) {
	env, idp := newSignInEnv(t)
	signInWithRoles(idp, "principal-carol", "", signin.AdminRoleKey)
	if status, _ := env.signIn(t); status != http.StatusOK {
		t.Fatalf("callback: status %d", status)
	}
	id := env.sessionHash(t)
	req, _ := http.NewRequest(http.MethodPost, env.server.URL+"/admin/logout", nil)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	resp, err := env.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode == http.StatusSeeOther {
		t.Errorf("cross-site sign-out: status %d", resp.StatusCode)
	}
	if _, err := env.store.AdminSession(context.Background(), id); err != nil {
		t.Errorf("a cross-site sign-out ended the session: %v", err)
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
