package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/contember/sonda/internal/client"
	"github.com/contember/sonda/internal/token"
)

// tempConfig moves the config of every operating system to a temporary directory.
func tempConfig(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	for _, name := range []string{"XDG_CONFIG_HOME", "HOME", "AppData"} {
		t.Setenv(name, home)
	}
	path, err := configPath()
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func sondaServer(t *testing.T, validToken string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+validToken {
			w.WriteHeader(http.StatusUnauthorized)
			w.Write([]byte(`{"error":{"code":"unauthenticated","message":"invalid token"}}`))
			return
		}
		w.Write([]byte(`{"data":[],"meta":{}}`))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func runLogin(t *testing.T, stdin string, args ...string) error {
	t.Helper()
	cmd := newRootCmd()
	cmd.SetArgs(append([]string{"auth", "login"}, args...))
	cmd.SetIn(strings.NewReader(stdin))
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	return cmd.Execute()
}

func TestLoginSavesConfigWithPrivateMode(t *testing.T) {
	path := tempConfig(t)
	t.Setenv("SONDA_URL", "")
	t.Setenv("SONDA_TOKEN", "")
	srv := sondaServer(t, "sonda_good")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("token: sonda_old\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := runLogin(t, "sonda_good\n", "--url", srv.URL); err != nil {
		t.Fatal(err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("mode = %04o, want 0600", perm)
	}
	got, err := readConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != (fileConfig{URL: srv.URL, Token: "sonda_good"}) {
		t.Errorf("config = %+v", got)
	}
}

func TestLoginRejectsInvalidToken(t *testing.T) {
	path := tempConfig(t)
	srv := sondaServer(t, "sonda_good")

	err := runLogin(t, "sonda_bad\n", "--url", srv.URL)
	var apiErr *client.Error
	if !errors.As(err, &apiErr) || apiErr.Code != "unauthenticated" {
		t.Fatalf("err = %v, want unauthenticated", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("config was written: %v", err)
	}
}

// signInServer approves the first token it sees after pending questions; each answer in failures
// is given once before that.
func signInServer(t *testing.T, pending int, failures ...int) (srv *httptest.Server, asked *[]string) {
	t.Helper()
	asked = &[]string{}
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/sign-in" {
			http.NotFound(w, r)
			return
		}
		*asked = append(*asked, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		n := len(*asked) - 1
		if n >= 1 && n <= len(failures) {
			w.WriteHeader(failures[n-1])
			return
		}
		identity := ""
		if n > pending {
			identity = "alice"
		}
		fmt.Fprintf(w, `{"data":{"url":"http://%s/admin/cli","identity":%q},"meta":{}}`, r.Host, identity)
	}))
	t.Cleanup(srv.Close)
	return srv, asked
}

func fastSignIn(t *testing.T, timeout time.Duration) {
	t.Helper()
	poll, limit, open := signInPoll, signInTimeout, openBrowser
	signInPoll, signInTimeout = time.Millisecond, timeout
	openBrowser = func(string) { t.Error("opened a browser without a terminal") }
	t.Cleanup(func() { signInPoll, signInTimeout, openBrowser = poll, limit, open })
}

func TestWebLoginWaitsForTheApproval(t *testing.T) {
	path := tempConfig(t)
	t.Setenv("SONDA_TOKEN", "")
	fastSignIn(t, time.Minute)
	// A restart of the server and a rate limit on the way must not lose the sign-in.
	srv, asked := signInServer(t, 4, http.StatusBadGateway, http.StatusTooManyRequests)

	var out, prompt bytes.Buffer
	cmd := newRootCmd()
	cmd.SetArgs([]string{"auth", "login", "--web", "--url", srv.URL, "--name", "my laptop"})
	cmd.SetIn(strings.NewReader(""))
	cmd.SetOut(&out)
	cmd.SetErr(&prompt)
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	saved, err := readConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	secret := (*asked)[0]
	if saved != (fileConfig{URL: srv.URL, Token: secret}) || !strings.HasPrefix(secret, "sonda_") {
		t.Errorf("saved %+v", saved)
	}
	request := token.Request{Hash: sha256.Sum256([]byte(secret)), Name: "my laptop"}
	code, err := request.Code(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	shown := out.String() + prompt.String()
	if !strings.Contains(shown, srv.URL+"/admin/cli?"+request.Values().Encode()) || !strings.Contains(shown, code) || !strings.Contains(shown, "as alice") {
		t.Errorf("output:\n%s", shown)
	}
	if strings.Contains(shown, secret) {
		t.Error("the token was printed")
	}
}

func TestWebLoginFails(t *testing.T) {
	old := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(old.Close)
	waiting, _ := signInServer(t, 1<<30)
	refusing, _ := signInServer(t, 1<<30, http.StatusForbidden)
	relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(`{"data":{"url":"https://sonda.example.com/admin/cli"}}`))
	}))
	t.Cleanup(relay.Close)
	hostile := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(`{"data":{"url":"file:///etc/passwd"}}`))
	}))
	t.Cleanup(hostile.Close)
	for name, tt := range map[string]struct{ url, want string }{
		"server without browser sign-in": {old.URL, "--with-token"},
		"nobody confirms":                {waiting.URL, "not confirmed in time"},
		"the server refuses":             {refusing.URL, "403"},
		"address that is not a web page": {hostile.URL, "another address"},
		"page of another server":         {relay.URL, "another address"},
	} {
		t.Run(name, func(t *testing.T) {
			path := tempConfig(t)
			fastSignIn(t, 50*time.Millisecond)
			if err := runLogin(t, "", "--web", "--url", tt.url); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v, want %q", err, tt.want)
			}
			if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("config was written: %v", err)
			}
		})
	}
}

func TestCheckConfigMode(t *testing.T) {
	tests := []struct {
		name        string
		interactive bool
		answer      string
		want        os.FileMode
	}{
		{name: "non-interactive only warns", want: 0o644},
		{name: "accepted by default", interactive: true, answer: "\n", want: 0o600},
		{name: "declined", interactive: true, answer: "n\n", want: 0o644},
		{name: "no answer", interactive: true, want: 0o644},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(path, nil, 0o644); err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			checkConfigMode(path, 0o644, strings.NewReader(tt.answer), &out, tt.interactive)

			if !strings.Contains(out.String(), "accessible by other users") {
				t.Errorf("no warning in %q", out.String())
			}
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if perm := info.Mode().Perm(); perm != tt.want {
				t.Errorf("mode = %04o, want %04o", perm, tt.want)
			}
		})
	}
}
