package admin

import (
	"io"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"
)

var staticLinkPattern = regexp.MustCompile(`(?:href|src)="(/admin/static/[^"]+)"`)

// Pages link the static assets by a URL that changes with their content, and that URL is
// cached for good, so a deploy that changes an asset reaches browsers and the edge at once.
func TestStaticAssetsAreVersioned(t *testing.T) {
	env := newTestEnv(t)
	status, body := env.get(t, "/admin/login")
	if status != http.StatusOK {
		t.Fatalf("login page: status %d", status)
	}
	links := staticLinkPattern.FindAllStringSubmatch(body, -1)
	if len(links) != 2 {
		t.Fatalf("want 2 static links, got %v in:\n%s", links, body)
	}
	for _, link := range links {
		versioned := strings.ReplaceAll(link[1], "&amp;", "&")
		path, version, ok := strings.Cut(versioned, "?v=")
		if !ok || version == "" {
			t.Fatalf("static link %q has no version", versioned)
		}
		resp := fetch(t, env, versioned)
		if got := resp.Header.Get("Cache-Control"); got != "public, max-age=31536000, immutable" {
			t.Errorf("%s: Cache-Control %q", versioned, got)
		}
		// An unversioned or stale URL, e.g. an old instance asked for a new build's version
		// during a rollout, must not be pinned in a cache.
		for _, other := range []string{path, path + "?v=0000000000000000"} {
			if got := fetch(t, env, other).Header.Get("Cache-Control"); got != "no-cache" {
				t.Errorf("%s: Cache-Control %q", other, got)
			}
		}
	}
	if links[0][1] == links[1][1] {
		t.Errorf("assets share a URL: %s", links[0][1])
	}
}

// A missing asset may exist on a newer instance during a rollout, so its 404 must not be
// cached either.
func TestMissingStaticAssetIsNotCached(t *testing.T) {
	env := newTestEnv(t)
	for _, path := range []string{"/admin/static/new.js?v=0000000000000000", "/admin/static/new.js", "/admin/static/"} {
		if got := fetchStatus(t, env, path, http.StatusNotFound).Header.Get("Cache-Control"); got != "no-cache" {
			t.Errorf("%s: Cache-Control %q", path, got)
		}
	}
}

func TestStaticVersionFollowsContent(t *testing.T) {
	a, err := staticVersions(fstest.MapFS{"style.css": {Data: []byte("a")}})
	if err != nil {
		t.Fatal(err)
	}
	b, err := staticVersions(fstest.MapFS{"style.css": {Data: []byte("b")}})
	if err != nil {
		t.Fatal(err)
	}
	if a["style.css"] == "" || a["style.css"] == b["style.css"] {
		t.Errorf("versions %q and %q", a["style.css"], b["style.css"])
	}
}

func fetch(t *testing.T, env *testEnv, path string) *http.Response {
	t.Helper()
	return fetchStatus(t, env, path, http.StatusOK)
}

func fetchStatus(t *testing.T, env *testEnv, path string, status int) *http.Response {
	t.Helper()
	resp, err := env.client.Get(env.server.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != status {
		t.Fatalf("%s: status %d, want %d", path, resp.StatusCode, status)
	}
	return resp
}
