package admin

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"net/http"
	"strings"
)

const staticPrefix = "/admin/static/"

// staticVersions maps each file of the static assets to a hash of its content, so pages link
// a URL that changes with every build that changes the file.
func staticVersions(static fs.FS) (map[string]string, error) {
	versions := map[string]string{}
	err := fs.WalkDir(static, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		content, err := fs.ReadFile(static, name)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(content)
		versions[name] = hex.EncodeToString(sum[:8])
		return nil
	})
	return versions, err
}

// staticURL is the versioned URL of a static asset, for the templates.
func staticURL(versions map[string]string) func(name string) (string, error) {
	return func(name string) (string, error) {
		version, ok := versions[name]
		if !ok {
			return "", fmt.Errorf("no static asset %q", name)
		}
		return staticPrefix + name + "?v=" + version, nil
	}
}

// staticHandler serves the static assets. A URL carrying the version of the content served
// here never changes, so browsers and the edge keep it; any other request is revalidated,
// so during a rollout an old instance never pins its content under a new version.
func staticHandler(static fs.FS, versions map[string]string) http.Handler {
	files := http.FileServerFS(static)
	return http.StripPrefix(staticPrefix, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/")
		version, ok := versions[name]
		if !ok {
			// Answered here, not by the file server: its error replies drop Cache-Control, and
			// an edge would then cache the 404 of an asset a newer instance already has.
			w.Header().Set("Cache-Control", "no-cache")
			http.NotFound(w, r)
			return
		}
		if r.URL.Query().Get("v") == version {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
		files.ServeHTTP(w, r)
	}))
}
