package access

import (
	"context"
	"crypto/sha256"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/config"
	"github.com/contember/sonda/internal/identities"
	"github.com/contember/sonda/internal/store"
)

func TestNoticeOnlyLinksTheRequest(t *testing.T) {
	var body string
	status := http.StatusOK
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		body = string(data)
		w.WriteHeader(status)
	}))
	admin := &config.Admin{OAuth: &config.AdminOAuth{URL: "https://sonda.example.com"}, RequestWebhook: server.URL + "/services/webhook-secret"}
	n := newNotifier(admin, slog.New(slog.DiscardHandler))
	if err := n.post(12); err != nil {
		t.Fatal(err)
	}
	if want := "{\"text\":\"New access request in Sonda: \\u003chttps://sonda.example.com/admin/requests/12\\u003e\"}"; body != want {
		t.Errorf("posted %s, want %s", body, want)
	}
	status = http.StatusNotFound
	if err := n.post(12); err == nil || strings.Contains(err.Error(), "webhook-secret") {
		t.Errorf("error %v", err)
	}
	redirected := false
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { redirected = true }))
	defer target.Close()
	moved := httptest.NewServer(http.RedirectHandler(target.URL, http.StatusFound))
	defer moved.Close()
	n.webhook = moved.URL + "/services/webhook-secret"
	if err := n.post(12); err == nil || redirected {
		t.Errorf("followed a redirect: %v, error %v", redirected, err)
	}
	n.webhook = server.URL + "/services/webhook-secret"
	server.Close()
	if err := n.post(12); err == nil || strings.Contains(err.Error(), "webhook-secret") {
		t.Errorf("error %v", err)
	}
}

func TestOneNoticePerAcceptedRequest(t *testing.T) {
	notices := make(chan struct{}, 10)
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { notices <- struct{}{} }))
	defer server.Close()
	cfg, err := config.Parse([]byte(`
sources:
  loki: { type: loki, url: "http://loki:3100" }
projects:
  shop: { services: { shop: { environments: { production: { logs: { source: loki, selector: '{app="shop"}' } } } } } }
`), func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	cfg.Admin = &config.Admin{OAuth: &config.AdminOAuth{URL: "https://sonda.example.com"}, RequestWebhook: server.URL}
	st, err := store.Open(filepath.Join(t.TempDir(), "sonda.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	other := identities.Grant{Project: "other", Environment: "production", Capability: api.CapabilityLogs}
	if err := st.Create(ctx, identities.Identity{Name: "alice", TokenSHA256: sha256.Sum256(nil), Grants: []identities.Grant{other}, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	s := New(cfg, st, slog.New(slog.DiscardHandler))
	ask := api.CreateAccessRequest{Project: "shop", Environment: "production", Capabilities: []api.Capability{api.CapabilityLogs}, Reason: "on call"}
	if _, err := s.Request(ctx, "alice", ask, true); err == nil {
		t.Error("accepted without the role")
	}
	if err := st.SetRequester(ctx, "alice", true); err != nil {
		t.Fatal(err)
	}
	request, err := s.Request(ctx, "alice", ask, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Request(ctx, "alice", ask, true); err == nil {
		t.Error("accepted twice")
	}
	select {
	case <-notices:
	case <-time.After(5 * time.Second):
		t.Fatal("no notice")
	}
	select {
	case <-notices:
		t.Error("a second notice")
	case <-time.After(200 * time.Millisecond):
	}

	// Temporary access can be asked for again, to keep it.
	if err := s.Approve(ctx, request, request.Capabilities, 7, "x"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Request(ctx, "alice", ask, true); err != nil {
		t.Errorf("permanent access while the temporary lasts: %v", err)
	}
}

func TestNoNoticeWithoutAWebhook(t *testing.T) {
	newNotifier(&config.Admin{}, nil).send(1)
	newNotifier(nil, nil).send(1)
}
