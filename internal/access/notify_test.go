package access

import (
	"context"
	"crypto/sha256"
	"encoding/json"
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

func TestNoticePost(t *testing.T) {
	request := store.AccessRequest{ID: 12, Identity: "alice", Project: "shop", Environment: "production",
		Capabilities: []api.Capability{api.CapabilityErrors, api.CapabilityLogs}, DurationDays: 30, Reason: "the reason stays in Sonda"}
	var message struct{ Text string }
	status := http.StatusOK
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&message); err != nil {
			t.Error(err)
		}
		w.WriteHeader(status)
	}))
	admin := &config.Admin{OAuth: &config.AdminOAuth{URL: "https://sonda.example.com"}, RequestWebhook: server.URL + "/services/webhook-secret"}
	n := newNotifier(admin, slog.New(slog.DiscardHandler))
	if err := n.post(request); err != nil {
		t.Fatal(err)
	}
	want := "New access request in Sonda\n`alice` asks for `errors`, `logs` of `shop` in `production`, 30 days.\n<https://sonda.example.com/admin/requests/12|Open the request>"
	if message.Text != want {
		t.Errorf("posted %q, want %q", message.Text, want)
	}
	status = http.StatusNotFound
	if err := n.post(request); err == nil || strings.Contains(err.Error(), "webhook-secret") {
		t.Errorf("error %v", err)
	}
	redirected := false
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { redirected = true }))
	defer target.Close()
	moved := httptest.NewServer(http.RedirectHandler(target.URL, http.StatusFound))
	defer moved.Close()
	n.webhook = moved.URL + "/services/webhook-secret"
	if err := n.post(request); err == nil || redirected {
		t.Errorf("followed a redirect: %v, error %v", redirected, err)
	}
	n.webhook = server.URL + "/services/webhook-secret"
	server.Close()
	if err := n.post(request); err == nil || strings.Contains(err.Error(), "webhook-secret") {
		t.Errorf("error %v", err)
	}
}

func TestSlackValueIsShownLiterally(t *testing.T) {
	for value, want := range map[string]string{
		"":                            "`(empty)`",
		"\u200b":                      "`(empty)`",
		"shop":                        "`shop`",
		"<!channel> <@U012AB3CD>":     "`&lt;!channel&gt; &lt;@U012AB3CD&gt;`",
		"<https://evil.example|ok>":   "`&lt;https://evil.example|ok&gt;`",
		"a&lt;!here&gt;":              "`a&amp;lt;!here&amp;gt;`",
		"a` <!here> `b":               "`a' &lt;!here&gt; 'b`",
		"a\n<!here>\r\n\tb":           "`a &lt;!here&gt; b`",
		"a\u202eb\u200bc\x00d":        "`a b c d`",
		strings.Repeat("ž", 80):       "`" + strings.Repeat("ž", 80) + "`",
		strings.Repeat("ž", 81):       "`" + strings.Repeat("ž", 79) + "…`",
		strings.Repeat("<", 200):      "`" + strings.Repeat("&lt;", 79) + "…`",
		"*b* _i_ ~s~ :tada: @here #x": "`*b* _i_ ~s~ :tada: @here #x`",
	} {
		if got := slackValue(value); got != want {
			t.Errorf("%q: %q, want %q", value, got, want)
		}
	}
}

func TestNoticeEscapesEveryName(t *testing.T) {
	n := &notifier{baseURL: "https://sonda.example.com"}
	const mention = "` <!channel> `"
	got := n.text(store.AccessRequest{ID: 1, Identity: mention, Project: mention, Environment: mention, Capabilities: []api.Capability{mention}, Reason: "<!channel>"})
	if strings.Count(got, "<") != 1 || strings.Count(got, "`") != 8 || strings.Contains(got, "<!") {
		t.Errorf("notice %q", got)
	}
}

func TestNoticeNamesEveryCapability(t *testing.T) {
	n := &notifier{baseURL: "https://sonda.example.com"}
	request := store.AccessRequest{ID: 1, Identity: "alice", Project: "shop", Environment: "production"}
	for _, c := range api.Capabilities {
		if Requestable(c) {
			request.Capabilities = append(request.Capabilities, c)
		}
	}
	got := n.text(request)
	for _, c := range request.Capabilities {
		if !strings.Contains(got, "`"+string(c)+"`") {
			t.Errorf("notice omits %s: %q", c, got)
		}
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
	newNotifier(&config.Admin{}, nil).send(store.AccessRequest{})
	newNotifier(nil, nil).send(store.AccessRequest{})
}
