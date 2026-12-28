package access

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/contember/sonda/internal/config"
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
	server.Close()
	var log bytes.Buffer
	n.log = slog.New(slog.NewTextHandler(&log, nil))
	err := n.post(12)
	if err == nil || strings.Contains(err.Error(), "webhook-secret") {
		t.Errorf("error %v", err)
	}
}

func TestNoNoticeWithoutAWebhook(t *testing.T) {
	newNotifier(&config.Admin{}, nil).send(1)
	newNotifier(nil, nil).send(1)
}
