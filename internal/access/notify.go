package access

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/contember/sonda/internal/config"
)

const noticeTimeout = 10 * time.Second

// notifier posts one Slack message per new request. The message names nobody and nothing, only
// links the request: a channel may be read by people who may not know the catalogue.
type notifier struct {
	webhook string
	baseURL string
	client  *http.Client
	log     *slog.Logger
}

// newNotifier returns nil when no webhook is configured.
func newNotifier(admin *config.Admin, log *slog.Logger) *notifier {
	if admin == nil || admin.RequestWebhook == "" {
		return nil
	}
	client := &http.Client{
		Timeout: noticeTimeout,
		// Following a redirect would send the webhook's URL, a secret, as the referrer.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return &notifier{webhook: admin.RequestWebhook, baseURL: admin.OAuth.URL, client: client, log: log}
}

// send posts the notice in the background: a request is filed even when Slack is down.
func (n *notifier) send(requestID int64) {
	if n == nil {
		return
	}
	go func() {
		if err := n.post(requestID); err != nil {
			n.log.Error("access request notice failed", "request", requestID, "error", err)
		}
	}()
}

func (n *notifier) post(requestID int64) error {
	ctx, cancel := context.WithTimeout(context.Background(), noticeTimeout)
	defer cancel()
	body, err := json.Marshal(struct {
		Text string `json:"text"`
	}{fmt.Sprintf("New access request in Sonda: <%s/admin/requests/%d>", n.baseURL, requestID)})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.webhook, bytes.NewReader(body))
	if err != nil {
		return withoutURL(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := n.client.Do(req)
	if err != nil {
		return withoutURL(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("webhook answered HTTP %d", resp.StatusCode)
	}
	return nil
}

// withoutURL drops the webhook's URL, which is a secret, from an HTTP client error.
func withoutURL(err error) error {
	if e, ok := errors.AsType[*url.Error](err); ok {
		return e.Err
	}
	return err
}
