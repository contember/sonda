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
	"strings"
	"time"
	"unicode"

	"github.com/contember/sonda/internal/config"
	"github.com/contember/sonda/internal/store"
)

const noticeTimeout = 10 * time.Second

// maxNoticeValue caps each name in a notice, in characters.
const maxNoticeValue = 80

// notifier posts one Slack message per new request.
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
func (n *notifier) send(request store.AccessRequest) {
	if n == nil {
		return
	}
	go func() {
		if err := n.post(request); err != nil {
			n.log.Error("access request notice failed", "request", request.ID, "error", err)
		}
	}()
}

func (n *notifier) post(request store.AccessRequest) error {
	ctx, cancel := context.WithTimeout(context.Background(), noticeTimeout)
	defer cancel()
	body, err := json.Marshal(struct {
		Text string `json:"text"`
	}{n.text(request)})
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

// text says who asks for what and links the request. It leaves out the reason: that is free text,
// possibly written by an agent, and belongs where an administrator decides.
func (n *notifier) text(r store.AccessRequest) string {
	// Each on its own, so the cap of one name never cuts a capability off the list.
	capabilities := make([]string, len(r.Capabilities))
	for i, c := range r.Capabilities {
		capabilities[i] = slackValue(string(c))
	}
	return fmt.Sprintf("New access request in Sonda\n%s asks for %s of %s in %s, %s.\n<%s/admin/requests/%d|Open the request>",
		slackValue(r.Identity), strings.Join(capabilities, ", "), slackValue(r.Project), slackValue(r.Environment),
		DurationLabel(r.DurationDays), n.baseURL, r.ID)
}

var slackEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "`", "'")

// slackValue shows a value literally, as a code span on one line: Slack then formats nothing in
// it, and without < and > it holds no mention and no link of its own.
func slackValue(value string) string {
	value = strings.Map(func(r rune) rune {
		if !unicode.IsGraphic(r) {
			return ' '
		}
		return r
	}, value)
	value = strings.Join(strings.Fields(value), " ")
	if value == "" {
		value = "(empty)"
	}
	if runes := []rune(value); len(runes) > maxNoticeValue {
		value = string(runes[:maxNoticeValue-1]) + "…"
	}
	return "`" + slackEscaper.Replace(value) + "`"
}

// withoutURL drops the webhook's URL, which is a secret, from an HTTP client error.
func withoutURL(err error) error {
	if e, ok := errors.AsType[*url.Error](err); ok {
		return e.Err
	}
	return err
}
