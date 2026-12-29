package httpapi

import (
	"net/http"
	"strings"
	"testing"

	"github.com/contember/sonda/api"
)

func TestErrorMessagesAreRedacted(t *testing.T) {
	e := newTestEnv(t)
	e.upstream.mu.Lock()
	e.upstream.promError = `label {"db_password":"hunter2"} is not valid`
	e.upstream.mu.Unlock()
	var resp api.ErrorResponse
	status := e.call(t, "agent-token", "POST", "/v1/services/api/metrics/query", map[string]any{"since": "1h", "query": "up"}, &resp)
	if status == http.StatusOK || strings.Contains(resp.Error.Message, "hunter2") || !strings.Contains(resp.Error.Message, "[REDACTED]") {
		t.Errorf("status %d, message %q, want the value redacted", status, resp.Error.Message)
	}
}

func TestWrongTokenMessageIsReadable(t *testing.T) {
	e := newTestEnv(t)
	var resp api.ErrorResponse
	status := e.call(t, "wrong", "GET", "/v1/services", nil, &resp)
	if status != http.StatusUnauthorized || resp.Error.Code != api.CodeUnauthenticated {
		t.Errorf("status %d, code %s", status, resp.Error.Code)
	}
	if resp.Error.Message != "missing or invalid access token" {
		t.Errorf("message %q is not the server's own text", resp.Error.Message)
	}
}

// The source's answer is cut before it is redacted, so the cut must not leave half a secret.
func TestCutErrorMessageKeepsNoPartOfASecret(t *testing.T) {
	e := newTestEnv(t)
	e.upstream.mu.Lock()
	e.upstream.tempoError = strings.Repeat("x", 270) + " postgres://user:hunter2-and-a-long-rest-of-the-password@db/app"
	e.upstream.mu.Unlock()
	var resp api.ErrorResponse
	e.call(t, "agent-token", "POST", "/v1/services/api/traces/query", api.TraceQueryRequest{Query: "{}"}, &resp)
	if !strings.Contains(resp.Error.Message, "xxx") || strings.Contains(resp.Error.Message, "hunter2") {
		t.Errorf("message %q, want the source's text without the password", resp.Error.Message)
	}
}
