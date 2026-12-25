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
