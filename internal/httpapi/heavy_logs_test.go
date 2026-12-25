package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/contember/sonda/api"
)

const (
	logsQueryPath  = "/v1/services/api/logs/query"
	logsSearchPath = "/v1/services/api/logs/search"
)

func logQueryBody(since, query string) map[string]any {
	return map[string]any{"since": since, "query": query}
}

func TestLogQueryOverTheReadLimitIsRefused(t *testing.T) {
	e := newTestEnv(t)
	for _, tt := range []struct {
		name, path string
		body       map[string]any
		reads      string
	}{
		{"lines", logsQueryPath, logQueryBody("4h", `{level="error"}`), "4h"},
		{"window", logsQueryPath, logQueryBody("1m", `count_over_time({level="error"}[24h])`), "1d1m"},
		{"two selectors", logsQueryPath, logQueryBody("2h", `count_over_time({a="b"}[5m]) / count_over_time({}[5m])`), "4h10m"},
		{"search", logsSearchPath, map[string]any{"since": "1d"}, "1d"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var resp api.ErrorResponse
			status := e.call(t, "agent-token", "POST", tt.path, tt.body, &resp)
			if status != http.StatusUnprocessableEntity || resp.Error.Code != api.CodeLimitExceeded {
				t.Fatalf("status %d, error %+v", status, resp.Error)
			}
			for _, want := range []string{"reads " + tt.reads + " of logs", "limit of 3h", "shorter range or window", "stream labels", "line filter"} {
				if !strings.Contains(resp.Error.Message, want) {
					t.Errorf("message %q does not contain %q", resp.Error.Message, want)
				}
			}
		})
	}
	e.upstream.mu.Lock()
	defer e.upstream.mu.Unlock()
	if len(e.upstream.queries) != 0 {
		t.Errorf("refused queries reached Loki: %q", e.upstream.queries)
	}
}

// startHeld sends a heavy query that Loki holds and returns once Loki has it.
func startHeld(t *testing.T, e *testEnv, ctx context.Context, token string) (done <-chan int) {
	t.Helper()
	data, err := json.Marshal(logQueryBody("150m", `{level="error"} | hold="1"`))
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(ctx, "POST", e.server.URL+logsQueryPath, bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	status := make(chan int, 1)
	go func() {
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			status <- 0
			return
		}
		_ = resp.Body.Close()
		status <- resp.StatusCode
	}()
	select {
	case <-e.upstream.lokiHeld:
	case got := <-status:
		t.Fatalf("held query ended early with status %d", got)
	case <-time.After(10 * time.Second):
		t.Fatal("held query did not reach Loki")
	}
	return status
}

func TestOneHeavyLogQueryPerIdentity(t *testing.T) {
	e := newTestEnv(t)
	release := e.upstream.holdLoki()
	defer release()
	first := startHeld(t, e, context.Background(), "agent-token")

	heavy := logQueryBody("150m", `{level="error"}`)
	for path, body := range map[string]any{logsQueryPath: heavy, logsSearchPath: map[string]any{"since": "150m"}} {
		var resp api.ErrorResponse
		if status := e.call(t, "agent-token", "POST", path, body, &resp); status != http.StatusTooManyRequests || resp.Error.Code != api.CodeRateLimited ||
			!strings.Contains(resp.Error.Message, "another heavy log query of this identity is running") {
			t.Errorf("second heavy query on %s: status %d, error %+v", path, status, resp.Error)
		}
	}
	// Light: a short range with a small window, and a range at the threshold.
	if status := e.call(t, "agent-token", "POST", logsQueryPath, logQueryBody("1h", `count_over_time({level="error"}[5m])`), nil); status != http.StatusOK {
		t.Errorf("light query beside a heavy one: status %d", status)
	}
	if status := e.call(t, "agent-token", "POST", logsSearchPath, map[string]any{"since": "2h"}, nil); status != http.StatusOK {
		t.Errorf("light search beside a heavy one: status %d", status)
	}
	if status := e.call(t, "other-token", "POST", logsQueryPath, heavy, nil); status != http.StatusOK {
		t.Errorf("heavy query of another identity: status %d", status)
	}

	release()
	if status := <-first; status != http.StatusOK {
		t.Errorf("first heavy query: status %d", status)
	}
	if status := e.call(t, "agent-token", "POST", logsQueryPath, heavy, nil); status != http.StatusOK {
		t.Errorf("heavy query after the first one ended: status %d", status)
	}
}

func TestCancelledHeavyLogQueryReleasesItsPlace(t *testing.T) {
	e := newTestEnv(t)
	release := e.upstream.holdLoki()
	defer release()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	first := startHeld(t, e, ctx, "agent-token")
	cancel()
	<-first
	// The request line is logged after the place is released.
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(e.log.String(), "path="+logsQueryPath) {
		if time.Now().After(deadline) {
			t.Fatal("the cancelled request did not end")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if status := e.call(t, "agent-token", "POST", logsQueryPath, logQueryBody("150m", `{level="error"}`), nil); status != http.StatusOK {
		t.Errorf("heavy query after a cancelled one: status %d", status)
	}
}
