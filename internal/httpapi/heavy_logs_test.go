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
		// reads is empty when it depends on how the current time falls on whole steps.
		reads string
	}{
		{"lines", logsQueryPath, logQueryBody("4h", `{level="error"}`), "4h"},
		{"window", logsQueryPath, logQueryBody("1m", `count_over_time({level="error"}[24h])`), ""},
		{"two selectors", logsQueryPath, logQueryBody("2h", `count_over_time({a="b"}[5m]) / count_over_time({}[5m])`), ""},
		{"search", logsSearchPath, map[string]any{"since": "1d"}, "1d"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var resp api.ErrorResponse
			status := e.call(t, "agent-token", "POST", tt.path, tt.body, &resp)
			if status != http.StatusUnprocessableEntity || resp.Error.Code != api.CodeLimitExceeded {
				t.Fatalf("status %d, error %+v", status, resp.Error)
			}
			for _, want := range []string{"reads " + tt.reads, " of logs", "limit of 3h", "shorter range", "stream labels", "line filter"} {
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

// Loki widens the range of a metric query to whole steps, so a long step reads a long time.
func TestStepCountsAsReadLogs(t *testing.T) {
	e := newTestEnv(t)
	body := logQueryBody("1m", `count_over_time({level="error"}[1m])`)
	body["step"] = "7d"
	var resp api.ErrorResponse
	if status := e.call(t, "agent-token", "POST", logsQueryPath, body, &resp); status != http.StatusUnprocessableEntity || !strings.Contains(resp.Error.Message, "whole steps") {
		t.Errorf("a step of 7d: status %d, error %+v", status, resp.Error)
	}
	// Whole hours: 02:00 to 04:00 with [1h] reads exactly 3 hours.
	day := time.Now().UTC().Truncate(24 * time.Hour).Add(-24 * time.Hour)
	aligned := map[string]any{"from": day.Add(2 * time.Hour), "to": day.Add(4 * time.Hour), "step": "1h", "query": `count_over_time({level="error"}[1h])`}
	if status := e.call(t, "agent-token", "POST", logsQueryPath, aligned, nil); status != http.StatusOK {
		t.Errorf("an aligned piece of 3 hours: status %d", status)
	}
	aligned["from"], aligned["to"] = day.Add(150*time.Minute), day.Add(270*time.Minute)
	if status := e.call(t, "agent-token", "POST", logsQueryPath, aligned, nil); status != http.StatusUnprocessableEntity {
		t.Errorf("the same piece off whole hours reads 4 hours: status %d", status)
	}
}

func TestIdentityRangeLimitOnLogsSaysHowToNarrow(t *testing.T) {
	e := newTestEnv(t)
	for path, body := range map[string]any{logsQueryPath: logQueryBody("14d", `{}`), logsSearchPath: map[string]any{"since": "14d"}} {
		var resp api.ErrorResponse
		status := e.call(t, "agent-token", "POST", path, body, &resp)
		if status != http.StatusUnprocessableEntity {
			t.Errorf("%s: status %d", path, status)
		}
		for _, want := range []string{"range 2w exceeds the limit of 1w", "at most 3h", "shorter range", "stream labels", "line filter"} {
			if !strings.Contains(resp.Error.Message, want) {
				t.Errorf("%s: message %q does not contain %q", path, resp.Error.Message, want)
			}
		}
	}
}

// A heavy query would hold the only concurrent query of such an identity.
func TestIdentityWithOneConcurrentQueryRunsNoHeavyOne(t *testing.T) {
	e := newTestEnv(t)
	var resp api.ErrorResponse
	if status := e.call(t, "single-token", "POST", logsQueryPath, logQueryBody("150m", `{}`), &resp); status != http.StatusUnprocessableEntity || !strings.Contains(resp.Error.Message, "limit of 2h") {
		t.Errorf("heavy query: status %d, error %+v", status, resp.Error)
	}
	if status := e.call(t, "single-token", "POST", logsQueryPath, logQueryBody("2h", `{}`), nil); status != http.StatusOK {
		t.Errorf("light query: status %d", status)
	}
}

// Following a step hint would not help a query that reads too much at any step.
func TestReadLimitIsReportedBeforeAFineStep(t *testing.T) {
	e := newTestEnv(t)
	for since, query := range map[string]string{"6h": `count_over_time({a="b"}[1m])`, "1m": `count_over_time({a="b"}[7d])`} {
		body := logQueryBody(since, query)
		body["step"] = "1s"
		var resp api.ErrorResponse
		if status := e.call(t, "agent-token", "POST", logsQueryPath, body, &resp); status != http.StatusUnprocessableEntity || !strings.Contains(resp.Error.Message, "limit of 3h") {
			t.Errorf("since %s, %s: status %d, error %+v", since, query, status, resp.Error)
		}
	}
}
