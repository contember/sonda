package upstream

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/config"
)

func TestCredentialsStayOnSourceOrigin(t *testing.T) {
	type seen struct{ auth, header string }
	var foreign, own []seen
	foreignServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		foreign = append(foreign, seen{r.Header.Get("Authorization"), r.Header.Get("X-Secret")})
	}))
	defer foreignServer.Close()
	ownServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		own = append(own, seen{r.Header.Get("Authorization"), r.Header.Get("X-Secret")})
		switch r.URL.Path {
		case "/same":
			http.Redirect(w, r, "/target", http.StatusFound)
		case "/away":
			http.Redirect(w, r, foreignServer.URL+"/target", http.StatusFound)
		}
	}))
	defer ownServer.Close()

	client := HTTPClient(&config.Source{
		Name:    "test",
		URL:     ownServer.URL,
		Auth:    config.Auth{Type: config.AuthBearer, Token: "secret-token"},
		Headers: map[string]string{"X-Secret": "secret-header"},
	}, nil)
	for _, path := range []string{"/same", "/away"} {
		resp, err := client.Get(ownServer.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}

	want := seen{"Bearer secret-token", "secret-header"}
	if len(own) != 3 {
		t.Fatalf("own origin got %d requests, want 3", len(own))
	}
	for i, s := range own {
		if s != want {
			t.Errorf("own origin request %d got %+v, want %+v", i, s, want)
		}
	}
	if len(foreign) != 1 {
		t.Fatalf("foreign origin got %d requests, want 1", len(foreign))
	}
	if foreign[0] != (seen{}) {
		t.Errorf("foreign origin got credentials %+v", foreign[0])
	}
}

func TestCredentialsGoToEveryOriginOfTheSource(t *testing.T) {
	auth := map[string]string{}
	handler := func(name string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { auth[name] = r.Header.Get("Authorization") })
	}
	errorsServer, telemetryServer, foreignServer := httptest.NewServer(handler("errors")), httptest.NewServer(handler("telemetry")), httptest.NewServer(handler("foreign"))
	defer errorsServer.Close()
	defer telemetryServer.Close()
	defer foreignServer.Close()

	client := HTTPClient(&config.Source{
		Name:                    "bs",
		Type:                    config.SourceBetterStack,
		URL:                     errorsServer.URL,
		BetterStackTelemetryURL: telemetryServer.URL,
		Auth:                    config.Auth{Type: config.AuthBearer, Token: "secret-token"},
	}, nil)
	for _, target := range []string{errorsServer.URL, telemetryServer.URL, foreignServer.URL} {
		resp, err := client.Get(target)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	if auth["errors"] != "Bearer secret-token" || auth["telemetry"] != "Bearer secret-token" || auth["foreign"] != "" {
		t.Errorf("authorization by origin = %v", auth)
	}
}

type fakeTokens struct {
	token string
	err   error
}

func (f fakeTokens) Token(context.Context) (string, error) { return f.token, f.err }

func TestEKSAuth(t *testing.T) {
	var got string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("Authorization")
	}))
	defer server.Close()
	src := &config.Source{Name: "eks", URL: server.URL, Auth: config.Auth{Type: config.AuthEKS}}

	resp, err := HTTPClient(src, fakeTokens{token: "k8s-aws-v1.abc"}).Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if got != "Bearer k8s-aws-v1.abc" {
		t.Errorf("Authorization = %q", got)
	}

	// A credential failure is not shown to clients: its message can name principals.
	_, err = HTTPClient(src, fakeTokens{err: errors.New("AccessDenied for arn:aws:iam::1:role/sonda")}).Get(server.URL)
	wrapped := Wrap("eks", err)
	if _, ok := apierr.As(wrapped); ok {
		t.Errorf("credential failure became a client-visible error: %v", wrapped)
	}
	if !strings.Contains(wrapped.Error(), "AccessDenied") {
		t.Errorf("credential failure lost its cause: %v", wrapped)
	}
}

func TestPostJSONRejectsOversizedBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte(" "), maxBodyBytes+1))
	}))
	defer srv.Close()
	status, _, err := PostJSON(context.Background(), srv.Client(), "test", srv.URL, map[string]string{}, 0)
	var tooLarge *TooLargeError
	if !errors.As(err, &tooLarge) || status != http.StatusOK || tooLarge.Limit != maxBodyBytes {
		t.Fatalf("status = %d, err = %v", status, err)
	}
}

func TestPostJSONLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte(" "), 101))
	}))
	defer srv.Close()
	var tooLarge *TooLargeError
	if _, _, err := PostJSON(context.Background(), srv.Client(), "test", srv.URL, nil, 100); !errors.As(err, &tooLarge) || tooLarge.Limit != 100 {
		t.Fatalf("err = %v", err)
	}
	if _, body, err := PostJSON(context.Background(), srv.Client(), "test", srv.URL, nil, 101); err != nil || len(body) != 101 {
		t.Fatalf("len = %d, err = %v", len(body), err)
	}
}

func getJSON(t *testing.T, body []byte, out any) error {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	return GetJSON(context.Background(), srv.Client(), "test", srv.URL, out)
}

func TestGetJSONReportsOversizedBodyAsTooLarge(t *testing.T) {
	body := append([]byte(`"`), bytes.Repeat([]byte("a"), maxBodyBytes)...)
	body = append(body, '"')
	var out string
	err := getJSON(t, body, &out)
	if e, ok := apierr.As(err); !ok || !strings.Contains(e.Error(), "more than") {
		t.Fatalf("err = %v", err)
	}
	// A body of exactly the limit is read whole.
	exact := append(body[:maxBodyBytes-1:maxBodyBytes-1], '"')
	if err := getJSON(t, exact, &out); err != nil {
		t.Fatalf("err = %v", err)
	}
}

func TestGetJSONDecodeErrorsDoNotQuoteValues(t *testing.T) {
	var out struct {
		At    time.Time `json:"activeAt"`
		N     int       `json:"count"`
		Small int8      `json:"small"`
	}
	err := getJSON(t, []byte(`{"activeAt":"other-service-rule"}`), &out)
	if _, ok := apierr.As(err); !ok || strings.Contains(err.Error(), "other-service-rule") {
		t.Fatalf("err = %v", err)
	}
	// Type and syntax errors keep their detail: a JSON kind and a field path, no value.
	if err := getJSON(t, []byte(`{"count":"other-service-rule"}`), &out); err == nil || !strings.Contains(err.Error(), "count") || strings.Contains(err.Error(), "other-service-rule") {
		t.Fatalf("err = %v", err)
	}
	// An overflowing number keeps its kind, not its literal.
	if err := getJSON(t, []byte(`{"small":123456789}`), &out); err == nil || !strings.Contains(err.Error(), "number in field small") || strings.Contains(err.Error(), "123456789") {
		t.Fatalf("err = %v", err)
	}
	if err := getJSON(t, []byte(`{`), &out); err == nil || !strings.Contains(err.Error(), "unexpected end of JSON input") {
		t.Fatalf("err = %v", err)
	}
}

func TestTruncateCutsBetweenWords(t *testing.T) {
	for in, want := range map[string]string{
		"short":                                 "short",
		"login postgres://user:hunter2@db/app":  "login…",
		`{"error":"abcdef","token":"eyJhbGciOi`: `{"error":"abcdef","token":…`,
		strings.Repeat("x", 40):                 "…",
	} {
		if got := Truncate(in, 30); got != want {
			t.Errorf("Truncate(%q) = %q, want %q", in, got, want)
		}
	}
}
