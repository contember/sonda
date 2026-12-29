// Package upstream builds HTTP clients that apply a source's auth and headers, so
// connectors do not know how a source authenticates.
package upstream

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/config"
)

const maxBodyBytes = 32 << 20

// TokenSource returns the bearer token of a source whose token changes, such as an EKS token.
type TokenSource interface {
	Token(ctx context.Context) (string, error)
}

// HTTPClient applies the source's auth and headers. tokens is required for eks auth only.
func HTTPClient(src *config.Source, tokens TokenSource) *http.Client {
	base := http.DefaultTransport
	if src.RootCAs != nil {
		// The settings of http.DefaultTransport, with the source's roots.
		base = &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          100,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: time.Second,
			TLSClientConfig:       &tls.Config{RootCAs: src.RootCAs, MinVersion: tls.VersionTLS12},
		}
	}
	// The config validates the URLs; an unparsable one is skipped and gets no credentials.
	var origins []*url.URL
	for _, raw := range src.Origins() {
		if origin, err := url.Parse(raw); err == nil {
			origins = append(origins, origin)
		}
	}
	return &http.Client{Transport: &authTransport{source: src, tokens: tokens, origins: origins, base: base}}
}

type authTransport struct {
	source  *config.Source
	tokens  TokenSource
	origins []*url.URL
	base    http.RoundTripper
}

func (t *authTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// Redirects pass through the transport too; credentials and headers go only to the
	// source's own origins, never to a host a response redirected to.
	if !slices.ContainsFunc(t.origins, func(o *url.URL) bool { return req.URL.Scheme == o.Scheme && req.URL.Host == o.Host }) {
		return t.base.RoundTrip(req)
	}
	req = req.Clone(req.Context())
	for name, value := range t.source.Headers {
		req.Header.Set(name, value)
	}
	switch t.source.Auth.Type {
	case config.AuthBearer:
		token := t.source.Auth.Token
		if t.source.Auth.TokenFile != "" {
			data, err := os.ReadFile(t.source.Auth.TokenFile)
			if err != nil {
				return nil, fmt.Errorf("read token: %w", err)
			}
			token = strings.TrimSpace(string(data))
		}
		req.Header.Set("Authorization", "Bearer "+token)
	case config.AuthBasic:
		req.SetBasicAuth(t.source.Auth.Username, t.source.Auth.Password)
	case config.AuthEKS:
		if t.tokens == nil {
			return nil, &credentialsError{errors.New("no token source for eks auth")}
		}
		token, err := t.tokens.Token(req.Context())
		if err != nil {
			return nil, &credentialsError{err}
		}
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return t.base.RoundTrip(req)
}

// credentialsError is a failure to obtain a source's credentials. Its cause can name principals
// or echo credentials, so Wrap keeps it out of client-visible errors.
type credentialsError struct {
	err error
}

func (e *credentialsError) Error() string { return "get credentials: " + e.err.Error() }
func (e *credentialsError) Unwrap() error { return e.err }

// StatusError is returned for non-2xx responses, so callers can react to 404.
type StatusError struct {
	Source string
	Status int
	Body   string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("source %s returned HTTP %d: %s", e.Source, e.Status, e.Body)
}

func IsNotFound(err error) bool {
	var se *StatusError
	return errors.As(err, &se) && se.Status == http.StatusNotFound
}

// GetJSON fetches a URL and decodes the JSON body into out.
func GetJSON(ctx context.Context, client *http.Client, source, url string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return Wrap(source, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
	if err != nil {
		return Wrap(source, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &StatusError{Source: source, Status: resp.StatusCode, Body: Truncate(strings.TrimSpace(string(body)), 300)}
	}
	// A cut body would only fail as invalid JSON, so it is reported as too large.
	if len(body) > maxBodyBytes {
		return Wrap(source, &TooLargeError{Source: source, Status: resp.StatusCode, Limit: maxBodyBytes})
	}
	if err := json.Unmarshal(body, out); err != nil {
		return InvalidJSON(source, err)
	}
	return nil
}

// InvalidJSON reports a body that does not decode. The raw value can belong to another
// service, so only a syntax error (one character at most) and a type error's JSON kind,
// field path and Go type are kept; an overflowing number's literal or a time that does
// not parse is dropped.
func InvalidJSON(source string, err error) error {
	var syntaxErr *json.SyntaxError
	if errors.As(err, &syntaxErr) {
		return apierr.Upstream("source %s returned invalid JSON: %v", source, err)
	}
	var typeErr *json.UnmarshalTypeError
	if errors.As(err, &typeErr) {
		kind, _, _ := strings.Cut(typeErr.Value, " ")
		if typeErr.Field == "" {
			return apierr.Upstream("source %s returned invalid JSON: %s, expected %v", source, kind, typeErr.Type)
		}
		return apierr.Upstream("source %s returned invalid JSON: %s in field %s, expected %v", source, kind, typeErr.Field, typeErr.Type)
	}
	return apierr.Upstream("source %s returned JSON with a value that does not decode", source)
}

// Wrap converts a transport, status or too-large error into a client-visible error. Context errors
// pass through, so the HTTP layer can report timeouts.
func Wrap(source string, err error) error {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return err
	}
	if _, ok := apierr.As(err); ok {
		return err
	}
	// A plain error, which the HTTP layer logs and reports as internal.
	var ce *credentialsError
	if errors.As(err, &ce) {
		return fmt.Errorf("source %s: %w", source, ce)
	}
	var se *StatusError
	if errors.As(err, &se) {
		return apierr.Upstream("%s", se.Error())
	}
	var tooLarge *TooLargeError
	if errors.As(err, &tooLarge) {
		return apierr.Upstream("%s", tooLarge.Error())
	}
	return apierr.Upstream("source %s is unreachable: %v", source, err)
}

// Truncate cuts upstream error text to at most n bytes, so an error never carries a whole
// response. It cuts at a space or a quote: redaction runs later and does not recognize the first
// part of a token or of a URL with a password.
func Truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:max(strings.LastIndexAny(s[:n+1], " \t\r\n\""), 0)] + "…"
}

// PostJSON sends body as JSON and returns the status and the body of the response, so the
// caller can read errors that come with a non-2xx status (GraphQL does that). A body over
// limit bytes (32 MB when limit is 0 or larger) is a TooLargeError.
func PostJSON(ctx context.Context, client *http.Client, source, url string, body any, limit int) (int, []byte, error) {
	if limit <= 0 || limit > maxBodyBytes {
		limit = maxBodyBytes
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return 0, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, Wrap(source, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, int64(limit)+1))
	if err != nil {
		return 0, nil, Wrap(source, err)
	}
	// A cut body would only fail as invalid JSON, so it is reported as too large.
	if len(data) > limit {
		return resp.StatusCode, nil, &TooLargeError{Source: source, Status: resp.StatusCode, Limit: limit}
	}
	return resp.StatusCode, data, nil
}

// TooLargeError is a response body over the read limit. The caller decides whether the
// agent can fix it by asking for less.
type TooLargeError struct {
	Source string
	Status int
	Limit  int
}

func (e *TooLargeError) Error() string {
	return fmt.Sprintf("source %s returned more than %d bytes (HTTP %d)", e.Source, e.Limit, e.Status)
}

// NewStatusError builds the error of a non-2xx response with a shortened body.
func NewStatusError(source string, status int, body []byte) *StatusError {
	return &StatusError{Source: source, Status: status, Body: Truncate(strings.TrimSpace(string(body)), 300)}
}
