package policy

import (
	"strings"
	"testing"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/config"
	"github.com/contember/sonda/internal/identities"
)

func r2Scope(t *testing.T) authz.R2LogScope {
	t.Helper()
	cfg, err := config.Parse([]byte(`
sources:
  cf:
    type: cloudflare
    account_id: 0123456789abcdef0123456789abcdef
    auth: { type: bearer, token: t }
    r2: { access_key_id: k, secret_access_key: s }
projects:
  deploy:
    services:
      run-logs:
        environments:
          production:
            logs: { source: cf, bucket: example-run-logs, prefix: runs/ }
`), func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	identity := &authz.Identity{Name: "agent", Grants: []identities.Grant{
		{Project: "deploy", Environment: "production", Capability: api.CapabilityLogs},
	}}
	logScope, err := authz.New(cfg, nil).LogScope(identity, "run-logs", "production")
	if err != nil {
		t.Fatal(err)
	}
	scope, ok := logScope.R2()
	if !ok {
		t.Fatal("not an r2 scope")
	}
	return scope
}

func TestParseR2Query(t *testing.T) {
	scope := r2Scope(t)
	q, err := ParseR2Query(scope, `{"key": "abc/logs.ndjson"}`)
	if err != nil {
		t.Fatal(err)
	}
	if q.List() || q.Key() != "runs/abc/logs.ndjson" || q.String() != "get r2://example-run-logs/runs/abc/logs.ndjson" {
		t.Errorf("key query = %+v, %s", q, q)
	}
	for text, want := range map[string]string{`{"prefix": "abc/"}`: "runs/abc/", `{"prefix": ""}`: "runs/", `{"prefix": "ab"}`: "runs/ab"} {
		q, err := ParseR2Query(scope, text)
		if err != nil {
			t.Fatalf("%s: %v", text, err)
		}
		if !q.List() || q.Prefix() != want {
			t.Errorf("%s: prefix = %q, list %v", text, q.Prefix(), q.List())
		}
	}
}

func TestParseR2QueryRefusesEscapes(t *testing.T) {
	scope := r2Scope(t)
	for _, text := range []string{
		`{"key": "../secrets/x"}`,
		`{"key": "abc/../../other/x"}`,
		`{"key": "abc/.."}`,
		`{"key": "./abc"}`,
		`{"key": "/runs/abc/logs.ndjson"}`,
		`{"key": "/other/logs.ndjson"}`,
		`{"key": "abc//logs.ndjson"}`,
		`{"key": "abc\\..\\x"}`,
		`{"key": "abc/*"}`,
		`{"key": "abc/\u0000"}`,
		`{"key": ""}`,
		`{"key": "abc/"}`,
		`{"prefix": "../"}`,
		`{"prefix": "/"}`,
		`{"prefix": "abc/../"}`,
		`{"key": "a", "prefix": "b/"}`,
		`{}`,
		`{"key": "a", "bucket": "other"}`,
		`{"key": "a"} {"key": "b"}`,
		`{"key": "` + strings.Repeat("a", 1020) + `"}`,
	} {
		_, err := ParseR2Query(scope, text)
		if e, ok := apierr.As(err); !ok || e.Code != api.CodeInvalidQuery {
			t.Errorf("%s: err = %v", text, err)
		}
	}
}

func TestR2Search(t *testing.T) {
	where, err := ParseWhere([]string{"stream=stderr", "key!=abc/status.json"})
	if err != nil {
		t.Fatal(err)
	}
	f, err := R2Search(LogFilter{Contains: []string{"error"}, Where: where})
	if err != nil {
		t.Fatal(err)
	}
	if !f.Match(map[string]string{"key": "abc/logs.ndjson", "stream": "stderr"}, "build error") {
		t.Error("matching line refused")
	}
	if f.Match(map[string]string{"key": "abc/logs.ndjson", "stream": "stdout"}, "build error") ||
		f.Match(map[string]string{"key": "abc/status.json", "stream": "stderr"}, "build error") ||
		f.Match(map[string]string{"key": "abc/logs.ndjson", "stream": "stderr"}, "ok") {
		t.Error("filter matched a line it should not")
	}
	if got := f.String(); got != `stream="stderr" key!="abc/status.json" contains "error"` {
		t.Errorf("string = %s", got)
	}
	where, _ = ParseWhere([]string{"level=error"})
	if _, err := R2Search(LogFilter{Where: where}); err == nil {
		t.Error("unknown field accepted")
	}
	if _, err := R2Search(LogFilter{Pipeline: "| json"}); err == nil {
		t.Error("pipeline accepted")
	}
}
