package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/contember/sonda/internal/config"
)

// startupCheck runs the check serve runs before it listens, for one binding of an engine with
// the given schema that lists a field the schema does not have, and one valid binding.
func startupCheck(t *testing.T, schema string) (string, error) {
	t.Helper()
	engine := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		fixture := schema
		if r.URL.Path == "/content/valid/live" {
			fixture = "contember_reader"
		}
		if strings.Contains(string(body), "_Relation") {
			fixture += "_relations"
		}
		data, err := os.ReadFile("../../internal/gqlguard/testdata/" + fixture + ".json")
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(data)
	}))
	t.Cleanup(engine.Close)
	cfg, err := config.Parse([]byte(fmt.Sprintf(`
sources:
  content: { type: contember, url: %q, auth: { type: bearer, token: a } }
projects:
  shop:
    services:
      a-renamed: { environments: { production: { data: { source: content, project: renamed, entities: [Article], allow_fields: { Article: [renamed] } } } } }
      b-valid: { environments: { production: { data: { source: content, project: valid } } } }
`, engine.URL)), func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	q, err := newQueryService(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	err = checkData(context.Background(), q, slog.New(slog.NewJSONHandler(&buf, nil)))
	return buf.String(), err
}

func TestMissingFieldDoesNotStopTheServer(t *testing.T) {
	log, err := startupCheck(t, "contember_reader")
	if err != nil {
		t.Fatalf("the server does not start: %v", err)
	}
	if !strings.Contains(log, `"level":"ERROR","msg":"data binding closed","service":"a-renamed"`) || !strings.Contains(log, "allow_fields: Article.renamed does not exist") {
		t.Errorf("log = %s", log)
	}
}

func TestWriteKeyStopsTheServer(t *testing.T) {
	_, err := startupCheck(t, "contember_writer")
	if err == nil || !strings.Contains(err.Error(), "can write") {
		t.Fatalf("err = %v, want a refused start", err)
	}
}
