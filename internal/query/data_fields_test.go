package query

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/config"
	"github.com/contember/sonda/internal/identities"
)

// blogEngine serves the recorded reader schema. added names a String column that a deploy adds
// to every type and input that has a title; a query returns an empty object.
type blogEngine struct {
	added   string
	queries []string
}

func (e *blogEngine) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	fixture := ""
	switch query := string(body); {
	case strings.Contains(query, "__schema"):
		fixture = "contember_reader.json"
	case strings.Contains(query, "_Relation"):
		fixture = "contember_reader_relations.json"
	default:
		e.queries = append(e.queries, query)
		_, _ = io.WriteString(w, `{"data":{}}`)
		return
	}
	data, err := os.ReadFile("../gqlguard/testdata/" + fixture)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if e.added != "" {
		var schema any
		if err := json.Unmarshal(data, &schema); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		data, _ = json.Marshal(addLikeTitle(schema, e.added))
	}
	_, _ = w.Write(data)
}

func addLikeTitle(node any, name string) any {
	switch node := node.(type) {
	case map[string]any:
		for key, child := range node {
			node[key] = addLikeTitle(child, name)
		}
	case []any:
		for i, child := range node {
			node[i] = addLikeTitle(child, name)
		}
		for _, child := range node {
			if field, ok := child.(map[string]any); ok && field["name"] == "title" {
				added := map[string]any{}
				for key, value := range field {
					added[key] = value
				}
				added["name"] = name
				return append(node, added)
			}
		}
	}
	return node
}

// fieldsService binds the blog twice on one engine: "blog" with the given binding fields, and
// "other" with a valid one.
func fieldsService(t *testing.T, engine *blogEngine, binding string) (*Service, *authz.Identity) {
	t.Helper()
	server := httptest.NewServer(engine)
	t.Cleanup(server.Close)
	cfg, err := config.Parse([]byte(fmt.Sprintf(`
sources:
  content: { type: contember, url: %q, auth: { type: bearer, token: a } }
projects:
  shop:
    services:
      blog: { environments: { production: { data: { source: content, project: blog, %s } } } }
      other: { environments: { production: { data: { source: content, project: blog, entities: [Tag], allow_fields: { Tag: [name] } } } } }
`, server.URL, binding)), func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	connectors, err := NewConnectors(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(cfg, authz.New(cfg, nil), connectors, nil)
	if err != nil {
		t.Fatal(err)
	}
	return s, &authz.Identity{Name: "agent", Limits: cfg.Limits, Grants: []identities.Grant{
		{Service: "blog", Environment: "production", Capability: api.CapabilityData},
		{Service: "other", Environment: "production", Capability: api.CapabilityData},
	}}
}

func readableFields(t *testing.T, s *Service, identity *authz.Identity, service string) []string {
	t.Helper()
	schema, err := s.DataSchema(context.Background(), identity, service, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	var fields []string
	for _, e := range schema.Data.Entities {
		for _, f := range e.Fields {
			fields = append(fields, e.Name+"."+f.Name)
		}
		for _, key := range e.Unique {
			fields = append(fields, e.Name+" by "+key)
		}
	}
	return fields
}

func TestAllowFieldsKeepsAddedColumnClosed(t *testing.T) {
	engine := &blogEngine{}
	now := time.Now()
	s, identity := fieldsService(t, engine, `entities: [Article, Author], allow_fields: { Article: [id, title, author] }, deny_fields: ["*.email"]`)
	s.schemas = newSchemaCache(func() time.Time { return now })
	before := readableFields(t, s, identity, "blog")
	// Author has no field list, so it opens every field that is not denied.
	want := []string{
		"Article.id", "Article.title", "Article.author", "Article by id",
		"Author.id", "Author.name", "Author.articles", "Author by id", "Author by articles",
	}
	if !slices.Equal(before, want) {
		t.Fatalf("fields = %q, want %q", before, want)
	}

	engine.added = "addedLater"
	now = now.Add(schemaTTL + time.Second)
	if after := readableFields(t, s, identity, "blog"); !slices.Equal(after, before) {
		t.Errorf("fields after the deploy = %q, want %q", after, before)
	}
	for _, query := range []string{
		`{ listArticle(limit: 1) { addedLater } }`,
		`{ listArticle(limit: 1, filter: {addedLater: {eq: "x"}}) { id } }`,
		`{ listArticle(limit: 1, orderBy: [{addedLater: asc}]) { id } }`,
		`{ listAuthor(limit: 1) { articles(limit: 1) { addedLater } } }`,
		`{ listAuthor(limit: 1, filter: {articles: {addedLater: {eq: "x"}}}) { id } }`,
		`{ listArticle(limit: 1) { secretNote } }`,
	} {
		_, err := s.QueryData(context.Background(), identity, "blog", api.DataQueryRequest{Query: query})
		if !isCode(err, api.CodeInvalidQuery) || !strings.Contains(err.Error(), "is not allowed") {
			t.Errorf("%s: err = %v, want a refused field", query, err)
		}
	}
	if len(engine.queries) != 0 {
		t.Errorf("queries reached the engine: %q", engine.queries)
	}
	if _, err := s.QueryData(context.Background(), identity, "blog", api.DataQueryRequest{Query: `{ listArticle(limit: 1) { id title } }`}); err != nil {
		t.Errorf("allowed query: %v", err)
	}
}

func TestDenyFieldsWinsOverAllowFields(t *testing.T) {
	s, identity := fieldsService(t, &blogEngine{}, `entities: [Article, Author], allow_fields: { Article: [id, title, author], Author: [id, name, email] }, deny_fields: ["*.email", Article.title]`)
	fields := readableFields(t, s, identity, "blog")
	// Article.author is hidden too: its other side Author.articles is not allowed.
	if want := []string{"Article.id", "Article by id", "Author.id", "Author.name", "Author by id"}; !slices.Equal(fields, want) {
		t.Errorf("fields = %q, want %q", fields, want)
	}
	var warnings []string
	for _, check := range s.CheckData(context.Background()) {
		warnings = append(warnings, check.Warnings...)
	}
	for _, hidden := range []string{"Article.title", "Article.author", "Author.email"} {
		if !slices.ContainsFunc(warnings, func(w string) bool { return strings.Contains(w, hidden+" stays hidden") }) {
			t.Errorf("no warning that %s stays hidden: %q", hidden, warnings)
		}
	}
}

func TestMissingFieldClosesOnlyItsBinding(t *testing.T) {
	for name, tc := range map[string]struct{ binding, want string }{
		"allowed field": {`entities: [Article], allow_fields: { Article: [id, renamed] }`, "allow_fields: Article.renamed does not exist"},
		"denied field":  {`entities: [Article], deny_fields: [Article.renamed]`, "deny_fields: Article.renamed does not exist"},
		"entity":        {`entities: [Article, Renamed], allow_fields: { Renamed: [id] }`, "entities: Renamed does not exist"},
	} {
		t.Run(name, func(t *testing.T) {
			engine := &blogEngine{}
			s, identity := fieldsService(t, engine, tc.binding)
			for _, check := range s.CheckData(context.Background()) {
				if closed := check.Service == "blog"; check.Misconfigured != closed || check.WriteAccess {
					t.Errorf("check = %+v", check)
				}
			}
			_, schemaErr := s.DataSchema(context.Background(), identity, "blog", "", nil)
			_, queryErr := s.QueryData(context.Background(), identity, "blog", api.DataQueryRequest{Query: `{ listArticle(limit: 1) { id } }`})
			for _, err := range []error{schemaErr, queryErr} {
				if !isCode(err, api.CodeUpstreamError) || !strings.Contains(err.Error(), "blog/production") || !strings.Contains(err.Error(), tc.want) {
					t.Errorf("err = %v, want %q", err, tc.want)
				}
			}
			if len(engine.queries) != 0 {
				t.Errorf("queries reached the engine: %q", engine.queries)
			}
			if fields := readableFields(t, s, identity, "other"); !slices.Equal(fields, []string{"Tag.name", "Tag by name"}) {
				t.Errorf("other binding = %q", fields)
			}
			if _, err := s.QueryData(context.Background(), identity, "other", api.DataQueryRequest{Query: `{ listTag(limit: 1) { name } }`}); err != nil {
				t.Errorf("other binding: %v", err)
			}
		})
	}
}
