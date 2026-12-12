// Package grafana reads the structure of Grafana dashboards: panels, template variables and
// the query text of their targets. It never calls an endpoint that returns data.
package grafana

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/config"
	"github.com/contember/sonda/internal/connector/upstream"
)

type Client struct {
	source *config.Source
	http   *http.Client
}

func New(src *config.Source, client *http.Client) *Client {
	return &Client{source: src, http: client}
}

// uidPattern is Grafana's short UID: letters, digits, '-' and '_', at most 40 characters.
var uidPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,40}$`)

// ValidUID reports whether s is a Grafana UID, safe to put into a path.
func ValidUID(s string) bool {
	return uidPattern.MatchString(s)
}

// ErrNotReadable is a library panel or datasource the token may not read (403) or that does
// not exist (404).
var ErrNotReadable = errors.New("not readable with the source's token")

// Dashboard is a dashboard as stored. Panels keep rows with their nested panels; a dashboard of
// the old schema has its rows converted to row panels.
type Dashboard struct {
	UID       string
	Title     string
	Folder    string
	Version   int
	Tags      []string
	Variables []Variable
	Panels    []Panel
}

type Variable struct {
	Name       string         `json:"name"`
	Type       string         `json:"type"`
	Label      string         `json:"label"`
	Datasource *DatasourceRef `json:"datasource"`
	Query      variableQuery  `json:"query"`
	Definition string         `json:"definition"`
	Current    current        `json:"current"`
}

// QueryText is the variable's query, or its definition when the query is an object without
// query text.
func (v Variable) QueryText() string {
	if v.Query != "" {
		return string(v.Query)
	}
	return v.Definition
}

// variableQuery is a string, or an object whose query member holds the text (the Prometheus
// and Loki variable editors write one).
type variableQuery string

func (q *variableQuery) UnmarshalJSON(data []byte) error {
	var text string
	if json.Unmarshal(data, &text) == nil {
		*q = variableQuery(text)
		return nil
	}
	var object struct {
		Query json.RawMessage `json:"query"`
	}
	if json.Unmarshal(data, &object) == nil && json.Unmarshal(object.Query, &text) == nil {
		*q = variableQuery(text)
	}
	return nil
}

// current is the saved selection of a variable: its value is a string or a list of strings.
// Other shapes carry no value Sonda reports.
type current []string

func (c *current) UnmarshalJSON(data []byte) error {
	var object struct {
		Value json.RawMessage `json:"value"`
	}
	if json.Unmarshal(data, &object) != nil {
		return nil
	}
	var one string
	if json.Unmarshal(object.Value, &one) == nil {
		*c = current{one}
		return nil
	}
	var many []string
	if json.Unmarshal(object.Value, &many) == nil {
		*c = many
	}
	return nil
}

// Panel is a panel, or a row (Type "row") whose Panels are set when it is collapsed.
type Panel struct {
	ID           int            `json:"id"`
	Title        string         `json:"title"`
	Type         string         `json:"type"`
	Description  string         `json:"description"`
	Datasource   *DatasourceRef `json:"datasource"`
	LibraryPanel *LibraryRef    `json:"libraryPanel"`
	Targets      []Target       `json:"targets"`
	Panels       []Panel        `json:"panels"`
}

type LibraryRef struct {
	UID  string `json:"uid"`
	Name string `json:"name"`
}

// DatasourceRef is {type, uid}, or a plain string: the datasource name or a variable reference
// in dashboards of older Grafana versions.
type DatasourceRef struct {
	Type string
	UID  string
	// Name is set for a plain string reference.
	Name string
}

func (r *DatasourceRef) UnmarshalJSON(data []byte) error {
	var name string
	if err := json.Unmarshal(data, &name); err == nil {
		*r = DatasourceRef{Name: name}
		return nil
	}
	var object struct {
		Type string `json:"type"`
		UID  string `json:"uid"`
	}
	if err := json.Unmarshal(data, &object); err != nil {
		return fmt.Errorf("datasource must be a string or {type, uid}: %w", err)
	}
	*r = DatasourceRef{Type: object.Type, UID: object.UID}
	return nil
}

// queryFields name the target fields that hold query text, in the order they are tried:
// Prometheus and Loki (expr), Tempo, Elasticsearch, InfluxDB and others (query), SQL
// datasources (rawSql), CloudWatch (expression), Graphite (target).
var queryFields = []string{"expr", "query", "rawSql", "expression", "logql", "queryText", "rawQuery", "sql", "target"}

// targetNoise are target fields that are reported separately or are editor state.
var targetNoise = []string{"refId", "datasource", "hide", "key", "editorMode", "datasourceId"}

// Target is one query of a panel. Query is the text of the first known query field. Without
// one, only the names of the target's other fields and its queryType are kept: such a target
// can hold data itself (a snapshot's frames, TestData's CSV), so its values never leave here.
type Target struct {
	RefID      string
	Datasource *DatasourceRef
	Hide       bool
	Field      string
	Query      string
	// Fields are the sorted names of the other fields of a target without a query field.
	Fields    []string
	QueryType string
}

func (t *Target) UnmarshalJSON(data []byte) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return fmt.Errorf("target must be an object: %w", err)
	}
	*t = Target{RefID: stringField(fields, "refId")}
	if raw, ok := fields["datasource"]; ok && string(raw) != "null" {
		t.Datasource = &DatasourceRef{}
		if err := json.Unmarshal(raw, t.Datasource); err != nil {
			return err
		}
	}
	_ = json.Unmarshal(fields["hide"], &t.Hide)
	for _, name := range queryFields {
		if text := stringField(fields, name); strings.TrimSpace(text) != "" {
			t.Field, t.Query = name, text
			return nil
		}
	}
	t.QueryType = stringField(fields, "queryType")
	for _, name := range targetNoise {
		delete(fields, name)
	}
	t.Fields = slices.Sorted(maps.Keys(fields))
	return nil
}

// stringField is the field's value when it is a JSON string, else empty.
func stringField(fields map[string]json.RawMessage, name string) string {
	var s string
	if raw, ok := fields[name]; ok && json.Unmarshal(raw, &s) == nil {
		return s
	}
	return ""
}

type dashboardResponse struct {
	Meta struct {
		FolderTitle string `json:"folderTitle"`
	} `json:"meta"`
	Dashboard struct {
		UID        string   `json:"uid"`
		Title      string   `json:"title"`
		Version    int      `json:"version"`
		Tags       []string `json:"tags"`
		Templating struct {
			List []Variable `json:"list"`
		} `json:"templating"`
		Panels []Panel `json:"panels"`
		// Rows are the layout of dashboards older than schema version 16.
		Rows []struct {
			Title  string  `json:"title"`
			Panels []Panel `json:"panels"`
		} `json:"rows"`
	} `json:"dashboard"`
}

// Dashboard reads the dashboard with the UID. A missing one is not_found; one in a folder the
// token may not see (403) is an upstream error, which the source's administrator can fix.
func (c *Client) Dashboard(ctx context.Context, uid string) (Dashboard, error) {
	if !ValidUID(uid) {
		return Dashboard{}, apierr.InvalidRequest("invalid dashboard UID %q", uid)
	}
	var resp dashboardResponse
	if err := c.get(ctx, "/api/dashboards/uid/"+url.PathEscape(uid), &resp); err != nil {
		if upstream.IsNotFound(err) {
			return Dashboard{}, apierr.NotFound("dashboard %q not found", uid)
		}
		return Dashboard{}, upstream.Wrap(c.source.Name, err)
	}
	d := resp.Dashboard
	if d.UID != uid {
		return Dashboard{}, apierr.Upstream("source %s returned dashboard %q for %q", c.source.Name, d.UID, uid)
	}
	result := Dashboard{
		UID:       d.UID,
		Title:     d.Title,
		Folder:    resp.Meta.FolderTitle,
		Version:   d.Version,
		Tags:      d.Tags,
		Variables: d.Templating.List,
		Panels:    d.Panels,
	}
	for _, row := range d.Rows {
		result.Panels = append(result.Panels, Panel{Type: "row", Title: row.Title, Panels: row.Panels})
	}
	return result, nil
}

// LibraryPanel reads the model of a library panel. ErrNotReadable when Grafana answers 403
// or 404.
func (c *Client) LibraryPanel(ctx context.Context, uid string) (LibraryRef, Panel, error) {
	if !ValidUID(uid) {
		return LibraryRef{}, Panel{}, ErrNotReadable
	}
	var resp struct {
		Result struct {
			UID   string `json:"uid"`
			Name  string `json:"name"`
			Model Panel  `json:"model"`
		} `json:"result"`
	}
	if err := c.get(ctx, "/api/library-elements/"+url.PathEscape(uid), &resp); err != nil {
		return LibraryRef{}, Panel{}, c.lookupError(err)
	}
	if resp.Result.UID != uid {
		return LibraryRef{}, Panel{}, apierr.Upstream("source %s returned library panel %q for %q", c.source.Name, resp.Result.UID, uid)
	}
	return LibraryRef{UID: uid, Name: resp.Result.Name}, resp.Result.Model, nil
}

// Datasource is the name and type of a datasource; nothing else of its settings is read.
type Datasource struct {
	UID  string `json:"uid"`
	Name string `json:"name"`
	Type string `json:"type"`
}

// Datasource looks a datasource up by UID. A Viewer token usually gets 403 here: then
// ErrNotReadable.
func (c *Client) Datasource(ctx context.Context, uid string) (Datasource, error) {
	if !ValidUID(uid) {
		return Datasource{}, ErrNotReadable
	}
	var ds Datasource
	if err := c.get(ctx, "/api/datasources/uid/"+url.PathEscape(uid), &ds); err != nil {
		return Datasource{}, c.lookupError(err)
	}
	if ds.UID != uid {
		return Datasource{}, apierr.Upstream("source %s returned datasource %q for %q", c.source.Name, ds.UID, uid)
	}
	return ds, nil
}

func (c *Client) lookupError(err error) error {
	var se *upstream.StatusError
	if errors.As(err, &se) && (se.Status == http.StatusForbidden || se.Status == http.StatusNotFound) {
		return ErrNotReadable
	}
	return upstream.Wrap(c.source.Name, err)
}

func (c *Client) get(ctx context.Context, path string, out any) error {
	return upstream.GetJSON(ctx, c.http, c.source.Name, strings.TrimRight(c.source.URL, "/")+path, out)
}
