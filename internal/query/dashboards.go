package query

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/audit"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/config"
	"github.com/contember/sonda/internal/connector/grafana"
	"github.com/contember/sonda/internal/shape"
)

const (
	// maxLibraryPanels and maxDatasourceLookups bound the upstream calls of one request; panels
	// and datasources beyond them stay unresolved.
	maxLibraryPanels     = 50
	maxDatasourceLookups = 20
)

// Everything in a dashboard is written by people: titles, names, descriptions and queries.
var dashboardUntrusted = []string{
	"data.title", "data.folder", "data.tags",
	"data.variables[].name", "data.variables[].label", "data.variables[].datasource", "data.variables[].query", "data.variables[].current",
	"data.variables[].type",
	"data.panels[].row", "data.panels[].title", "data.panels[].type", "data.panels[].description", "data.panels[].datasource",
	"data.panels[].libraryPanel.uid", "data.panels[].libraryPanel.name",
	"data.panels[].targets[].refId", "data.panels[].targets[].datasource", "data.panels[].targets[].query",
	"data.panels[].targets[].fields", "data.panels[].targets[].queryType",
}

// variablesWithCurrent are the variable types whose saved value a person wrote or that name a
// datasource. Other types read their values from a datasource, which is data.
var variablesWithCurrent = []string{"custom", "constant", "interval", "textbox", "datasource"}

// Dashboard returns the structure and query text of a Grafana dashboard, never its data. The
// agent runs the queries itself through a service it is granted.
func (s *Service) Dashboard(ctx context.Context, identity *authz.Identity, uid, source string) (api.Response[api.Dashboard], error) {
	scope, err := s.authz.DashboardScope(identity, source)
	if err != nil {
		return api.Response[api.Dashboard]{}, err
	}
	if !grafana.ValidUID(uid) {
		return api.Response[api.Dashboard]{}, apierr.InvalidRequest("dashboard UID must be 1 to 40 letters, digits, '-' or '_'")
	}
	r := &dashboardReader{
		ctx:       ctx,
		source:    scope.Source(),
		client:    s.connectors.Grafana[scope.Source().Name],
		redactor:  s.redactor,
		libraries: map[string]library{},
		names:     map[string]string{},
	}
	stored, err := r.dashboard(uid)
	if err != nil {
		return api.Response[api.Dashboard]{}, err
	}
	panels, err := r.panels(stored.Panels)
	if err != nil {
		return api.Response[api.Dashboard]{}, err
	}
	if err := r.lookUpDatasources(stored.Variables, panels); err != nil {
		return api.Response[api.Dashboard]{}, err
	}
	link := dashboardLink(scope.Source(), uid)
	result := api.Dashboard{
		UID:       stored.UID,
		Title:     stored.Title,
		Folder:    stored.Folder,
		Version:   stored.Version,
		Link:      link,
		Tags:      stored.Tags,
		Variables: make([]api.DashboardVariable, 0, len(stored.Variables)),
		Panels:    make([]api.DashboardPanel, 0, len(panels)),
	}
	for _, v := range stored.Variables {
		result.Variables = append(result.Variables, r.variable(v))
	}
	for _, p := range panels {
		result.Panels = append(result.Panels, r.panel(p))
	}
	meta := api.Meta{
		Sources:   []api.SourceRef{{Kind: string(config.SourceGrafana), URL: link}},
		Untrusted: dashboardUntrusted,
		Truncated: fitDashboard(&result, identity.Limits.MaxResponseBytes*3/4),
	}
	return api.Response[api.Dashboard]{Data: result, Meta: meta}, nil
}

type dashboardReader struct {
	ctx       context.Context
	source    *config.Source
	client    *grafana.Client
	redactor  *shape.Redactor
	libraries map[string]library
	// names maps the datasource UIDs looked up to their names, empty when not readable.
	names map[string]string
}

type library struct {
	ref   grafana.LibraryRef
	model grafana.Panel
	ok    bool
}

// flatPanel is a panel in dashboard order with the title of its row.
type flatPanel struct {
	row     string
	panel   grafana.Panel
	library *api.LibraryPanel
}

func (r *dashboardReader) dashboard(uid string) (grafana.Dashboard, error) {
	r.record("/api/dashboards/uid/" + url.PathEscape(uid))
	return r.client.Dashboard(r.ctx, uid)
}

// panels flattens rows: a collapsed row holds its panels, an expanded row is followed by them.
// Library panels are replaced by their model.
func (r *dashboardReader) panels(stored []grafana.Panel) ([]flatPanel, error) {
	var flat []flatPanel
	row := ""
	for _, p := range stored {
		if p.Type == "row" {
			row = p.Title
			for _, child := range p.Panels {
				flat = append(flat, flatPanel{row: row, panel: child})
			}
			continue
		}
		flat = append(flat, flatPanel{row: row, panel: p})
	}
	for i := range flat {
		if err := r.ctx.Err(); err != nil {
			return nil, err
		}
		if err := r.resolveLibrary(&flat[i]); err != nil {
			return nil, err
		}
	}
	return flat, nil
}

func (r *dashboardReader) resolveLibrary(p *flatPanel) error {
	ref := p.panel.LibraryPanel
	if ref == nil || ref.UID == "" {
		return nil
	}
	if !grafana.ValidUID(ref.UID) {
		// Not echoed: it is not a UID Grafana could have written.
		p.library = &api.LibraryPanel{Name: ref.Name, Unresolved: true}
		return nil
	}
	lib, seen := r.libraries[ref.UID]
	if !seen && len(r.libraries) < maxLibraryPanels {
		r.record("/api/library-elements/" + url.PathEscape(ref.UID))
		libRef, model, err := r.client.LibraryPanel(r.ctx, ref.UID)
		if err != nil && !errors.Is(err, grafana.ErrNotReadable) {
			return err
		}
		lib = library{ref: libRef, model: model, ok: err == nil}
		r.libraries[ref.UID] = lib
	}
	if !lib.ok {
		p.library = &api.LibraryPanel{UID: ref.UID, Name: ref.Name, Unresolved: true}
		return nil
	}
	p.library = &api.LibraryPanel{UID: ref.UID, Name: cmp.Or(lib.ref.Name, ref.Name)}
	model := lib.model
	model.ID = p.panel.ID
	model.Title = cmp.Or(model.Title, p.panel.Title)
	p.panel = model
	return nil
}

// lookUpDatasources resolves the name of each datasource UID once, of the first
// maxDatasourceLookups in dashboard order. A token that may not read a datasource (a Viewer
// usually may not) leaves the name out.
func (r *dashboardReader) lookUpDatasources(variables []grafana.Variable, panels []flatPanel) error {
	var uids []string
	seen := map[string]bool{}
	add := func(ref *grafana.DatasourceRef) {
		// Type "datasource" marks Grafana's built-in pseudo datasources (mixed, dashboard, grafana).
		if len(uids) < maxDatasourceLookups && ref != nil && ref.Type != "datasource" && grafana.ValidUID(ref.UID) && !seen[ref.UID] {
			seen[ref.UID] = true
			uids = append(uids, ref.UID)
		}
	}
	for _, v := range variables {
		add(v.Datasource)
	}
	for _, p := range panels {
		add(p.panel.Datasource)
		for _, t := range p.panel.Targets {
			add(t.Datasource)
		}
	}
	for _, uid := range uids {
		if err := r.ctx.Err(); err != nil {
			return err
		}
		r.record("/api/datasources/uid/" + url.PathEscape(uid))
		ds, err := r.client.Datasource(r.ctx, uid)
		if err != nil && !errors.Is(err, grafana.ErrNotReadable) {
			return err
		}
		r.names[uid] = ds.Name
	}
	return nil
}

func (r *dashboardReader) variable(v grafana.Variable) api.DashboardVariable {
	result := api.DashboardVariable{
		Name:       v.Name,
		Type:       v.Type,
		Label:      v.Label,
		Datasource: r.datasource(v.Datasource),
		Query:      v.QueryText(),
	}
	// The query of a constant, a textbox or a custom variable is its value or values, not a query.
	if v.Type == "constant" || v.Type == "textbox" || v.Type == "custom" {
		result.Query = r.redactor.RedactValue(v.Name, result.Query)
	}
	if slices.Contains(variablesWithCurrent, v.Type) {
		for _, value := range v.Current {
			result.Current = append(result.Current, r.redactor.RedactValue(v.Name, value))
		}
	}
	return result
}

func (r *dashboardReader) panel(p flatPanel) api.DashboardPanel {
	result := api.DashboardPanel{
		Row:          p.row,
		ID:           p.panel.ID,
		Title:        p.panel.Title,
		Type:         p.panel.Type,
		Description:  r.redactor.Redact(p.panel.Description),
		Datasource:   r.datasource(p.panel.Datasource),
		LibraryPanel: p.library,
		Targets:      make([]api.DashboardTarget, 0, len(p.panel.Targets)),
	}
	for _, t := range p.panel.Targets {
		target := api.DashboardTarget{
			RefID:      t.RefID,
			Datasource: r.datasource(t.Datasource),
			Hide:       t.Hide,
			Field:      t.Field,
			Query:      t.Query,
			Fields:     t.Fields,
			QueryType:  t.QueryType,
		}
		result.Targets = append(result.Targets, target)
	}
	return result
}

// datasource reports a reference as written: a variable reference stays one, a UID gets the
// name looked up.
func (r *dashboardReader) datasource(ref *grafana.DatasourceRef) *api.DashboardDatasource {
	switch {
	case ref == nil || *ref == grafana.DatasourceRef{}:
		return nil
	case ref.Name != "" && isVariableReference(ref.Name):
		return &api.DashboardDatasource{Variable: ref.Name}
	case ref.Name != "":
		return &api.DashboardDatasource{Name: ref.Name}
	case isVariableReference(ref.UID):
		return &api.DashboardDatasource{Type: ref.Type, Variable: ref.UID}
	}
	return &api.DashboardDatasource{Type: ref.Type, UID: ref.UID, Name: r.names[ref.UID]}
}

// isVariableReference reports a template variable reference: $var, ${var} or [[var]].
func isVariableReference(s string) bool {
	return strings.Contains(s, "$") || strings.HasPrefix(s, "[[")
}

func (r *dashboardReader) record(path string) {
	if record := audit.FromContext(r.ctx); record != nil {
		record.AddQuery("", "", fmt.Sprintf("grafana %s GET %s", r.source.Name, path))
	}
}

// dashboardLink is the dashboard's page on the source, without the source URL's credentials or
// query.
func dashboardLink(src *config.Source, uid string) string {
	u, err := url.Parse(src.URL)
	if err != nil {
		return ""
	}
	u.User, u.RawQuery, u.Fragment = nil, "", ""
	return u.JoinPath("d", uid).String()
}

// fitDashboard keeps the variables and then the panels that fit into budget bytes of JSON, in
// order, and reports whether any were left out.
func fitDashboard(d *api.Dashboard, budget int) bool {
	variables, panels := d.Variables, d.Panels
	d.Variables, d.Panels = []api.DashboardVariable{}, []api.DashboardPanel{}
	budget -= encodedSize(d)
	var cutVariables, cutPanels bool
	d.Variables, budget, cutVariables = fitItems(variables, budget)
	d.Panels, _, cutPanels = fitItems(panels, budget)
	return cutVariables || cutPanels
}

// fitItems keeps the leading items whose JSON fits into budget bytes and returns what is left.
func fitItems[T any](items []T, budget int) ([]T, int, bool) {
	for i, item := range items {
		size := encodedSize(item) + 1 // the comma
		if size > budget {
			return items[:i], budget, true
		}
		budget -= size
	}
	return items, budget, false
}

// encodedSize is the length of v's JSON. The dashboard types hold only strings, numbers and
// booleans, which always encode.
func encodedSize(v any) int {
	data, _ := json.Marshal(v)
	return len(data)
}
