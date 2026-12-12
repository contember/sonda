package main

import (
	"fmt"
	"io"
	"net/url"
	"strings"

	"github.com/spf13/cobra"

	"github.com/contember/sonda/api"
)

func (a *app) dashboardCmd() *cobra.Command {
	var source string
	cmd := &cobra.Command{
		Use:   "dashboard <uid>",
		Short: "Show the panels and queries of a Grafana dashboard, without its data",
		Long: "Show the panels, template variables and query text of a Grafana dashboard, never its\n" +
			"data. Run the queries through a service you are granted. Needs the dashboards grant.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			params := url.Values{}
			if source != "" {
				params.Set("source", source)
			}
			return fetch(a, cmd, "/v1/dashboards/"+url.PathEscape(args[0]), params, renderDashboard)
		},
	}
	cmd.Flags().StringVar(&source, "source", "", "grafana source (optional when only one is configured)")
	return cmd
}

func renderDashboard(w io.Writer, resp api.Response[api.Dashboard]) {
	d := resp.Data
	fmt.Fprintf(w, "# %s (%s) v%d", d.Title, d.UID, d.Version)
	if d.Folder != "" {
		fmt.Fprintf(w, "  folder %s", d.Folder)
	}
	fmt.Fprintln(w)
	renderMeta(w, resp.Meta)
	for _, v := range d.Variables {
		line := "$" + v.Name + " (" + v.Type + ")"
		if v.Datasource != nil {
			line += " " + datasourceText(v.Datasource)
		}
		if v.Query != "" {
			line += ": " + v.Query
		}
		if len(v.Current) > 0 {
			line += " = " + strings.Join(v.Current, ",")
		}
		fmt.Fprintln(w, line)
	}
	for _, p := range d.Panels {
		fmt.Fprintln(w)
		title := p.Title
		if p.Row != "" {
			title = p.Row + " / " + title
		}
		line := fmt.Sprintf("## %s [%s]", valueOrDash(title), p.Type)
		if p.Datasource != nil {
			line += " " + datasourceText(p.Datasource)
		}
		if p.LibraryPanel != nil && p.LibraryPanel.Unresolved {
			line += " (library panel " + valueOrDash(p.LibraryPanel.UID) + " not resolved: 403/404, invalid UID or the lookup cap)"
		}
		fmt.Fprintln(w, line)
		for _, t := range p.Targets {
			prefix := "  " + valueOrDash(t.RefID)
			if t.Hide {
				prefix += " (hidden)"
			}
			if t.Datasource != nil {
				prefix += " " + datasourceText(t.Datasource)
			}
			switch {
			case t.Query != "":
				fmt.Fprintf(w, "%s %s: %s\n", prefix, t.Field, t.Query)
			case len(t.Fields) > 0 || t.QueryType != "":
				if t.QueryType != "" {
					prefix += " queryType " + t.QueryType
				}
				fmt.Fprintf(w, "%s fields: %s\n", prefix, listOrDash(t.Fields))
			default:
				fmt.Fprintln(w, prefix)
			}
		}
	}
}

// datasourceText shows a datasource as name (type), the variable reference, or type/uid.
func datasourceText(ds *api.DashboardDatasource) string {
	switch {
	case ds.Variable != "":
		return ds.Variable
	case ds.Name != "" && ds.Type != "":
		return ds.Name + " (" + ds.Type + ")"
	case ds.Name != "":
		return ds.Name
	}
	return ds.Type + "/" + ds.UID
}
