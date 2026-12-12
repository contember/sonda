package main

import (
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/contember/sonda/api"
)

func (a *app) auditCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "audit",
		Short: "Read an AWS account's GuardDuty findings, CloudTrail events and trails",
		Long: "Read the GuardDuty findings, CloudTrail events and trails of the AWS account a service's\n" +
			"audit binding names, in its region. Events carry the principals and addresses of callers.",
	}
	cmd.AddCommand(a.findingsCmd(), a.auditEventsCmd(), a.trailsCmd())
	return cmd
}

func (a *app) findingsCmd() *cobra.Command {
	var (
		window      windowFlags
		minSeverity int
		limit       int
	)
	cmd := &cobra.Command{
		Use:   "findings <service>",
		Short: "Show the active GuardDuty findings updated in the range, grouped by type",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			params, err := window.query()
			if err != nil {
				return err
			}
			setChanged(cmd, params, "min-severity", "min_severity", minSeverity)
			setChanged(cmd, params, "limit", "limit", limit)
			return fetch(a, cmd, "/v1/services/"+url.PathEscape(args[0])+"/audit/findings", params, renderFindings)
		},
	}
	window.register(cmd, "7d")
	cmd.Flags().IntVar(&minSeverity, "min-severity", 0, "keep findings of at least this severity (low 1, medium 4, high 7)")
	cmd.Flags().IntVar(&limit, "limit", 0, "most findings to read (default 50, at most 200)")
	return cmd
}

func (a *app) auditEventsCmd() *cobra.Command {
	var (
		window                windowFlags
		user, event, resource string
		readOnly              bool
		limit                 int
	)
	cmd := &cobra.Command{
		Use:   "events <service>",
		Short: "Show the CloudTrail events in the range, without read-only ones unless asked",
		Long: "Show the CloudTrail management events of the account in the range, newest first, with counts\n" +
			"per event name. Filters match exactly. Event history keeps 90 days.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			params, err := window.query()
			if err != nil {
				return err
			}
			for name, value := range map[string]string{"user": user, "event": event, "resource": resource} {
				if value != "" {
					params.Set(name, value)
				}
			}
			if readOnly {
				params.Set("read_only", "true")
			}
			setChanged(cmd, params, "limit", "limit", limit)
			return fetch(a, cmd, "/v1/services/"+url.PathEscape(args[0])+"/audit/events", params, renderAuditEvents)
		},
	}
	window.register(cmd, "24h")
	cmd.Flags().StringVar(&user, "user", "", "the user name CloudTrail records, e.g. an IAM user or a role session")
	cmd.Flags().StringVar(&event, "event", "", "the event name, e.g. CreateAccessKey")
	cmd.Flags().StringVar(&resource, "resource", "", "the name of a resource the event names")
	cmd.Flags().BoolVar(&readOnly, "read-only", false, "include read-only events (Describe*, Get*, List*)")
	cmd.Flags().IntVar(&limit, "limit", 0, "most events to list (default 50, at most 200)")
	return cmd
}

func (a *app) trailsCmd() *cobra.Command {
	var env string
	cmd := &cobra.Command{
		Use:   "trails <service>",
		Short: "Show the CloudTrail trails that apply to the region and whether they log",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			params := url.Values{}
			if env != "" {
				params.Set("env", env)
			}
			return fetch(a, cmd, "/v1/services/"+url.PathEscape(args[0])+"/audit/trails", params, renderTrails)
		},
	}
	cmd.Flags().StringVarP(&env, "env", "e", "", "environment (optional when only one is available)")
	return cmd
}

// setChanged passes an integer flag the user set, so the server validates it, also when negative.
func setChanged(cmd *cobra.Command, params url.Values, flag, name string, value int) {
	if cmd.Flags().Changed(flag) {
		params.Set(name, strconv.Itoa(value))
	}
}

func renderFindings(w io.Writer, resp api.Response[api.Findings]) {
	renderMeta(w, resp.Meta)
	if len(resp.Data.Groups) == 0 {
		fmt.Fprintln(w, "no active findings")
		return
	}
	for _, g := range resp.Data.Groups {
		fmt.Fprintf(w, "\n%s  max severity %.1f  %d findings, %d occurrences\n", g.Type, g.MaxSeverity, len(g.Findings), g.Occurrences)
		t := table(w)
		for _, f := range g.Findings {
			fmt.Fprintf(t, "  %.1f\t%s\tx%d\tlast %s\t%s\n", f.Severity, valueOrDash(f.Resource), f.Count, valueOrDash(f.LastSeen), f.Title)
		}
		t.Flush()
	}
}

func renderAuditEvents(w io.Writer, resp api.Response[api.AuditEvents]) {
	renderMeta(w, resp.Meta)
	if len(resp.Data.Summary) > 0 {
		fmt.Fprintln(w, "\nSUMMARY")
		t := table(w)
		for _, c := range resp.Data.Summary {
			errors := ""
			if c.Errors > 0 {
				errors = fmt.Sprintf("%d errors", c.Errors)
			}
			fmt.Fprintf(t, "  %d\t%s\t%s\t%s\n", c.Count, strings.TrimSuffix(c.Source, ".amazonaws.com"), c.Name, errors)
		}
		t.Flush()
	}
	if len(resp.Data.Events) == 0 {
		fmt.Fprintln(w, "no events")
		return
	}
	fmt.Fprintln(w, "\nEVENTS")
	t := table(w)
	for _, e := range resp.Data.Events {
		fmt.Fprintf(t, "  %s\t%s\t%s\t%s\t%s\t%s\n", e.Time.Format(time.RFC3339), e.Name, valueOrDash(e.User), valueOrDash(e.SourceIP), valueOrDash(e.Error), strings.Join(e.Resources, ", "))
	}
	t.Flush()
}

func renderTrails(w io.Writer, resp api.Response[api.Trails]) {
	renderMeta(w, resp.Meta)
	if len(resp.Data.Trails) == 0 {
		fmt.Fprintln(w, "no trails apply to this region")
		return
	}
	for _, tr := range resp.Data.Trails {
		logging := "unknown (owned by another account)"
		if tr.Logging != nil {
			logging = strconv.FormatBool(*tr.Logging)
		}
		fmt.Fprintf(w, "\ntrail %s  home=%s multiRegion=%t organization=%t  logging=%s\n", tr.Name, tr.HomeRegion, tr.MultiRegion, tr.Organization, logging)
		fmt.Fprintf(w, "  bucket=%s  log group=%s  latest delivery %s %s\n", valueOrDash(tr.Bucket), valueOrDash(tr.LogGroup), formatTime(tr.LatestDelivery), tr.DeliveryError)
	}
}
