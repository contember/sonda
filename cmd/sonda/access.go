package main

import (
	"fmt"
	"io"
	"net/url"
	"strings"

	"github.com/spf13/cobra"

	"github.com/contember/sonda/api"
)

func (a *app) accessCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "access", Short: "Show what you may read and request more"}
	cmd.AddCommand(a.accessListCmd(), a.accessRequestCmd())
	return cmd
}

func (a *app) accessListCmd() *cobra.Command {
	var project string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List what you may read, what you can request, and your requests",
		Long: "List what you may read and the state of your requests.\n" +
			"With the requester role, set by an administrator, it also lists the names of everything else Sonda knows.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			params := url.Values{}
			if project != "" {
				params.Set("project", project)
			}
			return fetch(a, cmd, "/v1/access", params, renderAccess)
		},
	}
	cmd.Flags().StringVar(&project, "project", "", "only this project")
	return cmd
}

func (a *app) accessRequestCmd() *cobra.Command {
	var request api.CreateAccessRequest
	var capabilities []string
	cmd := &cobra.Command{
		Use:   "request <project>",
		Short: "Ask an administrator for access to a project",
		Long: "Ask an administrator for access to one environment of a project. Needs the requester role.\n" +
			"The access covers every service of the project. sonda access list shows what can be requested and the decision.",
		Example: "  sonda access request shop -e production --capability logs,errors --reason \"on call this month\" --days 30",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			request.Project = args[0]
			for _, name := range capabilities {
				c, err := api.ParseCapability(name)
				if err != nil {
					return err
				}
				request.Capabilities = append(request.Capabilities, c)
			}
			return send(a, cmd, "/v1/access/requests", request, renderAccessRequest)
		},
	}
	cmd.Flags().StringVarP(&request.Environment, "env", "e", "", "environment")
	cmd.Flags().StringSliceVar(&capabilities, "capability", nil, "capabilities, separated by commas")
	cmd.Flags().StringVar(&request.Reason, "reason", "", "why you need it; the administrator reads it")
	cmd.Flags().IntVar(&request.Days, "days", 0, "7, 30 or 90; 0 is permanent")
	for _, name := range []string{"env", "capability", "reason"} {
		_ = cmd.MarkFlagRequired(name)
	}
	return cmd
}

func renderAccess(w io.Writer, resp api.Response[api.Access]) {
	t := table(w)
	fmt.Fprintln(t, "PROJECT\tENVIRONMENT\tCAPABILITIES\tGRANTED\tCAN REQUEST\tSERVICES")
	for _, target := range resp.Data.Targets {
		fmt.Fprintf(t, "%s\t%s\t%s\t%s\t%s\t%s\n", target.Project, target.Environment,
			capabilityList(target.Capabilities), capabilityList(target.Granted), capabilityList(target.Requestable), strings.Join(target.Services, ","))
	}
	t.Flush()
	if len(resp.Data.Requests) > 0 {
		fmt.Fprintln(w, "\nREQUESTS")
		t := table(w)
		for _, request := range resp.Data.Requests {
			fmt.Fprintf(t, "  %s\n", accessRequestLine(request))
		}
		t.Flush()
	}
}

func renderAccessRequest(w io.Writer, resp api.Response[api.AccessRequest]) {
	t := table(w)
	fmt.Fprintln(t, accessRequestLine(resp.Data))
	t.Flush()
	fmt.Fprintln(w, "An administrator decides. See the decision with: sonda access list")
}

func accessRequestLine(r api.AccessRequest) string {
	line := fmt.Sprintf("#%d\t%s\t%s\t%s\t%s\t%s", r.ID, r.Status, r.Project, r.Environment, capabilityList(r.Capabilities), accessDays(r.Days))
	switch {
	case r.GrantedDays != nil:
		line += fmt.Sprintf("\tgranted %s, %s", capabilityList(r.GrantedCapabilities), accessDays(*r.GrantedDays))
	case r.Refusal != "":
		line += "\t" + strings.Join(strings.Fields(r.Refusal), " ")
	}
	return line
}

func accessDays(days int) string {
	if days == 0 {
		return "permanent"
	}
	return fmt.Sprintf("%d days", days)
}

func capabilityList(capabilities []api.Capability) string {
	if len(capabilities) == 0 {
		return "-"
	}
	names := make([]string, len(capabilities))
	for i, c := range capabilities {
		names[i] = string(c)
	}
	return strings.Join(names, ",")
}
