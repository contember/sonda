package main

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/contember/sonda/api"
)

func (a *app) workflowsCmd() *cobra.Command {
	var (
		window   windowFlags
		workflow string
		status   string
		limit    int
	)
	cmd := &cobra.Command{
		Use:   "workflows <service>",
		Short: "List the service's Cloudflare Workflows, or with --workflow the instances of one",
		Long: "List the Cloudflare Workflows of the service's Worker script with their instance counts.\n" +
			"With --workflow, list that workflow's instances created in the range, newest first, with the\n" +
			"error of errored ones; read one with sonda workflow <service> <workflow> <instance>.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			base := "/v1/services/" + url.PathEscape(args[0]) + "/workflows"
			if workflow == "" {
				if status != "" || limit != 0 || window.since != "" || window.from != "" || window.to != "" {
					return errors.New("--status, --limit, --since, --from and --to need --workflow")
				}
				params := url.Values{}
				if window.env != "" {
					params.Set("env", window.env)
				}
				return fetch(a, cmd, base, params, renderWorkflows)
			}
			params, err := window.query()
			if err != nil {
				return err
			}
			if status != "" {
				params.Set("status", status)
			}
			if limit > 0 {
				params.Set("limit", strconv.Itoa(limit))
			}
			return fetch(a, cmd, base+"/"+url.PathEscape(workflow)+"/instances", params, renderWorkflowInstances)
		},
	}
	window.register(cmd, "24h")
	cmd.Flags().StringVar(&workflow, "workflow", "", "list the instances of this workflow")
	cmd.Flags().StringVar(&status, "status", "", "only instances in this status: queued, running, paused, errored, terminated, complete, waiting, waitingForPause, rollingBack")
	cmd.Flags().IntVar(&limit, "limit", 0, "maximum number of instances (default 20, at most 100)")
	return cmd
}

func (a *app) workflowCmd() *cobra.Command {
	var env string
	cmd := &cobra.Command{
		Use:   "workflow <service> <workflow> <instance>",
		Short: "Show one workflow instance with its steps, errors and outputs",
		Args:  cobra.ExactArgs(3),
		RunE: func(cmd *cobra.Command, args []string) error {
			params := url.Values{}
			if env != "" {
				params.Set("env", env)
			}
			path := "/v1/services/" + url.PathEscape(args[0]) + "/workflows/" + url.PathEscape(args[1]) + "/instances/" + url.PathEscape(args[2])
			return fetch(a, cmd, path, params, renderWorkflowInstance)
		},
	}
	cmd.Flags().StringVarP(&env, "env", "e", "", "environment (optional when only one is available)")
	return cmd
}

func renderWorkflows(w io.Writer, resp api.Response[[]api.Workflow]) {
	fmt.Fprintf(w, "# %s/%s now\n", resp.Meta.Service, resp.Meta.Environment)
	renderMeta(w, resp.Meta)
	if len(resp.Data) == 0 {
		fmt.Fprintln(w, "no workflows")
		return
	}
	t := table(w)
	for _, wf := range resp.Data {
		fmt.Fprintf(t, "  %s\t%s\tmodified %s\ttriggered %s\t%s\n", wf.Name, valueOrDash(wf.ClassName), wf.ModifiedOn.Format(time.RFC3339), formatTime(wf.TriggeredOn), instanceCounts(wf.Instances))
	}
	t.Flush()
}

// instanceCounts lists the non-zero counts by status, e.g. "complete=12 errored=1".
func instanceCounts(counts map[string]int) string {
	var parts []string
	for _, status := range slices.Sorted(maps.Keys(counts)) {
		if counts[status] > 0 {
			parts = append(parts, fmt.Sprintf("%s=%d", status, counts[status]))
		}
	}
	if len(parts) == 0 {
		return "no instances"
	}
	return strings.Join(parts, " ")
}

func renderWorkflowInstances(w io.Writer, resp api.Response[[]api.WorkflowInstance]) {
	renderMeta(w, resp.Meta)
	if len(resp.Data) == 0 {
		fmt.Fprintln(w, "no instances")
		return
	}
	t := table(w)
	for _, in := range resp.Data {
		errText := ""
		if in.Error != nil {
			errText = in.Error.Name + ": " + in.Error.Message
		}
		fmt.Fprintf(t, "  %s\t%s\tcreated %s\tended %s\t%s\n", in.ID, in.Status, in.Created.Format(time.RFC3339), formatTime(in.Ended), errText)
	}
	t.Flush()
}

func renderWorkflowInstance(w io.Writer, resp api.Response[api.WorkflowInstanceDetail]) {
	d := resp.Data
	fmt.Fprintf(w, "# %s/%s now\n", resp.Meta.Service, resp.Meta.Environment)
	renderMeta(w, resp.Meta)
	fmt.Fprintf(w, "%s/%s  %s  trigger=%s  start=%s  end=%s  steps=%d\n", d.Workflow, d.ID, d.Status, valueOrDash(d.Trigger), formatTime(d.Start), formatTime(d.End), d.StepCount)
	if d.Error != nil {
		fmt.Fprintf(w, "error: %s: %s\n", d.Error.Name, d.Error.Message)
	}
	if d.Params != "" {
		fmt.Fprintf(w, "params: %s%s\n", d.Params, cutMark(d.ParamsCut))
	}
	if d.Output != "" || d.OutputCut {
		fmt.Fprintf(w, "output: %s\n", cutValue(d.Output, d.OutputCut))
	}
	if len(d.Steps) < d.StepCount {
		fmt.Fprintf(w, "first %d of %d steps\n", len(d.Steps), d.StepCount)
	}
	t := table(w)
	for _, step := range d.Steps {
		duration := "-"
		if step.DurationMs != nil {
			duration = (time.Duration(*step.DurationMs) * time.Millisecond).String()
		}
		errText := ""
		if step.Error != nil {
			errText = step.Error.Name + ": " + step.Error.Message
		}
		fmt.Fprintf(t, "  %s\t%s\t%s\t%s\t%s\tattempts=%d\t%s\n", step.Name, step.Type, step.Status, formatTime(step.Start), duration, step.Attempts, errText)
		if step.Output != "" || step.OutputCut {
			fmt.Fprintf(t, "    output: %s\n", cutValue(step.Output, step.OutputCut))
		}
	}
	t.Flush()
}

// cutValue renders a value the server cut, or left out to fit the response.
func cutValue(value string, cut bool) string {
	if value == "" && cut {
		return "(left out to fit the response)"
	}
	return value + cutMark(cut)
}

func cutMark(cut bool) string {
	if cut {
		return " (cut)"
	}
	return ""
}
