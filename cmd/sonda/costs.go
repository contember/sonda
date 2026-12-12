package main

import (
	"fmt"
	"io"
	"net/url"
	"strings"

	"github.com/spf13/cobra"

	"github.com/contember/sonda/api"
)

func (a *app) costsCmd() *cobra.Command {
	var (
		env, start, end string
		monthly         bool
		by              []string
	)
	cmd := &cobra.Command{
		Use:   "costs <service>",
		Short: "Show an AWS account's costs per day or month by service or usage type, with its budgets",
		Long: "Show the unblended costs of the AWS account a service's costs binding names, by default the\n" +
			"current month to date per day and service, with the account's budgets. Each new query is a\n" +
			"billed Cost Explorer request; Sonda reuses a result for an hour and caps requests per day.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			params := url.Values{}
			for name, value := range map[string]string{"env": env, "start": start, "end": end} {
				if value != "" {
					params.Set(name, value)
				}
			}
			if monthly {
				params.Set("monthly", "true")
			}
			if len(by) > 0 {
				params.Set("by", strings.Join(by, ","))
			}
			return fetch(a, cmd, "/v1/services/"+url.PathEscape(args[0])+"/costs", params, renderCosts)
		},
	}
	cmd.Flags().StringVarP(&env, "env", "e", "", "environment (optional when only one is available)")
	cmd.Flags().StringVar(&start, "start", "", "first day, e.g. 2026-12-01 (default: the first day of this month)")
	cmd.Flags().StringVar(&end, "end", "", "day after the last, e.g. 2027-01-01 (default: tomorrow)")
	cmd.Flags().BoolVar(&monthly, "monthly", false, "one period per month instead of per day")
	cmd.Flags().StringSliceVar(&by, "by", nil, "group by service, usage_type or both (default service)")
	return cmd
}

func renderCosts(w io.Writer, resp api.Response[api.Costs]) {
	renderMeta(w, resp.Meta)
	d := resp.Data
	cached := ""
	if d.Cached {
		cached = "  (cached)"
	}
	fmt.Fprintf(w, "\naccount %s  %s..%s  total %.2f %s%s\n", d.Account, d.Start, d.End, d.Total, d.Currency, cached)
	if len(d.Top) > 0 {
		fmt.Fprintf(w, "\nTOP by %s\n", strings.Join(d.GroupBy, ", "))
		t := table(w)
		for _, g := range d.Top {
			fmt.Fprintf(t, "  %.2f\t%s\n", g.Amount, strings.Join(g.Keys, " / "))
		}
		t.Flush()
	}
	if len(d.Periods) > 0 {
		fmt.Fprintf(w, "\n%s\n", strings.ToUpper(d.Granularity))
		t := table(w)
		for _, p := range d.Periods {
			estimated := ""
			if p.Estimated {
				estimated = " (estimated)"
			}
			top := "-"
			if len(p.Groups) > 0 {
				top = fmt.Sprintf("%s %.2f", strings.Join(p.Groups[0].Keys, " / "), p.Groups[0].Amount)
			}
			fmt.Fprintf(t, "  %s\t%.2f%s\ttop: %s\n", p.Start, p.Total, estimated, top)
		}
		t.Flush()
	}
	for _, b := range d.Budgets {
		fmt.Fprintf(w, "\nbudget %s  %s %s  limit %s  actual %s  forecast %s %s\n", b.Name, b.Type, b.TimeUnit, amount(b.Limit), amount(b.Actual), amount(b.Forecast), b.Unit)
	}
	if d.BudgetsWithheld > 0 {
		fmt.Fprintf(w, "\n%d budget(s) withheld: they may track other accounts of the organization\n", d.BudgetsWithheld)
	}
}

func amount(v *float64) string {
	if v == nil {
		return "-"
	}
	return fmt.Sprintf("%.2f", *v)
}
