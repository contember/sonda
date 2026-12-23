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

func (a *app) resourcesCmd() *cobra.Command {
	var (
		window windowFlags
		kinds  []string
	)
	cmd := &cobra.Command{
		Use:   "resources <service>",
		Short: "Show the configuration, versions, upgrades, maintenance and expiry of the service's managed resources",
		Long: "Show the service's managed resources now: RDS and Aurora databases with their engine version,\n" +
			"available upgrades, support dates, pending maintenance and backups; ElastiCache with newer\n" +
			"engine versions and pending updates; ACM certificates with expiry and renewal; Lambda runtimes;\n" +
			"EKS clusters with their support dates and add-on versions; and, where bound, load balancer\n" +
			"listeners with TLS policies and certificates, RDS parameter values, EKS access entries, secret\n" +
			"metadata (never values), security groups, VPC NAT gateways, endpoints and Resolver settings,\n" +
			"ECR repository settings, CloudWatch alarms, Auto Scaling groups, CloudWatch Logs log group\n" +
			"metadata (retention, size, encryption; never events), S3 bucket versioning and lifecycle\n" +
			"rules (never objects) and AWS Backup vaults with their lock and newest recovery points.\n" +
			"Database events, alarm state changes, scaling activities, and backup and copy jobs are\n" +
			"those in the range.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			params, err := window.query()
			if err != nil {
				return err
			}
			if len(kinds) > 0 {
				params.Set("kinds", strings.Join(kinds, ","))
			}
			return fetch(a, cmd, "/v1/services/"+url.PathEscape(args[0])+"/resources", params, renderResources)
		},
	}
	window.register(cmd, "24h")
	cmd.Flags().StringSliceVar(&kinds, "kind", nil, "read only these binding lists, e.g. alarms,load_balancers ("+strings.Join(api.ResourceKinds, ", ")+")")
	return cmd
}

func renderResources(w io.Writer, resp api.Response[api.Resources]) {
	renderMeta(w, resp.Meta)
	d := resp.Data
	for _, db := range d.Databases {
		fmt.Fprintf(w, "\n%s %s  %s %s  %s\n", db.Kind, db.Identifier, db.Engine, db.EngineVersion, valueOrDash(db.Status))
		version := "  version: " + valueOrDash(db.VersionStatus)
		if db.Lifecycle != "" {
			version += "  lifecycle=" + db.Lifecycle
		}
		fmt.Fprintln(w, version)
		fmt.Fprintf(w, "  upgrades: minor=%s  major=%s\n", listOrDash(db.Upgrades.Minor), listOrDash(db.Upgrades.Major))
		for _, s := range db.Support {
			fmt.Fprintf(w, "  support: %s until %s\n", s.Name, formatDate(s.End))
		}
		fmt.Fprintf(w, "  backups: retention=%dd window=%s latest restorable=%s\n", db.BackupRetentionDays, valueOrDash(db.BackupWindow), formatTime(db.LatestRestorableTime))
		fmt.Fprintf(w, "  maintenance: window=%s autoMinor=%t\n", valueOrDash(db.MaintenanceWindow), db.AutoMinorVersionUpgrade)
		writeMaintenance(w, "  ", db.PendingMaintenance)
		instances := db.Members
		if db.Instance != nil {
			instances = []api.DatabaseInstance{*db.Instance}
		}
		for _, i := range instances {
			role := ""
			if i.Writer {
				role = " writer"
			}
			fmt.Fprintf(w, "  instance %s%s  %s  %s  ca=%s until %s\n", i.Identifier, role, i.Class, valueOrDash(i.Status), valueOrDash(i.CA), formatDate(i.CAValidTill))
			writeMaintenance(w, "    ", i.PendingMaintenance)
		}
		for _, s := range db.Snapshots {
			fmt.Fprintf(w, "  snapshot %s  %s  %s  %s\n", s.Identifier, s.Type, formatTime(s.Created), s.Status)
		}
	}
	for _, c := range d.Caches {
		fmt.Fprintf(w, "\ncache %s  %s %s  %s\n", c.Identifier, c.Engine, valueOrDash(c.EngineVersion), valueOrDash(c.Status))
		fmt.Fprintf(w, "  newer: %s\n", listOrDash(c.NewerVersions))
		fmt.Fprintf(w, "  snapshots: retention=%dd window=%s  maintenance window=%s\n", c.SnapshotRetentionDays, valueOrDash(c.SnapshotWindow), valueOrDash(c.MaintenanceWindow))
		fmt.Fprintf(w, "  encryption: transit=%t mode=%s  at rest=%t  auth token=%t\n", c.TransitEncryption, valueOrDash(c.TransitEncryptionMode), c.AtRestEncryption, c.AuthToken)
		writeMaintenance(w, "  ", c.PendingUpdates)
	}
	for _, c := range d.Certificates {
		days := "-"
		if c.DaysLeft != nil {
			days = fmt.Sprintf("%dd left", *c.DaysLeft)
		}
		fmt.Fprintf(w, "\ncertificate %s  %s  expires %s (%s)  renewal=%s %s\n", c.Domain, c.Status, formatDate(c.NotAfter), days, valueOrDash(c.RenewalEligibility), c.RenewalStatus)
		fmt.Fprintf(w, "  in use by: %s\n", listOrDash(c.InUseBy))
	}
	for _, f := range d.Functions {
		fmt.Fprintf(w, "\nfunction %s  %s  %s  last modified %s\n", f.Name, valueOrDash(f.Runtime), valueOrDash(f.State), valueOrDash(f.LastModified))
		if f.StateReason != "" {
			fmt.Fprintf(w, "  state reason: %s\n", f.StateReason)
		}
		fmt.Fprintf(w, "  env (names only): %s\n", listOrDash(f.Environment))
		if f.EnvironmentError {
			fmt.Fprintln(w, "  environment: Lambda could not decrypt the variables")
		}
	}
	for _, c := range d.Clusters {
		fmt.Fprintf(w, "\nkubernetes %s  %s  %s  support=%s  standard until %s, extended until %s\n", c.Name, c.Version, valueOrDash(c.Status), valueOrDash(c.SupportType), formatDate(c.StandardSupportEnd), formatDate(c.ExtendedSupportEnd))
		writeHealth(w, "  ", c.Health)
		for _, a := range c.Addons {
			fmt.Fprintf(w, "  addon %s %s  %s  newer=%s default=%s\n", a.Name, a.Version, valueOrDash(a.Status), listOrDash(a.NewerVersions), valueOrDash(a.DefaultVersion))
			writeHealth(w, "    ", a.Health)
		}
	}
	renderConfiguration(w, d)
	if len(d.Events) > 0 {
		fmt.Fprintln(w, "\nEVENTS")
		t := table(w)
		for _, e := range d.Events {
			fmt.Fprintf(t, "  %s\t%s\t%s\n", e.Time.Format(time.RFC3339), e.Source, e.Message)
		}
		t.Flush()
	}
}

func writeMaintenance(w io.Writer, indent string, items []api.MaintenanceItem) {
	for _, m := range items {
		parts := []string{"pending " + m.Action}
		for _, p := range []struct {
			name string
			at   *time.Time
		}{{"auto after", m.AutoAppliedAfter}, {"forced", m.ForcedApplyDate}, {"applies", m.CurrentApplyDate}, {"apply by", m.ApplyBy}, {"available", m.AvailableAt}} {
			if p.at != nil {
				parts = append(parts, p.name+" "+formatDate(p.at))
			}
		}
		if m.Severity != "" {
			parts = append(parts, m.Severity)
		}
		if m.Description != "" {
			parts = append(parts, m.Description)
		}
		fmt.Fprintln(w, indent+strings.Join(parts, "  "))
	}
}

func listOrDash(items []string) string {
	return valueOrDash(strings.Join(items, ","))
}

func formatDate(t *time.Time) string {
	if t == nil {
		return "-"
	}
	return t.Format(time.DateOnly)
}

func writeHealth(w io.Writer, indent string, issues []api.HealthIssue) {
	for _, h := range issues {
		fmt.Fprintf(w, "%shealth %s %s\n", indent, h.Code, h.Message)
	}
}

// renderConfiguration writes the kinds a binding names explicitly: load balancers, parameter
// groups, access entries, secrets, security groups, networks, repositories, alarms, Auto
// Scaling groups, log groups, S3 buckets and backup vaults.
func renderConfiguration(w io.Writer, d api.Resources) {
	for _, lb := range d.LoadBalancers {
		fmt.Fprintf(w, "\nload balancer %s  %s %s  %s  %s\n", lb.Name, lb.Type, lb.Scheme, valueOrDash(lb.State), lb.DNSName)
		for _, l := range lb.Listeners {
			line := fmt.Sprintf("  listener %s:%d  -> %s", l.Protocol, l.Port, listOrDash(l.DefaultActions))
			if l.SSLPolicy != "" {
				line += "  policy=" + l.SSLPolicy
			}
			if l.MutualTLS != "" && l.MutualTLS != "off" {
				line += "  mtls=" + l.MutualTLS
			}
			fmt.Fprintln(w, line)
			for _, c := range l.Certificates {
				suffix := ""
				if c.Default {
					suffix = " (default)"
				}
				fmt.Fprintf(w, "    certificate %s%s\n", c.ARN, suffix)
			}
		}
		for _, p := range lb.SSLPolicies {
			fmt.Fprintf(w, "  policy %s  %s  ciphers=%s\n", p.Name, listOrDash(p.Protocols), listOrDash(p.Ciphers))
		}
	}
	for _, g := range d.ParameterGroups {
		fmt.Fprintf(w, "\n%s parameter group %s  %d parameters with a value\n", g.Kind, g.Name, len(g.Parameters))
		t := table(w)
		for _, p := range g.Parameters {
			fmt.Fprintf(t, "  %s\t%s\t%s\t%s\n", p.Name, p.Value, p.Source, p.ApplyType)
		}
		t.Flush()
	}
	for _, c := range d.ClusterAccess {
		fmt.Fprintf(w, "\naccess entries of %s\n", c.Cluster)
		for _, e := range c.Entries {
			fmt.Fprintf(w, "  %s  %s  user=%s groups=%s\n", e.Principal, valueOrDash(e.Type), valueOrDash(e.Username), listOrDash(e.Groups))
			for _, p := range e.Policies {
				fmt.Fprintf(w, "    policy %s  %s %s\n", p.Policy, p.Scope, strings.Join(p.Namespaces, ","))
			}
		}
	}
	for _, s := range d.Secrets {
		fmt.Fprintf(w, "\nsecret %s  rotation=%t %s  stages=%s versions=%d\n", s.Name, s.RotationEnabled, s.RotationSchedule, listOrDash(s.Stages), s.Versions)
		fmt.Fprintf(w, "  changed %s  rotated %s  accessed %s  next rotation %s\n", formatTime(s.LastChanged), formatTime(s.LastRotated), formatDate(s.LastAccessed), formatTime(s.NextRotation))
		if s.Deleted != nil {
			fmt.Fprintf(w, "  scheduled for deletion %s\n", formatTime(s.Deleted))
		}
	}
	for _, g := range d.SecurityGroups {
		fmt.Fprintf(w, "\nsecurity group %s %s  vpc=%s\n", g.ID, g.Name, valueOrDash(g.VPC))
		for _, set := range []struct {
			name  string
			rules []api.SecurityGroupRule
		}{{"in ", g.Ingress}, {"out", g.Egress}} {
			for _, r := range set.rules {
				fmt.Fprintf(w, "  %s %s %s  %s\n", set.name, r.Protocol, r.Ports, listOrDash(r.Peers))
			}
		}
	}
	for _, n := range d.Networks {
		fmt.Fprintf(w, "\nvpc %s  %s  %s\n", n.VPC, valueOrDash(n.State), listOrDash(n.CIDRs))
		for _, g := range n.NATGateways {
			fmt.Fprintf(w, "  nat %s  %s  %s  %s  %s %s\n", g.ID, g.State, g.Connectivity, g.Subnet, listOrDash(g.PublicIPs), g.Failure)
		}
		for _, e := range n.Endpoints {
			fmt.Fprintf(w, "  endpoint %s  %s  %s  %s\n", e.ID, e.Service, e.Type, e.State)
		}
		fmt.Fprintf(w, "  dns firewall: fail open=%s\n", valueOrDash(n.DNSFirewall.FailOpen))
		for _, a := range n.DNSFirewall.RuleGroups {
			fmt.Fprintf(w, "    rule group %s (%s)  priority=%d  %s\n", a.Name, a.RuleGroup, a.Priority, a.Status)
		}
		for _, l := range n.QueryLogs {
			fmt.Fprintf(w, "  query log %s  %s  -> %s\n", valueOrDash(l.Name), l.Status, valueOrDash(l.Destination))
		}
	}
	for _, r := range d.Repositories {
		fmt.Fprintf(w, "\nrepository %s  tags=%s  scanOnPush=%t  encryption=%s\n", r.Name, r.TagMutability, r.ScanOnPush, valueOrDash(r.Encryption))
	}
	for _, a := range d.Alarms {
		fmt.Fprintf(w, "\nalarm %s  %s since %s  actions=%t\n", a.Name, a.State, formatTime(a.StateUpdated), a.ActionsEnabled)
		if a.Condition != "" {
			fmt.Fprintf(w, "  when %s\n", a.Condition)
		}
		if a.Rule != "" {
			fmt.Fprintf(w, "  rule %s\n", a.Rule)
		}
		if a.StateReason != "" {
			fmt.Fprintf(w, "  reason: %s\n", a.StateReason)
		}
		for _, h := range a.History {
			fmt.Fprintf(w, "  %s  %s\n", h.Time.Format(time.RFC3339), h.Summary)
		}
	}
	for _, g := range d.AutoScalingGroups {
		fmt.Fprintf(w, "\nautoscaling group %s  desired=%d min=%d max=%d  in service %d/%d  %s\n", g.Name, g.Desired, g.Min, g.Max, g.InService, g.Instances, valueOrDash(g.LaunchTemplate))
		if len(g.InstanceTypes) > 0 || g.SpotStrategy != "" {
			fmt.Fprintf(w, "  types=%s  spot=%s\n", listOrDash(g.InstanceTypes), valueOrDash(g.SpotStrategy))
		}
		if len(g.SuspendedProcesses) > 0 {
			fmt.Fprintf(w, "  suspended: %s\n", listOrDash(g.SuspendedProcesses))
		}
		for _, a := range g.Activities {
			fmt.Fprintf(w, "  %s  %s  %s\n", formatTime(a.Start), a.Status, a.Description)
			if a.Cause != "" {
				fmt.Fprintf(w, "    cause: %s\n", a.Cause)
			}
		}
	}
	for _, g := range d.LogGroups {
		retention := "never expires"
		if g.RetentionDays != nil {
			retention = fmt.Sprintf("%d days", *g.RetentionDays)
		}
		fmt.Fprintf(w, "\nlog group %s  retention=%s  stored=%d bytes  class=%s  created %s\n", g.Name, retention, g.StoredBytes, valueOrDash(g.Class), formatTime(g.Created))
		fmt.Fprintf(w, "  kms=%s  data protection=%s  deletion protection=%t\n", valueOrDash(g.KMSKey), valueOrDash(g.DataProtection), g.DeletionProtection)
	}
	for _, b := range d.Buckets {
		fmt.Fprintf(w, "\nbucket %s  versioning=%s  mfa delete=%s  %d lifecycle rules  transition minimum=%s\n",
			b.Name, valueOrDash(b.Versioning), valueOrDash(b.MFADelete), len(b.Lifecycle), valueOrDash(b.TransitionMinimumSize))
		for _, r := range b.Lifecycle {
			fmt.Fprintf(w, "  rule %s  enabled=%t  prefix=%s%s\n", valueOrDash(r.ID), r.Enabled, valueOrDash(r.Prefix), lifecycleActions(r))
		}
	}
	for _, v := range d.BackupVaults {
		writeBackupVault(w, v)
	}
}

func writeBackupVault(w io.Writer, v api.BackupVault) {
	lock := "none"
	if v.Locked {
		lock = "on"
		if v.LockDate != nil {
			lock += ", permanent from " + formatTime(v.LockDate)
		}
	}
	fmt.Fprintf(w, "\nbackup vault %s  %s %s  lock=%s  retention days min=%s max=%s  %d recovery points\n",
		v.Name, v.Type, valueOrDash(v.State), lock, numberOrDash(v.MinRetentionDays), numberOrDash(v.MaxRetentionDays), v.RecoveryPointCount)
	for _, p := range v.RecoveryPoints {
		line := fmt.Sprintf("  point %s  %s  created=%s completed=%s delete at=%s", p.Resource, p.Status, formatTime(p.Created), formatTime(p.Completed), formatTime(p.DeleteAt))
		if p.SourceVault != "" {
			line += "  from " + p.SourceVault
		}
		fmt.Fprintln(w, withMessage(line, p.StatusMessage))
	}
	for _, j := range v.BackupJobs {
		fmt.Fprintln(w, withMessage(fmt.Sprintf("  backup %s  %s  created=%s completed=%s", j.Resource, j.State, formatTime(j.Created), formatTime(j.Completed)), j.StatusMessage))
	}
	for _, j := range v.CopyJobs {
		fmt.Fprintln(w, withMessage(fmt.Sprintf("  copy %s  %s  created=%s completed=%s  %s -> %s", j.Resource, j.State, formatTime(j.Created), formatTime(j.Completed), j.SourceVault, j.DestinationVault), j.StatusMessage))
	}
}

func withMessage(line, message string) string {
	if message == "" {
		return line
	}
	return line + ": " + message
}

func numberOrDash(n *int64) string {
	if n == nil {
		return "-"
	}
	return strconv.FormatInt(*n, 10)
}

// lifecycleActions writes the actions of a lifecycle rule that are set, each as key=value.
func lifecycleActions(r api.LifecycleRule) string {
	var out strings.Builder
	add := func(key string, value *int) {
		if value != nil {
			fmt.Fprintf(&out, "  %s=%d", key, *value)
		}
	}
	if len(r.Tags) > 0 {
		fmt.Fprintf(&out, "  tags=%d", len(r.Tags))
	}
	if r.ObjectSizeGreaterThan != nil {
		fmt.Fprintf(&out, "  size>%d bytes", *r.ObjectSizeGreaterThan)
	}
	if r.ObjectSizeLessThan != nil {
		fmt.Fprintf(&out, "  size<%d bytes", *r.ObjectSizeLessThan)
	}
	add("expire days", r.ExpirationDays)
	if r.ExpirationDate != nil {
		fmt.Fprintf(&out, "  expire on=%s", formatTime(r.ExpirationDate))
	}
	if r.ExpiredObjectDeleteMarker {
		out.WriteString("  expired delete markers=removed")
	}
	add("noncurrent expire days", r.NoncurrentExpirationDays)
	add("newer noncurrent kept", r.NewerNoncurrentVersions)
	for _, t := range r.Transitions {
		prefix := "to"
		if t.Noncurrent {
			prefix = "noncurrent to"
		}
		if t.Date != nil {
			fmt.Fprintf(&out, "  %s %s on %s", prefix, t.StorageClass, formatTime(t.Date))
		} else if t.Days != nil {
			fmt.Fprintf(&out, "  %s %s after %d days", prefix, t.StorageClass, *t.Days)
		}
		if t.NewerNoncurrentVersions != nil {
			fmt.Fprintf(&out, " keeping %d newer", *t.NewerNoncurrentVersions)
		}
	}
	add("abort multipart days", r.AbortMultipartUploadDays)
	return out.String()
}
