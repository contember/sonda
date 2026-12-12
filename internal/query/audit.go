package query

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	gdtypes "github.com/aws/aws-sdk-go-v2/service/guardduty/types"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/policy"
	"github.com/contember/sonda/internal/shape"
)

const (
	defaultFindingsSince = 7 * 24 * time.Hour
	defaultAuditSince    = 24 * time.Hour
	defaultAuditLimit    = 50
	maxAuditLimit        = 200
)

var (
	findingsUntrusted = []string{"data.groups[].findings[].title", "data.groups[].findings[].description", "data.groups[].findings[].resource"}
	// Principals, user agents and error messages come from whoever called AWS.
	auditEventsUntrusted = []string{"data.events[].user", "data.events[].principal", "data.events[].userAgent", "data.events[].errorMessage", "data.events[].resources", "data.summary[].name"}
)

// auditReader is the part of the AWS connector the audit use cases read through. Every method
// limits its read to the account of the scope's source.
type auditReader interface {
	Findings(ctx context.Context, scope authz.AccountScope, from, to time.Time, minSeverity, limit int) (string, []gdtypes.Finding, bool, error)
	AuditEvents(ctx context.Context, scope authz.AccountScope, req api.AuditEventsRequest, from, to time.Time) ([]api.AuditEvent, bool, error)
	Trails(ctx context.Context, scope authz.AccountScope) ([]api.Trail, error)
}

func (s *Service) auditReader(identity *authz.Identity, service, env string) (authz.AccountScope, auditReader, error) {
	scope, err := s.authz.AuditScope(identity, service, env)
	if err != nil {
		return authz.AccountScope{}, nil, err
	}
	client, ok := s.connectors.AWS[scope.Source().Name]
	if !ok {
		return authz.AccountScope{}, nil, unsupported("audit", scope.Source())
	}
	return scope, client, nil
}

func auditLimit(limit int) (int, error) {
	switch {
	case limit == 0:
		return defaultAuditLimit, nil
	case limit < 0 || limit > maxAuditLimit:
		return 0, apierr.InvalidRequest("limit must be between 1 and %d", maxAuditLimit)
	}
	return limit, nil
}

// Findings returns the active GuardDuty findings of the account updated in the range, grouped
// by type.
func (s *Service) Findings(ctx context.Context, identity *authz.Identity, service string, req api.FindingsRequest) (api.Response[api.Findings], error) {
	limit, err := auditLimit(req.Limit)
	if err != nil {
		return api.Response[api.Findings]{}, err
	}
	if req.MinSeverity < 0 || req.MinSeverity > 10 {
		return api.Response[api.Findings]{}, apierr.InvalidRequest("min_severity must be between 0 and 10")
	}
	scope, reader, err := s.auditReader(identity, service, req.Environment)
	if err != nil {
		return api.Response[api.Findings]{}, err
	}
	r, err := policy.Range(req.Window, s.now(), identity.Limits.MaxRange, min(defaultFindingsSince, identity.Limits.MaxRange))
	if err != nil {
		return api.Response[api.Findings]{}, err
	}
	query := fmt.Sprintf("guardduty findings min_severity=%d", req.MinSeverity)
	recordQuery(ctx, scope.Target, query)
	detector, findings, truncated, err := reader.Findings(ctx, scope, r.From, r.To, req.MinSeverity, limit)
	if err != nil {
		return api.Response[api.Findings]{}, err
	}
	meta := metaFor(scope.Target, r)
	region := scope.Source().AWS.Region
	meta.Sources = []api.SourceRef{{Kind: "aws", Query: query, URL: fmt.Sprintf("https://%s.console.aws.amazon.com/guardduty/home?region=%s#/findings", region, url.QueryEscape(region))}}
	meta.Untrusted = findingsUntrusted
	meta.Truncated = truncated
	return api.Response[api.Findings]{Data: groupFindings(detector, findings, s.redactor), Meta: meta}, nil
}

// groupFindings groups findings by type, the most severe group first, and within a group the
// most severe finding first.
func groupFindings(detector string, findings []gdtypes.Finding, redactor *shape.Redactor) api.Findings {
	result := api.Findings{Detector: detector, Groups: []api.FindingGroup{}}
	index := map[string]int{}
	for _, f := range findings {
		finding := api.Finding{
			ID:          sdkaws.ToString(f.Id),
			Title:       redactor.Redact(sdkaws.ToString(f.Title)),
			Severity:    sdkaws.ToFloat64(f.Severity),
			Resource:    redactor.Redact(findingResource(f.Resource)),
			Count:       1,
			Updated:     sdkaws.ToString(f.UpdatedAt),
			Description: redactor.Redact(sdkaws.ToString(f.Description)),
		}
		if svc := f.Service; svc != nil {
			finding.Count = max(1, int(sdkaws.ToInt32(svc.Count)))
			finding.FirstSeen, finding.LastSeen = sdkaws.ToString(svc.EventFirstSeen), sdkaws.ToString(svc.EventLastSeen)
		}
		kind := sdkaws.ToString(f.Type)
		i, ok := index[kind]
		if !ok {
			i = len(result.Groups)
			index[kind] = i
			result.Groups = append(result.Groups, api.FindingGroup{Type: kind})
		}
		g := &result.Groups[i]
		g.Findings = append(g.Findings, finding)
		g.Occurrences += finding.Count
		g.MaxSeverity = max(g.MaxSeverity, finding.Severity)
	}
	for i := range result.Groups {
		slices.SortStableFunc(result.Groups[i].Findings, func(a, b api.Finding) int {
			if a.Severity != b.Severity {
				return cmpDesc(a.Severity, b.Severity)
			}
			return strings.Compare(b.Updated, a.Updated)
		})
	}
	slices.SortStableFunc(result.Groups, func(a, b api.FindingGroup) int {
		if a.MaxSeverity != b.MaxSeverity {
			return cmpDesc(a.MaxSeverity, b.MaxSeverity)
		}
		return b.Occurrences - a.Occurrences
	})
	return result
}

func cmpDesc(a, b float64) int {
	if a > b {
		return -1
	}
	return 1
}

// findingResource names the resource a finding is about, e.g. "AccessKey deploy-bot".
func findingResource(r *gdtypes.Resource) string {
	if r == nil {
		return ""
	}
	name := ""
	switch {
	case r.AccessKeyDetails != nil:
		name = valueOrFallback(sdkaws.ToString(r.AccessKeyDetails.UserName), sdkaws.ToString(r.AccessKeyDetails.PrincipalId))
	case r.InstanceDetails != nil:
		name = sdkaws.ToString(r.InstanceDetails.InstanceId)
	case r.EksClusterDetails != nil:
		name = sdkaws.ToString(r.EksClusterDetails.Name)
	case r.EcsClusterDetails != nil:
		name = sdkaws.ToString(r.EcsClusterDetails.Name)
	case r.LambdaDetails != nil:
		name = sdkaws.ToString(r.LambdaDetails.FunctionName)
	case r.RdsDbInstanceDetails != nil:
		name = sdkaws.ToString(r.RdsDbInstanceDetails.DbInstanceIdentifier)
	case len(r.S3BucketDetails) > 0:
		names := make([]string, 0, len(r.S3BucketDetails))
		for _, b := range r.S3BucketDetails {
			names = append(names, sdkaws.ToString(b.Name))
		}
		name = strings.Join(names, ",")
	}
	return strings.TrimSpace(sdkaws.ToString(r.ResourceType) + " " + name)
}

func valueOrFallback(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

// AuditEvents returns the account's CloudTrail events in the range, read-only ones only when
// asked, with counts per event name.
func (s *Service) AuditEvents(ctx context.Context, identity *authz.Identity, service string, req api.AuditEventsRequest) (api.Response[api.AuditEvents], error) {
	limit, err := auditLimit(req.Limit)
	if err != nil {
		return api.Response[api.AuditEvents]{}, err
	}
	scope, reader, err := s.auditReader(identity, service, req.Environment)
	if err != nil {
		return api.Response[api.AuditEvents]{}, err
	}
	r, err := policy.Range(req.Window, s.now(), identity.Limits.MaxRange, defaultAuditSince)
	if err != nil {
		return api.Response[api.AuditEvents]{}, err
	}
	query := auditEventsQuery(req)
	recordQuery(ctx, scope.Target, query)
	events, cut, err := reader.AuditEvents(ctx, scope, req, r.From, r.To)
	if err != nil {
		return api.Response[api.AuditEvents]{}, err
	}
	meta := metaFor(scope.Target, r)
	region := scope.Source().AWS.Region
	meta.Sources = []api.SourceRef{{Kind: "aws", Query: query, URL: fmt.Sprintf("https://%s.console.aws.amazon.com/cloudtrailv2/home?region=%s#/events", region, url.QueryEscape(region))}}
	meta.Untrusted = auditEventsUntrusted
	meta.Truncated = cut || len(events) > limit
	return api.Response[api.AuditEvents]{Data: shapeAuditEvents(events, limit, s.redactor), Meta: meta}, nil
}

func shapeAuditEvents(events []api.AuditEvent, limit int, redactor *shape.Redactor) api.AuditEvents {
	sort.SliceStable(events, func(i, j int) bool { return events[i].Time.After(events[j].Time) })
	index := map[[2]string]int{}
	result := api.AuditEvents{Summary: []api.AuditEventCount{}, Events: []api.AuditEvent{}}
	for _, e := range events {
		key := [2]string{e.Source, e.Name}
		i, ok := index[key]
		if !ok {
			i = len(result.Summary)
			index[key] = i
			result.Summary = append(result.Summary, api.AuditEventCount{Source: e.Source, Name: e.Name})
		}
		result.Summary[i].Count++
		if e.Error != "" {
			result.Summary[i].Errors++
		}
	}
	for _, e := range events[:min(len(events), limit)] {
		e.UserAgent = redactor.Redact(e.UserAgent)
		e.ErrorMessage = redactor.Redact(e.ErrorMessage)
		result.Events = append(result.Events, e)
	}
	slices.SortStableFunc(result.Summary, func(a, b api.AuditEventCount) int {
		if a.Count != b.Count {
			return b.Count - a.Count
		}
		return strings.Compare(a.Source+a.Name, b.Source+b.Name)
	})
	return result
}

// auditEventsQuery records the filters, e.g. "cloudtrail user=deploy read_only=false".
func auditEventsQuery(req api.AuditEventsRequest) string {
	parts := []string{"cloudtrail"}
	for _, f := range []struct{ name, value string }{{"event", req.Event}, {"user", req.User}, {"resource", req.Resource}} {
		if f.value != "" {
			parts = append(parts, f.name+"="+strconv.Quote(f.value))
		}
	}
	return strings.Join(append(parts, "read_only="+strconv.FormatBool(req.ReadOnly)), " ")
}

// Trails returns the CloudTrail trails that apply to the source's region.
func (s *Service) Trails(ctx context.Context, identity *authz.Identity, service, env string) (api.Response[api.Trails], error) {
	scope, reader, err := s.auditReader(identity, service, env)
	if err != nil {
		return api.Response[api.Trails]{}, err
	}
	recordQuery(ctx, scope.Target, "cloudtrail trails")
	trails, err := reader.Trails(ctx, scope)
	if err != nil {
		return api.Response[api.Trails]{}, err
	}
	sort.SliceStable(trails, func(i, j int) bool { return trails[i].Name < trails[j].Name })
	region := scope.Source().AWS.Region
	meta := api.Meta{
		Service:     service,
		Environment: scope.Environment(),
		Sources:     []api.SourceRef{{Kind: "aws", Query: "cloudtrail trails", URL: fmt.Sprintf("https://%s.console.aws.amazon.com/cloudtrailv2/home?region=%s#/trails", region, url.QueryEscape(region))}},
	}
	return api.Response[api.Trails]{Data: api.Trails{Trails: trails}, Meta: meta}, nil
}
