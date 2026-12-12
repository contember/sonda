package aws

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	cttypes "github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"
	"github.com/aws/aws-sdk-go-v2/service/guardduty"
	gdtypes "github.com/aws/aws-sdk-go-v2/service/guardduty/types"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/authz"
)

// guardDutyAPI is the part of the GuardDuty client the connector uses: list and get calls only.
type guardDutyAPI interface {
	ListDetectors(ctx context.Context, in *guardduty.ListDetectorsInput, opts ...func(*guardduty.Options)) (*guardduty.ListDetectorsOutput, error)
	ListFindings(ctx context.Context, in *guardduty.ListFindingsInput, opts ...func(*guardduty.Options)) (*guardduty.ListFindingsOutput, error)
	GetFindings(ctx context.Context, in *guardduty.GetFindingsInput, opts ...func(*guardduty.Options)) (*guardduty.GetFindingsOutput, error)
}

// cloudTrailAPI is the part of the CloudTrail client the connector uses: read calls only.
type cloudTrailAPI interface {
	LookupEvents(ctx context.Context, in *cloudtrail.LookupEventsInput, opts ...func(*cloudtrail.Options)) (*cloudtrail.LookupEventsOutput, error)
	DescribeTrails(ctx context.Context, in *cloudtrail.DescribeTrailsInput, opts ...func(*cloudtrail.Options)) (*cloudtrail.DescribeTrailsOutput, error)
	GetTrailStatus(ctx context.Context, in *cloudtrail.GetTrailStatusInput, opts ...func(*cloudtrail.Options)) (*cloudtrail.GetTrailStatusOutput, error)
}

const (
	// guardDutyPage is the most finding IDs ListFindings returns and GetFindings accepts.
	guardDutyPage = 50
	// cloudTrailPage is the most events LookupEvents returns.
	cloudTrailPage = 50
	// maxTrailEvents stops reading events. LookupEvents allows two calls per second, so
	// reading them takes about five seconds.
	maxTrailEvents = 500
)

// Findings reads the active GuardDuty findings of the source's account updated between from
// and to, newest first, at most limit, and reports whether more exist. A detector that is an
// administrator also sees its member accounts' findings, so the request is limited to the
// account of Sonda's credentials and every finding is checked against it.
func (c *Client) Findings(ctx context.Context, scope authz.AccountScope, from, to time.Time, minSeverity, limit int) (string, []gdtypes.Finding, bool, error) {
	if scope.Source() != c.source {
		return "", nil, false, c.outsideScope()
	}
	account, err := c.account(ctx)
	if err != nil {
		return "", nil, false, err
	}
	detectors, err := c.guardDuty.ListDetectors(ctx, &guardduty.ListDetectorsInput{})
	if err != nil {
		return "", nil, false, c.apiError("ListDetectors", err)
	}
	if len(detectors.DetectorIds) == 0 {
		return "", nil, false, apierr.Upstream("source %s: GuardDuty has no detector in %s", c.source.Name, c.source.AWS.Region)
	}
	detector := detectors.DetectorIds[0]
	criteria := map[string]gdtypes.Condition{
		"accountId":        {Equals: []string{account}},
		"service.archived": {Equals: []string{"false"}},
		"updatedAt":        {GreaterThanOrEqual: sdkaws.Int64(from.UnixMilli()), LessThanOrEqual: sdkaws.Int64(to.UnixMilli())},
	}
	if minSeverity > 0 {
		criteria["severity"] = gdtypes.Condition{GreaterThanOrEqual: sdkaws.Int64(int64(minSeverity))}
	}
	var (
		ids       []string
		next      *string
		truncated bool
	)
	for {
		out, err := c.guardDuty.ListFindings(ctx, &guardduty.ListFindingsInput{
			DetectorId:      sdkaws.String(detector),
			FindingCriteria: &gdtypes.FindingCriteria{Criterion: criteria},
			SortCriteria:    &gdtypes.SortCriteria{AttributeName: sdkaws.String("updatedAt"), OrderBy: gdtypes.OrderByDesc},
			MaxResults:      sdkaws.Int32(int32(min(guardDutyPage, limit))),
			NextToken:       next,
		})
		if err != nil {
			return "", nil, false, c.apiError("ListFindings", err)
		}
		ids = append(ids, out.FindingIds...)
		if len(ids) >= limit {
			truncated = len(ids) > limit || sdkaws.ToString(out.NextToken) != ""
			ids = ids[:limit]
			break
		}
		if sdkaws.ToString(out.NextToken) == "" {
			break
		}
		next = out.NextToken
	}
	findings := make([]gdtypes.Finding, 0, len(ids))
	for start := 0; start < len(ids); start += guardDutyPage {
		batch := ids[start:min(start+guardDutyPage, len(ids))]
		out, err := c.guardDuty.GetFindings(ctx, &guardduty.GetFindingsInput{DetectorId: sdkaws.String(detector), FindingIds: batch})
		if err != nil {
			return "", nil, false, c.apiError("GetFindings", err)
		}
		for _, f := range out.Findings {
			if sdkaws.ToString(f.AccountId) != account || sdkaws.ToString(f.Region) != c.source.AWS.Region {
				return "", nil, false, c.outsideScope()
			}
		}
		findings = append(findings, out.Findings...)
	}
	return detector, findings, truncated, nil
}

// trailRecord is the part of a CloudTrail record Sonda returns. Request parameters and response
// elements are not decoded: they can hold values a caller sent.
type trailRecord struct {
	UserIdentity struct {
		Type           string `json:"type"`
		ARN            string `json:"arn"`
		SessionContext struct {
			SessionIssuer struct {
				ARN string `json:"arn"`
			} `json:"sessionIssuer"`
		} `json:"sessionContext"`
	} `json:"userIdentity"`
	SourceIPAddress    string `json:"sourceIPAddress"`
	UserAgent          string `json:"userAgent"`
	ErrorCode          string `json:"errorCode"`
	ErrorMessage       string `json:"errorMessage"`
	RecipientAccountID string `json:"recipientAccountId"`
}

// AuditEvents reads the CloudTrail events of the source's account and region between from and
// to, newest first, that match every filter of req; read-only events only with req.ReadOnly.
// LookupEvents takes one attribute, so the most selective filter goes to AWS and the others
// are applied here. It reads at most maxTrailEvents and reports whether more exist.
func (c *Client) AuditEvents(ctx context.Context, scope authz.AccountScope, req api.AuditEventsRequest, from, to time.Time) ([]api.AuditEvent, bool, error) {
	if scope.Source() != c.source {
		return nil, false, c.outsideScope()
	}
	account, err := c.account(ctx)
	if err != nil {
		return nil, false, err
	}
	var attribute *cttypes.LookupAttribute
	switch {
	case req.Event != "":
		attribute = &cttypes.LookupAttribute{AttributeKey: cttypes.LookupAttributeKeyEventName, AttributeValue: sdkaws.String(req.Event)}
	case req.User != "":
		attribute = &cttypes.LookupAttribute{AttributeKey: cttypes.LookupAttributeKeyUsername, AttributeValue: sdkaws.String(req.User)}
	case req.Resource != "":
		attribute = &cttypes.LookupAttribute{AttributeKey: cttypes.LookupAttributeKeyResourceName, AttributeValue: sdkaws.String(req.Resource)}
	case !req.ReadOnly:
		attribute = &cttypes.LookupAttribute{AttributeKey: cttypes.LookupAttributeKeyReadOnly, AttributeValue: sdkaws.String("false")}
	}
	in := &cloudtrail.LookupEventsInput{StartTime: sdkaws.Time(from), EndTime: sdkaws.Time(to), MaxResults: sdkaws.Int32(cloudTrailPage)}
	if attribute != nil {
		in.LookupAttributes = []cttypes.LookupAttribute{*attribute}
	}
	var (
		events []api.AuditEvent
		read   int
	)
	for {
		out, err := c.cloudTrail.LookupEvents(ctx, in)
		if err != nil {
			return nil, false, c.apiError("LookupEvents", err)
		}
		for _, e := range out.Events {
			event, err := c.auditEvent(e, account)
			if err != nil {
				return nil, false, err
			}
			if matchesAudit(event, e, req) {
				events = append(events, event)
			}
		}
		read += len(out.Events)
		if sdkaws.ToString(out.NextToken) == "" {
			return events, false, nil
		}
		if read >= maxTrailEvents {
			return events, true, nil
		}
		in.NextToken = out.NextToken
	}
}

func (c *Client) auditEvent(e cttypes.Event, account string) (api.AuditEvent, error) {
	var record trailRecord
	if raw := sdkaws.ToString(e.CloudTrailEvent); raw != "" {
		if err := json.Unmarshal([]byte(raw), &record); err != nil {
			return api.AuditEvent{}, apierr.Upstream("source %s: CloudTrail returned an event that is not JSON", c.source.Name)
		}
	}
	// An event that does not name the account cannot be shown to belong to it.
	if record.RecipientAccountID != account {
		return api.AuditEvent{}, c.outsideScope()
	}
	event := api.AuditEvent{
		Time:          sdkaws.ToTime(e.EventTime),
		ID:            sdkaws.ToString(e.EventId),
		Source:        sdkaws.ToString(e.EventSource),
		Name:          sdkaws.ToString(e.EventName),
		User:          sdkaws.ToString(e.Username),
		Principal:     record.UserIdentity.ARN,
		PrincipalType: record.UserIdentity.Type,
		SourceIP:      record.SourceIPAddress,
		UserAgent:     record.UserAgent,
		ReadOnly:      sdkaws.ToString(e.ReadOnly) == "true",
		Error:         record.ErrorCode,
		ErrorMessage:  record.ErrorMessage,
	}
	if issuer := record.UserIdentity.SessionContext.SessionIssuer.ARN; issuer != "" && event.Principal == "" {
		event.Principal = issuer
	}
	for _, r := range e.Resources {
		event.Resources = append(event.Resources, strings.TrimSpace(sdkaws.ToString(r.ResourceType)+" "+sdkaws.ToString(r.ResourceName)))
	}
	return event, nil
}

// matchesAudit applies the filters LookupEvents did not.
func matchesAudit(event api.AuditEvent, e cttypes.Event, req api.AuditEventsRequest) bool {
	if req.Event != "" && event.Name != req.Event {
		return false
	}
	if req.User != "" && event.User != req.User {
		return false
	}
	if req.Resource != "" && !hasResource(e.Resources, req.Resource) {
		return false
	}
	return req.ReadOnly || !event.ReadOnly
}

func hasResource(resources []cttypes.Resource, name string) bool {
	for _, r := range resources {
		if sdkaws.ToString(r.ResourceName) == name {
			return true
		}
	}
	return false
}

// Trails describes the trails that apply to the source's region, and the logging state of
// those the account owns.
func (c *Client) Trails(ctx context.Context, scope authz.AccountScope) ([]api.Trail, error) {
	if scope.Source() != c.source {
		return nil, c.outsideScope()
	}
	account, err := c.account(ctx)
	if err != nil {
		return nil, err
	}
	out, err := c.cloudTrail.DescribeTrails(ctx, &cloudtrail.DescribeTrailsInput{IncludeShadowTrails: sdkaws.Bool(true)})
	if err != nil {
		return nil, c.apiError("DescribeTrails", err)
	}
	trails := make([]api.Trail, 0, len(out.TrailList))
	for _, t := range out.TrailList {
		trail := api.Trail{
			Name:              sdkaws.ToString(t.Name),
			ARN:               sdkaws.ToString(t.TrailARN),
			HomeRegion:        sdkaws.ToString(t.HomeRegion),
			MultiRegion:       sdkaws.ToBool(t.IsMultiRegionTrail),
			Organization:      sdkaws.ToBool(t.IsOrganizationTrail),
			GlobalEvents:      sdkaws.ToBool(t.IncludeGlobalServiceEvents),
			LogFileValidation: sdkaws.ToBool(t.LogFileValidationEnabled),
			Bucket:            sdkaws.ToString(t.S3BucketName),
			LogGroup:          sdkaws.ToString(t.CloudWatchLogsLogGroupArn),
		}
		if arnAccount(trail.ARN) == account {
			status, err := c.cloudTrail.GetTrailStatus(ctx, &cloudtrail.GetTrailStatusInput{Name: sdkaws.String(trail.ARN)})
			if err != nil {
				return nil, c.apiError("GetTrailStatus", err)
			}
			trail.Logging, trail.LatestDelivery, trail.DeliveryError = status.IsLogging, status.LatestDeliveryTime, sdkaws.ToString(status.LatestDeliveryError)
		}
		trails = append(trails, trail)
	}
	return trails, nil
}

// arnAccount returns the account field of an ARN, or "" when it has none.
func arnAccount(arn string) string {
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) < 6 {
		return ""
	}
	if _, err := strconv.ParseUint(parts[4], 10, 64); err != nil {
		return ""
	}
	return parts[4]
}
