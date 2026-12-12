package aws

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	cttypes "github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"
	"github.com/aws/aws-sdk-go-v2/service/guardduty"
	gdtypes "github.com/aws/aws-sdk-go-v2/service/guardduty/types"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/config"
	"github.com/contember/sonda/internal/identities"
)

func auditScope(t *testing.T) (*config.Config, authz.AccountScope) {
	t.Helper()
	cfg, err := config.Parse([]byte(`
sources:
  aws: { type: aws, region: eu-central-1 }
projects:
  platform:
    services:
      account:
        environments:
          production:
            audit: { source: aws }
`), func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	identity := &authz.Identity{Name: "agent", Grants: []identities.Grant{
		{Project: "platform", Environment: "production", Capability: api.CapabilityAudit},
	}}
	scope, err := authz.New(cfg, nil).AuditScope(identity, "account", "production")
	if err != nil {
		t.Fatal(err)
	}
	return cfg, scope
}

type fakeAudit struct {
	findings     []gdtypes.Finding
	listInput    *guardduty.ListFindingsInput
	pages        [][]cttypes.Event
	lookupInputs []cloudtrail.LookupEventsInput
	trails       []cttypes.Trail
	statusCalls  []string
}

func (f *fakeAudit) ListDetectors(context.Context, *guardduty.ListDetectorsInput, ...func(*guardduty.Options)) (*guardduty.ListDetectorsOutput, error) {
	return &guardduty.ListDetectorsOutput{DetectorIds: []string{"det-1"}}, nil
}

func (f *fakeAudit) ListFindings(_ context.Context, in *guardduty.ListFindingsInput, _ ...func(*guardduty.Options)) (*guardduty.ListFindingsOutput, error) {
	f.listInput = in
	out := &guardduty.ListFindingsOutput{}
	for _, finding := range f.findings {
		out.FindingIds = append(out.FindingIds, sdkaws.ToString(finding.Id))
	}
	return out, nil
}

func (f *fakeAudit) GetFindings(_ context.Context, in *guardduty.GetFindingsInput, _ ...func(*guardduty.Options)) (*guardduty.GetFindingsOutput, error) {
	out := &guardduty.GetFindingsOutput{}
	for _, finding := range f.findings {
		if slices.Contains(in.FindingIds, sdkaws.ToString(finding.Id)) {
			out.Findings = append(out.Findings, finding)
		}
	}
	return out, nil
}

func (f *fakeAudit) LookupEvents(_ context.Context, in *cloudtrail.LookupEventsInput, _ ...func(*cloudtrail.Options)) (*cloudtrail.LookupEventsOutput, error) {
	f.lookupInputs = append(f.lookupInputs, *in)
	page := len(f.lookupInputs) - 1
	out := &cloudtrail.LookupEventsOutput{}
	if page < len(f.pages) {
		out.Events = f.pages[page]
	}
	if page+1 < len(f.pages) {
		out.NextToken = sdkaws.String("next")
	}
	return out, nil
}

func (f *fakeAudit) DescribeTrails(context.Context, *cloudtrail.DescribeTrailsInput, ...func(*cloudtrail.Options)) (*cloudtrail.DescribeTrailsOutput, error) {
	return &cloudtrail.DescribeTrailsOutput{TrailList: f.trails}, nil
}

func (f *fakeAudit) GetTrailStatus(_ context.Context, in *cloudtrail.GetTrailStatusInput, _ ...func(*cloudtrail.Options)) (*cloudtrail.GetTrailStatusOutput, error) {
	f.statusCalls = append(f.statusCalls, sdkaws.ToString(in.Name))
	return &cloudtrail.GetTrailStatusOutput{IsLogging: sdkaws.Bool(true)}, nil
}

func auditClient(cfg *config.Config, fake *fakeAudit) *Client {
	c := newClient(cfg.Sources["aws"], nil, nil, &fakeIdentity{})
	c.guardDuty, c.cloudTrail = fake, fake
	return c
}

func finding(id, accountID string) gdtypes.Finding {
	return gdtypes.Finding{Id: sdkaws.String(id), AccountId: sdkaws.String(accountID), Region: sdkaws.String("eu-central-1"), Type: sdkaws.String("Recon:IAMUser/MaliciousIPCaller")}
}

func TestFindingsLimitedToTheAccount(t *testing.T) {
	cfg, scope := auditScope(t)
	from, to := time.Unix(1_700_000_000, 0), time.Unix(1_700_086_400, 0)
	fake := &fakeAudit{findings: []gdtypes.Finding{finding("f1", account), finding("f2", account)}}
	detector, findings, truncated, err := auditClient(cfg, fake).Findings(context.Background(), scope, from, to, 4, 1)
	if err != nil || detector != "det-1" || len(findings) != 1 || !truncated {
		t.Fatalf("detector = %q, findings = %d, truncated = %t, err = %v", detector, len(findings), truncated, err)
	}
	criteria := fake.listInput.FindingCriteria.Criterion
	if !slices.Equal(criteria["accountId"].Equals, []string{account}) || !slices.Equal(criteria["service.archived"].Equals, []string{"false"}) ||
		sdkaws.ToInt64(criteria["severity"].GreaterThanOrEqual) != 4 || sdkaws.ToInt64(criteria["updatedAt"].GreaterThanOrEqual) != from.UnixMilli() {
		t.Errorf("criteria = %+v", criteria)
	}
	fake.findings = append(fake.findings, finding("f3", "210987654321"))
	_, _, _, err = auditClient(cfg, fake).Findings(context.Background(), scope, from, to, 0, 50)
	wantCode(t, "finding of a member account", err, api.CodeInternal)
}

func trailEvent(name, user string, readOnly bool, recipient string) cttypes.Event {
	record, _ := json.Marshal(map[string]any{
		"userIdentity":       map[string]string{"type": "AssumedRole", "arn": "arn:aws:sts::" + account + ":assumed-role/deploy/" + user},
		"sourceIPAddress":    "203.0.113.9",
		"recipientAccountId": recipient,
		"requestParameters":  map[string]string{"secretString": "hunter2"},
	})
	ro := "false"
	if readOnly {
		ro = "true"
	}
	return cttypes.Event{
		EventName: sdkaws.String(name), EventSource: sdkaws.String("iam.amazonaws.com"), Username: sdkaws.String(user), ReadOnly: sdkaws.String(ro),
		EventTime: sdkaws.Time(time.Unix(1_700_000_100, 0)), CloudTrailEvent: sdkaws.String(string(record)),
		Resources: []cttypes.Resource{{ResourceType: sdkaws.String("AWS::IAM::User"), ResourceName: sdkaws.String("deploy-bot")}},
	}
}

func TestAuditEventsFilters(t *testing.T) {
	cfg, scope := auditScope(t)
	from, to := time.Unix(1_700_000_000, 0), time.Unix(1_700_086_400, 0)
	fake := &fakeAudit{pages: [][]cttypes.Event{
		{trailEvent("CreateAccessKey", "alice", false, account), trailEvent("ListUsers", "alice", true, account)},
		{trailEvent("CreateAccessKey", "bob", false, account)},
	}}
	events, truncated, err := auditClient(cfg, fake).AuditEvents(context.Background(), scope, api.AuditEventsRequest{User: "alice"}, from, to)
	if err != nil || truncated {
		t.Fatalf("truncated = %t, err = %v", truncated, err)
	}
	if len(events) != 1 || events[0].Name != "CreateAccessKey" || events[0].SourceIP != "203.0.113.9" || events[0].PrincipalType != "AssumedRole" || events[0].Resources[0] != "AWS::IAM::User deploy-bot" {
		t.Errorf("events = %+v", events)
	}
	if attrs := fake.lookupInputs[0].LookupAttributes; len(attrs) != 1 || attrs[0].AttributeKey != cttypes.LookupAttributeKeyUsername {
		t.Errorf("attributes = %+v", attrs)
	}
	data, err := json.Marshal(events)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "hunter2") {
		t.Errorf("events leak request parameters: %s", data)
	}

	fake = &fakeAudit{pages: [][]cttypes.Event{{trailEvent("ListUsers", "alice", true, account), trailEvent("DeleteUser", "alice", false, account)}}}
	events, _, err = auditClient(cfg, fake).AuditEvents(context.Background(), scope, api.AuditEventsRequest{}, from, to)
	if err != nil || len(events) != 1 || events[0].Name != "DeleteUser" {
		t.Errorf("default excludes read-only: events = %+v, err = %v", events, err)
	}
	if attrs := fake.lookupInputs[0].LookupAttributes; len(attrs) != 1 || attrs[0].AttributeKey != cttypes.LookupAttributeKeyReadOnly || sdkaws.ToString(attrs[0].AttributeValue) != "false" {
		t.Errorf("attributes = %+v", attrs)
	}

	unverifiable := trailEvent("DeleteUser", "alice", false, account)
	unverifiable.CloudTrailEvent = nil
	for name, event := range map[string]cttypes.Event{
		"event of another account": trailEvent("DeleteUser", "alice", false, "210987654321"),
		"event naming no account":  trailEvent("DeleteUser", "alice", false, ""),
		"event without a record":   unverifiable,
		"event with a null record": {EventName: sdkaws.String("DeleteUser"), CloudTrailEvent: sdkaws.String("null")},
	} {
		fake = &fakeAudit{pages: [][]cttypes.Event{{event}}}
		_, _, err = auditClient(cfg, fake).AuditEvents(context.Background(), scope, api.AuditEventsRequest{}, from, to)
		wantCode(t, name, err, api.CodeInternal)
	}
}

func TestTrailStatusOfOwnTrailsOnly(t *testing.T) {
	cfg, scope := auditScope(t)
	own := "arn:aws:cloudtrail:eu-central-1:" + account + ":trail/main"
	fake := &fakeAudit{trails: []cttypes.Trail{
		{Name: sdkaws.String("main"), TrailARN: sdkaws.String(own), IsMultiRegionTrail: sdkaws.Bool(true)},
		{Name: sdkaws.String("org"), TrailARN: sdkaws.String("arn:aws:cloudtrail:us-east-1:210987654321:trail/org"), IsOrganizationTrail: sdkaws.Bool(true)},
	}}
	trails, err := auditClient(cfg, fake).Trails(context.Background(), scope)
	if err != nil || len(trails) != 2 {
		t.Fatalf("trails = %+v, err = %v", trails, err)
	}
	if !slices.Equal(fake.statusCalls, []string{own}) || trails[0].Logging == nil || !*trails[0].Logging || trails[1].Logging != nil {
		t.Errorf("status calls = %v, trails = %+v", fake.statusCalls, trails)
	}
}
