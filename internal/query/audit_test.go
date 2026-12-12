package query

import (
	"strings"
	"testing"
	"time"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	gdtypes "github.com/aws/aws-sdk-go-v2/service/guardduty/types"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/shape"
)

func TestGroupFindingsBySeverity(t *testing.T) {
	redactor, err := shape.NewRedactor(nil)
	if err != nil {
		t.Fatal(err)
	}
	finding := func(id, kind string, severity float64, count int32) gdtypes.Finding {
		return gdtypes.Finding{Id: sdkaws.String(id), Type: sdkaws.String(kind), Severity: sdkaws.Float64(severity), Description: sdkaws.String("seen with password=hunter2"),
			Service:  &gdtypes.Service{Count: sdkaws.Int32(count)},
			Resource: &gdtypes.Resource{ResourceType: sdkaws.String("AccessKey"), AccessKeyDetails: &gdtypes.AccessKeyDetails{UserName: sdkaws.String("deploy-bot")}}}
	}
	got := groupFindings("det", []gdtypes.Finding{
		finding("a", "Recon:IAMUser/MaliciousIPCaller", 5, 3),
		finding("b", "UnauthorizedAccess:IAMUser/TorIPCaller", 8, 1),
		finding("c", "Recon:IAMUser/MaliciousIPCaller", 2, 4),
	}, redactor)
	if len(got.Groups) != 2 || got.Groups[0].Type != "UnauthorizedAccess:IAMUser/TorIPCaller" {
		t.Fatalf("groups = %+v", got.Groups)
	}
	recon := got.Groups[1]
	if recon.MaxSeverity != 5 || recon.Occurrences != 7 || recon.Findings[0].ID != "a" || recon.Findings[0].Resource != "AccessKey deploy-bot" {
		t.Errorf("recon group = %+v", recon)
	}
	if strings.Contains(recon.Findings[0].Description, "hunter2") {
		t.Errorf("description not redacted: %q", recon.Findings[0].Description)
	}
}

func TestShapeAuditEventsSummaryAndLimit(t *testing.T) {
	redactor, err := shape.NewRedactor(nil)
	if err != nil {
		t.Fatal(err)
	}
	at := func(minute int) time.Time { return time.Date(2026, 12, 1, 12, minute, 0, 0, time.UTC) }
	events := []api.AuditEvent{
		{Time: at(1), Source: "iam.amazonaws.com", Name: "CreateAccessKey"},
		{Time: at(3), Source: "iam.amazonaws.com", Name: "CreateAccessKey", Error: "AccessDenied", ErrorMessage: "token=abc123secret denied"},
		{Time: at(2), Source: "ec2.amazonaws.com", Name: "RunInstances"},
	}
	got := shapeAuditEvents(events, 2, redactor)
	if len(got.Events) != 2 || !got.Events[0].Time.Equal(at(3)) || !got.Events[1].Time.Equal(at(2)) {
		t.Errorf("events = %+v", got.Events)
	}
	if len(got.Summary) != 2 || got.Summary[0] != (api.AuditEventCount{Source: "iam.amazonaws.com", Name: "CreateAccessKey", Count: 2, Errors: 1}) {
		t.Errorf("summary = %+v", got.Summary)
	}
	if strings.Contains(got.Events[0].ErrorMessage, "abc123secret") {
		t.Errorf("error message not redacted: %q", got.Events[0].ErrorMessage)
	}
}

func TestAuditLimit(t *testing.T) {
	for limit, ok := range map[int]bool{0: true, 1: true, 200: true, 201: false, -1: false} {
		if _, err := auditLimit(limit); (err == nil) != ok {
			t.Errorf("limit %d: err = %v", limit, err)
		}
	}
}
