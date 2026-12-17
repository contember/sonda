package aws

import (
	"context"
	"slices"
	"testing"
	"time"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs/types"
	"github.com/aws/smithy-go"

	"github.com/contember/sonda/api"
)

const (
	eksLogGroup    = "/aws/eks/prod/cluster"
	lambdaLogGroup = "/aws/lambda/shop-resize"
)

func logGroupsClient(t *testing.T, logs *fakeLogs) (*Client, func() []string) {
	t.Helper()
	cfg, _ := configurationScope(t)
	return newClient(cfg.Sources["aws"], logs, nil, &fakeIdentity{}), func() []string {
		var requested []string
		for _, in := range logs.described {
			requested = append(requested, in.LogGroupIdentifiers...)
		}
		return requested
	}
}

func TestLogGroupsExactNames(t *testing.T) {
	_, scope := configurationScope(t)
	created := time.Date(2025, 3, 1, 12, 0, 0, 0, time.UTC)
	fake := &fakeLogs{groups: []types.LogGroup{
		// A prefix match that AWS would never return for an identifier; it must not count.
		{LogGroupName: sdkaws.String(eksLogGroup + "-old"), RetentionInDays: sdkaws.Int32(1)},
		{LogGroupName: sdkaws.String(lambdaLogGroup), StoredBytes: sdkaws.Int64(42)},
		{
			LogGroupName:              sdkaws.String(eksLogGroup),
			CreationTime:              sdkaws.Int64(created.UnixMilli()),
			RetentionInDays:           sdkaws.Int32(90),
			StoredBytes:               sdkaws.Int64(1 << 30),
			KmsKeyId:                  sdkaws.String("arn:aws:kms:eu-central-1:123456789012:key/0f6a2b1c-3d4e-4f50-8a6b-7c8d9e0f1a2b"),
			LogGroupClass:             types.LogGroupClassStandard,
			DataProtectionStatus:      types.DataProtectionStatusActivated,
			DeletionProtectionEnabled: sdkaws.Bool(true),
		},
	}}
	c, requested := logGroupsClient(t, fake)
	groups, err := c.LogGroups(context.Background(), scope, []string{eksLogGroup, lambdaLogGroup})
	if err != nil {
		t.Fatal(err)
	}
	if got := requested(); !slices.Equal(got, []string{eksLogGroup, lambdaLogGroup}) || len(fake.described) != 1 || *fake.described[0].Limit != 50 {
		t.Errorf("requested = %v in %d calls", got, len(fake.described))
	}
	if len(groups) != 2 || groups[0].Name != eksLogGroup || groups[1].Name != lambdaLogGroup {
		t.Fatalf("groups = %+v", groups)
	}
	eks := groups[0]
	if eks.RetentionDays == nil || *eks.RetentionDays != 90 || eks.StoredBytes != 1<<30 || eks.Created == nil || !eks.Created.Equal(created) ||
		eks.Class != "STANDARD" || eks.DataProtection != "ACTIVATED" || !eks.DeletionProtection || eks.KMSKey == "" {
		t.Errorf("eks group = %+v", eks)
	}
	if lambda := groups[1]; lambda.RetentionDays != nil || lambda.StoredBytes != 42 || lambda.DeletionProtection {
		t.Errorf("a group without retention must report none (never expire): %+v", lambda)
	}
}

func TestLogGroupsFailures(t *testing.T) {
	_, scope := configurationScope(t)
	c, requested := logGroupsClient(t, &fakeLogs{})
	_, err := c.LogGroups(context.Background(), scope, []string{eksLogGroup, "/aws/eks/other/cluster"})
	wantCode(t, "unbound log group", err, api.CodeInternal)
	if got := requested(); len(got) != 0 {
		t.Errorf("an unbound log group reached AWS: %v", got)
	}

	c, _ = logGroupsClient(t, &fakeLogs{groups: []types.LogGroup{{LogGroupName: sdkaws.String(lambdaLogGroup)}}})
	_, err = c.LogGroups(context.Background(), scope, []string{eksLogGroup, lambdaLogGroup})
	wantCode(t, "missing log group", err, api.CodeUpstreamError)

	c, _ = logGroupsClient(t, &fakeLogs{describeErr: &smithy.GenericAPIError{Code: "AccessDeniedException", Message: "not authorized"}})
	_, err = c.LogGroups(context.Background(), scope, []string{eksLogGroup})
	wantCode(t, "denied", err, api.CodeUpstreamError)
}
