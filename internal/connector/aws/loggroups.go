package aws

import (
	"context"
	"slices"
	"time"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/authz"
)

// maxLogGroupIdentifiers is the most log groups one DescribeLogGroups call accepts.
const maxLogGroupIdentifiers = 50

// LogGroups describes bound log groups in the order of names: retention, size, encryption and
// protection. It never reads their events.
func (c *Client) LogGroups(ctx context.Context, scope authz.ResourceScope, names []string) ([]api.CloudWatchLogGroup, error) {
	for _, name := range names {
		if !scope.HasLogGroup(name) {
			return nil, c.outsideScope()
		}
	}
	found := map[string]api.CloudWatchLogGroup{}
	for start := 0; start < len(names); start += maxLogGroupIdentifiers {
		batch := names[start:min(start+maxLogGroupIdentifiers, len(names))]
		out, err := c.logs.DescribeLogGroups(ctx, &cloudwatchlogs.DescribeLogGroupsInput{
			LogGroupIdentifiers: batch,
			Limit:               sdkaws.Int32(maxLogGroupIdentifiers),
		})
		if err != nil {
			return nil, c.apiError("DescribeLogGroups", err)
		}
		for _, g := range out.LogGroups {
			// Only an exactly requested name counts; anything else AWS returns is dropped.
			name := sdkaws.ToString(g.LogGroupName)
			if !slices.Contains(names, name) {
				continue
			}
			group := api.CloudWatchLogGroup{
				Name:               name,
				StoredBytes:        sdkaws.ToInt64(g.StoredBytes),
				KMSKey:             sdkaws.ToString(g.KmsKeyId),
				Class:              string(g.LogGroupClass),
				DataProtection:     string(g.DataProtectionStatus),
				DeletionProtection: sdkaws.ToBool(g.DeletionProtectionEnabled),
			}
			if g.CreationTime != nil {
				created := time.UnixMilli(*g.CreationTime).UTC()
				group.Created = &created
			}
			if g.RetentionInDays != nil {
				days := int(*g.RetentionInDays)
				group.RetentionDays = &days
			}
			found[name] = group
		}
	}
	groups := make([]api.CloudWatchLogGroup, len(names))
	for i, name := range names {
		group, ok := found[name]
		if !ok {
			return nil, apierr.Upstream("source %s: log group %q not found", c.source.Name, name)
		}
		groups[i] = group
	}
	return groups, nil
}
