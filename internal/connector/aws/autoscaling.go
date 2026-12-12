package aws

import (
	"context"
	"slices"
	"time"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/autoscaling"
	astypes "github.com/aws/aws-sdk-go-v2/service/autoscaling/types"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/authz"
)

// autoScalingAPI is the part of the EC2 Auto Scaling client the connector uses: describe calls only.
type autoScalingAPI interface {
	DescribeAutoScalingGroups(ctx context.Context, in *autoscaling.DescribeAutoScalingGroupsInput, opts ...func(*autoscaling.Options)) (*autoscaling.DescribeAutoScalingGroupsOutput, error)
	DescribeScalingActivities(ctx context.Context, in *autoscaling.DescribeScalingActivitiesInput, opts ...func(*autoscaling.Options)) (*autoscaling.DescribeScalingActivitiesOutput, error)
}

const (
	// maxScalingActivities stops the activities of one group kept in the range.
	maxScalingActivities = 50
	// scalingActivityPage is the most activities one call returns.
	scalingActivityPage = 100
	// maxScalingActivityPages stops paging back through newer activities toward an old range.
	maxScalingActivityPages = 10
)

// AutoScalingGroup describes a bound Auto Scaling group and its scaling activities that started
// between from and to, newest first. It reports whether the activities were cut.
func (c *Client) AutoScalingGroup(ctx context.Context, scope authz.ResourceScope, name string, from, to time.Time) (api.AutoScalingGroup, bool, error) {
	if !scope.HasAutoScalingGroup(name) {
		return api.AutoScalingGroup{}, false, c.outsideScope()
	}
	out, err := c.autoscaling.DescribeAutoScalingGroups(ctx, &autoscaling.DescribeAutoScalingGroupsInput{AutoScalingGroupNames: []string{name}})
	if err != nil {
		return api.AutoScalingGroup{}, false, c.apiError("DescribeAutoScalingGroups", err)
	}
	if len(out.AutoScalingGroups) == 0 {
		return api.AutoScalingGroup{}, false, apierr.Upstream("source %s: Auto Scaling group %s not found", c.source.Name, name)
	}
	if len(out.AutoScalingGroups) != 1 || sdkaws.ToString(out.AutoScalingGroups[0].AutoScalingGroupName) != name {
		return api.AutoScalingGroup{}, false, c.outsideScope()
	}
	g := out.AutoScalingGroups[0]
	group := api.AutoScalingGroup{
		Name:              name,
		Min:               int(sdkaws.ToInt32(g.MinSize)),
		Max:               int(sdkaws.ToInt32(g.MaxSize)),
		Desired:           int(sdkaws.ToInt32(g.DesiredCapacity)),
		Instances:         len(g.Instances),
		Status:            sdkaws.ToString(g.Status),
		CapacityRebalance: sdkaws.ToBool(g.CapacityRebalance),
		Activities:        []api.ScalingActivity{},
	}
	for _, i := range g.Instances {
		if i.LifecycleState == astypes.LifecycleStateInService {
			group.InService++
		}
	}
	for _, p := range g.SuspendedProcesses {
		group.SuspendedProcesses = append(group.SuspendedProcesses, sdkaws.ToString(p.ProcessName))
	}
	slices.Sort(group.SuspendedProcesses)
	group.LaunchTemplate = launchTemplate(g.LaunchTemplate)
	if p := g.MixedInstancesPolicy; p != nil {
		if p.LaunchTemplate != nil {
			group.LaunchTemplate = launchTemplate(p.LaunchTemplate.LaunchTemplateSpecification)
			for _, o := range p.LaunchTemplate.Overrides {
				if t := sdkaws.ToString(o.InstanceType); t != "" {
					group.InstanceTypes = append(group.InstanceTypes, t)
				}
			}
		}
		if d := p.InstancesDistribution; d != nil {
			if d.OnDemandBaseCapacity != nil {
				base := int(*d.OnDemandBaseCapacity)
				group.OnDemandBase = &base
			}
			if d.OnDemandPercentageAboveBaseCapacity != nil {
				percent := int(*d.OnDemandPercentageAboveBaseCapacity)
				group.OnDemandPercent = &percent
			}
			group.SpotStrategy = sdkaws.ToString(d.SpotAllocationStrategy)
		}
	}
	truncated, err := c.scalingActivities(ctx, name, from, to, &group)
	if err != nil {
		return api.AutoScalingGroup{}, false, err
	}
	return group, truncated, nil
}

func launchTemplate(t *astypes.LaunchTemplateSpecification) string {
	if t == nil {
		return ""
	}
	name := sdkaws.ToString(t.LaunchTemplateName)
	if name == "" {
		name = sdkaws.ToString(t.LaunchTemplateId)
	}
	if v := sdkaws.ToString(t.Version); v != "" {
		name += ":" + v
	}
	return name
}

// scalingActivities reads the activities newest first, as Auto Scaling returns them, until one
// starts before from.
func (c *Client) scalingActivities(ctx context.Context, name string, from, to time.Time, group *api.AutoScalingGroup) (bool, error) {
	var next *string
	for page := 0; ; page++ {
		if page == maxScalingActivityPages {
			return true, nil
		}
		out, err := c.autoscaling.DescribeScalingActivities(ctx, &autoscaling.DescribeScalingActivitiesInput{
			AutoScalingGroupName: sdkaws.String(name),
			MaxRecords:           sdkaws.Int32(scalingActivityPage),
			NextToken:            next,
		})
		if err != nil {
			return false, c.apiError("DescribeScalingActivities", err)
		}
		for _, a := range out.Activities {
			if sdkaws.ToString(a.AutoScalingGroupName) != name {
				return false, c.outsideScope()
			}
			start := sdkaws.ToTime(a.StartTime)
			if start.After(to) {
				continue
			}
			if start.Before(from) {
				return false, nil
			}
			if len(group.Activities) == maxScalingActivities {
				return true, nil
			}
			group.Activities = append(group.Activities, api.ScalingActivity{
				Start:       a.StartTime,
				End:         a.EndTime,
				Status:      string(a.StatusCode),
				Description: sdkaws.ToString(a.Description),
				Cause:       sdkaws.ToString(a.Cause),
				Message:     sdkaws.ToString(a.StatusMessage),
			})
		}
		if out.NextToken == nil {
			return false, nil
		}
		next = out.NextToken
	}
}
