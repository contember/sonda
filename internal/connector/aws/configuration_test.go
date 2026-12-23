package aws

import (
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/autoscaling"
	astypes "github.com/aws/aws-sdk-go-v2/service/autoscaling/types"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch"
	cwtypes "github.com/aws/aws-sdk-go-v2/service/cloudwatch/types"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/ecr"
	ecrtypes "github.com/aws/aws-sdk-go-v2/service/ecr/types"
	ekstypes "github.com/aws/aws-sdk-go-v2/service/eks/types"
	elb "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	elbtypes "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"
	rdstypes "github.com/aws/aws-sdk-go-v2/service/rds/types"
	"github.com/aws/aws-sdk-go-v2/service/route53resolver"
	r53rtypes "github.com/aws/aws-sdk-go-v2/service/route53resolver/types"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	smtypes "github.com/aws/aws-sdk-go-v2/service/secretsmanager/types"
	"github.com/aws/smithy-go"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/config"
	"github.com/contember/sonda/internal/identities"
)

const (
	lbARN       = "arn:aws:elasticloadbalancing:eu-central-1:123456789012:loadbalancer/app/shop/50dc6c495c0c9188"
	listenerARN = "arn:aws:elasticloadbalancing:eu-central-1:123456789012:listener/app/shop/50dc6c495c0c9188/f2f7dc8efc522ab2"
	testVPC     = "vpc-0123456789abcdef0"
	testSG      = "sg-0123456789abcdef0"
)

func configurationScope(t *testing.T) (*config.Config, authz.ResourceScope) {
	t.Helper()
	cfg, err := config.Parse([]byte(`
sources:
  aws: { type: aws, region: eu-central-1 }
projects:
  shop:
    services:
      db:
        environments:
          production:
            resources:
              source: aws
              load_balancers: [`+lbARN+`]
              rds_cluster_parameter_groups: [shop-db-params]
              rds_parameter_groups: [shop-instance-params]
              eks_access_entries: [shop-prod]
              secrets: [shop/db]
              security_groups: [`+testSG+`]
              vpcs: [`+testVPC+`]
              ecr_repositories: [shop/api]
              alarms: [shop-lag]
              autoscaling_groups: [shop-runners]
              log_groups: [/aws/eks/prod/cluster, /aws/lambda/shop-resize]
              s3_buckets: [shop-logs, shop-assets]
              backup_vaults: [shop-daily, shop-weekly]
`), func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	identity := &authz.Identity{Name: "agent", Grants: []identities.Grant{
		{Project: "shop", Environment: "production", Capability: api.CapabilityResources},
	}}
	scope, err := authz.New(cfg, nil).ResourceScope(identity, "db", "production")
	if err != nil {
		t.Fatal(err)
	}
	return cfg, scope
}

// fakeConfiguration answers the ELB, Secrets Manager, EC2, Resolver, ECR, CloudWatch alarm and
// Auto Scaling calls with fixed outputs.
type fakeConfiguration struct {
	loadBalancers  []elbtypes.LoadBalancer
	listeners      []elbtypes.Listener
	certificates   []elbtypes.Certificate
	policies       []elbtypes.SslPolicy
	secret         *secretsmanager.DescribeSecretOutput
	secretErr      error
	groups         []ec2types.SecurityGroup
	groupErr       error
	vpcs           []ec2types.Vpc
	natGateways    []ec2types.NatGateway
	endpoints      []ec2types.VpcEndpoint
	firewall       *r53rtypes.FirewallConfig
	ruleGroups     []r53rtypes.FirewallRuleGroupAssociation
	logLinks       []r53rtypes.ResolverQueryLogConfigAssociation
	logConfigs     map[string]*r53rtypes.ResolverQueryLogConfig
	repositories   []ecrtypes.Repository
	metricAlarms   []cwtypes.MetricAlarm
	history        []cwtypes.AlarmHistoryItem
	historyInput   *cloudwatch.DescribeAlarmHistoryInput
	scalingGroups  []astypes.AutoScalingGroup
	activityPages  [][]astypes.Activity
	activityCalls  int
	describedNames []string
}

func (f *fakeConfiguration) DescribeLoadBalancers(_ context.Context, in *elb.DescribeLoadBalancersInput, _ ...func(*elb.Options)) (*elb.DescribeLoadBalancersOutput, error) {
	f.describedNames = append(f.describedNames, in.LoadBalancerArns...)
	return &elb.DescribeLoadBalancersOutput{LoadBalancers: f.loadBalancers}, nil
}

func (f *fakeConfiguration) DescribeListeners(context.Context, *elb.DescribeListenersInput, ...func(*elb.Options)) (*elb.DescribeListenersOutput, error) {
	return &elb.DescribeListenersOutput{Listeners: f.listeners}, nil
}

func (f *fakeConfiguration) DescribeListenerCertificates(context.Context, *elb.DescribeListenerCertificatesInput, ...func(*elb.Options)) (*elb.DescribeListenerCertificatesOutput, error) {
	return &elb.DescribeListenerCertificatesOutput{Certificates: f.certificates}, nil
}

func (f *fakeConfiguration) DescribeSSLPolicies(context.Context, *elb.DescribeSSLPoliciesInput, ...func(*elb.Options)) (*elb.DescribeSSLPoliciesOutput, error) {
	return &elb.DescribeSSLPoliciesOutput{SslPolicies: f.policies}, nil
}

func (f *fakeConfiguration) DescribeSecret(context.Context, *secretsmanager.DescribeSecretInput, ...func(*secretsmanager.Options)) (*secretsmanager.DescribeSecretOutput, error) {
	return f.secret, f.secretErr
}

func (f *fakeConfiguration) DescribeSecurityGroups(context.Context, *ec2.DescribeSecurityGroupsInput, ...func(*ec2.Options)) (*ec2.DescribeSecurityGroupsOutput, error) {
	return &ec2.DescribeSecurityGroupsOutput{SecurityGroups: f.groups}, f.groupErr
}

func (f *fakeConfiguration) DescribeVpcs(context.Context, *ec2.DescribeVpcsInput, ...func(*ec2.Options)) (*ec2.DescribeVpcsOutput, error) {
	return &ec2.DescribeVpcsOutput{Vpcs: f.vpcs}, nil
}

func (f *fakeConfiguration) DescribeNatGateways(context.Context, *ec2.DescribeNatGatewaysInput, ...func(*ec2.Options)) (*ec2.DescribeNatGatewaysOutput, error) {
	return &ec2.DescribeNatGatewaysOutput{NatGateways: f.natGateways}, nil
}

func (f *fakeConfiguration) DescribeVpcEndpoints(context.Context, *ec2.DescribeVpcEndpointsInput, ...func(*ec2.Options)) (*ec2.DescribeVpcEndpointsOutput, error) {
	return &ec2.DescribeVpcEndpointsOutput{VpcEndpoints: f.endpoints}, nil
}

func (f *fakeConfiguration) ListFirewallRuleGroupAssociations(context.Context, *route53resolver.ListFirewallRuleGroupAssociationsInput, ...func(*route53resolver.Options)) (*route53resolver.ListFirewallRuleGroupAssociationsOutput, error) {
	return &route53resolver.ListFirewallRuleGroupAssociationsOutput{FirewallRuleGroupAssociations: f.ruleGroups}, nil
}

func (f *fakeConfiguration) GetFirewallConfig(context.Context, *route53resolver.GetFirewallConfigInput, ...func(*route53resolver.Options)) (*route53resolver.GetFirewallConfigOutput, error) {
	return &route53resolver.GetFirewallConfigOutput{FirewallConfig: f.firewall}, nil
}

func (f *fakeConfiguration) ListResolverQueryLogConfigAssociations(context.Context, *route53resolver.ListResolverQueryLogConfigAssociationsInput, ...func(*route53resolver.Options)) (*route53resolver.ListResolverQueryLogConfigAssociationsOutput, error) {
	return &route53resolver.ListResolverQueryLogConfigAssociationsOutput{ResolverQueryLogConfigAssociations: f.logLinks}, nil
}

func (f *fakeConfiguration) GetResolverQueryLogConfig(_ context.Context, in *route53resolver.GetResolverQueryLogConfigInput, _ ...func(*route53resolver.Options)) (*route53resolver.GetResolverQueryLogConfigOutput, error) {
	return &route53resolver.GetResolverQueryLogConfigOutput{ResolverQueryLogConfig: f.logConfigs[sdkaws.ToString(in.ResolverQueryLogConfigId)]}, nil
}

func (f *fakeConfiguration) DescribeRepositories(context.Context, *ecr.DescribeRepositoriesInput, ...func(*ecr.Options)) (*ecr.DescribeRepositoriesOutput, error) {
	return &ecr.DescribeRepositoriesOutput{Repositories: f.repositories}, nil
}

func (f *fakeConfiguration) DescribeAlarms(context.Context, *cloudwatch.DescribeAlarmsInput, ...func(*cloudwatch.Options)) (*cloudwatch.DescribeAlarmsOutput, error) {
	return &cloudwatch.DescribeAlarmsOutput{MetricAlarms: f.metricAlarms}, nil
}

func (f *fakeConfiguration) DescribeAlarmHistory(_ context.Context, in *cloudwatch.DescribeAlarmHistoryInput, _ ...func(*cloudwatch.Options)) (*cloudwatch.DescribeAlarmHistoryOutput, error) {
	f.historyInput = in
	return &cloudwatch.DescribeAlarmHistoryOutput{AlarmHistoryItems: f.history}, nil
}

func (f *fakeConfiguration) DescribeAutoScalingGroups(context.Context, *autoscaling.DescribeAutoScalingGroupsInput, ...func(*autoscaling.Options)) (*autoscaling.DescribeAutoScalingGroupsOutput, error) {
	return &autoscaling.DescribeAutoScalingGroupsOutput{AutoScalingGroups: f.scalingGroups}, nil
}

func (f *fakeConfiguration) DescribeScalingActivities(context.Context, *autoscaling.DescribeScalingActivitiesInput, ...func(*autoscaling.Options)) (*autoscaling.DescribeScalingActivitiesOutput, error) {
	out := &autoscaling.DescribeScalingActivitiesOutput{}
	if f.activityCalls < len(f.activityPages) {
		out.Activities = f.activityPages[f.activityCalls]
	}
	f.activityCalls++
	if f.activityCalls < len(f.activityPages) {
		out.NextToken = sdkaws.String("next")
	}
	return out, nil
}

func configurationClient(cfg *config.Config, fake *fakeConfiguration, resources *fakeResources) *Client {
	c := newClient(cfg.Sources["aws"], nil, nil, &fakeIdentity{})
	c.elb, c.secrets, c.ec2, c.resolver, c.repositories, c.alarms, c.autoscaling = fake, fake, fake, fake, fake, fake, fake
	if resources != nil {
		c.rds, c.eks = resources, resources
	}
	return c
}

func TestLoadBalancerListenersAndPolicies(t *testing.T) {
	cfg, scope := configurationScope(t)
	fake := &fakeConfiguration{
		loadBalancers: []elbtypes.LoadBalancer{{LoadBalancerArn: sdkaws.String(lbARN), LoadBalancerName: sdkaws.String("shop"), Type: elbtypes.LoadBalancerTypeEnumApplication, State: &elbtypes.LoadBalancerState{Code: elbtypes.LoadBalancerStateEnumActive}}},
		listeners: []elbtypes.Listener{
			{LoadBalancerArn: sdkaws.String(lbARN), ListenerArn: sdkaws.String(listenerARN), Port: sdkaws.Int32(443), Protocol: elbtypes.ProtocolEnumHttps, SslPolicy: sdkaws.String("ELBSecurityPolicy-TLS13-1-2-2021-06"),
				DefaultActions: []elbtypes.Action{{Type: elbtypes.ActionTypeEnumForward, TargetGroupArn: sdkaws.String("arn:aws:elasticloadbalancing:eu-central-1:123456789012:targetgroup/shop-web/0123456789abcdef")}}},
			{LoadBalancerArn: sdkaws.String(lbARN), Port: sdkaws.Int32(80), Protocol: elbtypes.ProtocolEnumHttp,
				DefaultActions: []elbtypes.Action{{Type: elbtypes.ActionTypeEnumRedirect, RedirectConfig: &elbtypes.RedirectActionConfig{Protocol: sdkaws.String("HTTPS"), Port: sdkaws.String("443"), StatusCode: elbtypes.RedirectActionStatusCodeEnumHttp301}}}},
		},
		certificates: []elbtypes.Certificate{{CertificateArn: sdkaws.String("arn:b")}, {CertificateArn: sdkaws.String("arn:a"), IsDefault: sdkaws.Bool(true)}},
		policies: []elbtypes.SslPolicy{{Name: sdkaws.String("ELBSecurityPolicy-TLS13-1-2-2021-06"), SslProtocols: []string{"TLSv1.2", "TLSv1.3"},
			Ciphers: []elbtypes.Cipher{{Name: sdkaws.String("ECDHE-RSA-AES256"), Priority: sdkaws.Int32(2)}, {Name: sdkaws.String("TLS_AES_128_GCM_SHA256"), Priority: sdkaws.Int32(1)}}}},
	}
	lb, truncated, err := configurationClient(cfg, fake, nil).LoadBalancer(context.Background(), scope, lbARN)
	if err != nil || truncated {
		t.Fatalf("truncated = %t, err = %v", truncated, err)
	}
	if len(lb.Listeners) != 2 || lb.Listeners[0].Port != 80 || lb.Listeners[0].DefaultActions[0] != "redirect HTTPS:443 HTTP_301" {
		t.Errorf("listeners = %+v", lb.Listeners)
	}
	https := lb.Listeners[1]
	if https.DefaultActions[0] != "forward shop-web" || len(https.Certificates) != 2 || !https.Certificates[0].Default || https.Certificates[0].ARN != "arn:a" {
		t.Errorf("https listener = %+v", https)
	}
	if len(lb.SSLPolicies) != 1 || !slices.Equal(lb.SSLPolicies[0].Ciphers, []string{"TLS_AES_128_GCM_SHA256", "ECDHE-RSA-AES256"}) {
		t.Errorf("policies = %+v", lb.SSLPolicies)
	}
}

func TestLoadBalancerScope(t *testing.T) {
	cfg, scope := configurationScope(t)
	other := strings.Replace(lbARN, "/shop/", "/other/", 1)
	fake := &fakeConfiguration{loadBalancers: []elbtypes.LoadBalancer{{LoadBalancerArn: sdkaws.String(other)}}}
	_, _, err := configurationClient(cfg, fake, nil).LoadBalancer(context.Background(), scope, other)
	wantCode(t, "unbound load balancer", err, api.CodeInternal)
	if len(fake.describedNames) != 0 {
		t.Errorf("unbound load balancer was described: %v", fake.describedNames)
	}
	_, _, err = configurationClient(cfg, fake, nil).LoadBalancer(context.Background(), scope, lbARN)
	wantCode(t, "another load balancer returned", err, api.CodeInternal)
	fake = &fakeConfiguration{
		loadBalancers: []elbtypes.LoadBalancer{{LoadBalancerArn: sdkaws.String(lbARN)}},
		listeners:     []elbtypes.Listener{{LoadBalancerArn: sdkaws.String(other), Port: sdkaws.Int32(443)}},
	}
	_, _, err = configurationClient(cfg, fake, nil).LoadBalancer(context.Background(), scope, lbARN)
	wantCode(t, "listener of another load balancer", err, api.CodeInternal)
	_, _, err = configurationClient(cfg, &fakeConfiguration{}, nil).LoadBalancer(context.Background(), scope, lbARN)
	wantCode(t, "missing load balancer", err, api.CodeUpstreamError)
}

func TestRDSParametersKeepsValuedParameters(t *testing.T) {
	cfg, scope := configurationScope(t)
	resources := &fakeResources{parameterPages: [][]rdstypes.Parameter{
		{{ParameterName: sdkaws.String("work_mem"), ParameterValue: sdkaws.String("65536"), Source: sdkaws.String("user")}, {ParameterName: sdkaws.String("unset")}},
		{{ParameterName: sdkaws.String("max_connections"), ParameterValue: sdkaws.String("LEAST({DBInstanceClassMemory/9531392},5000)"), Source: sdkaws.String("engine-default"), ApplyMethod: rdstypes.ApplyMethodPendingReboot}},
	}}
	c := configurationClient(cfg, &fakeConfiguration{}, resources)
	for _, cluster := range []bool{true, false} {
		group := "shop-instance-params"
		if cluster {
			group = "shop-db-params"
		}
		params, truncated, err := c.RDSParameters(context.Background(), scope, group, cluster)
		if err != nil || truncated {
			t.Fatalf("cluster=%t: truncated = %t, err = %v", cluster, truncated, err)
		}
		if len(params) != 2 || params[0].Name != "max_connections" || params[0].ApplyMethod != "pending-reboot" || params[1].Value != "65536" {
			t.Errorf("cluster=%t: parameters = %+v", cluster, params)
		}
	}
	_, _, err := c.RDSParameters(context.Background(), scope, "shop-instance-params", true)
	wantCode(t, "instance group as cluster group", err, api.CodeInternal)
	_, _, err = c.RDSParameters(context.Background(), scope, "other", false)
	wantCode(t, "unbound group", err, api.CodeInternal)
	resources.parameterErr = &rdstypes.DBParameterGroupNotFoundFault{}
	_, _, err = c.RDSParameters(context.Background(), scope, "shop-db-params", true)
	wantCode(t, "missing group", err, api.CodeUpstreamError)
}

func TestEKSAccessEntries(t *testing.T) {
	cfg, scope := configurationScope(t)
	role := "arn:aws:iam::123456789012:role/deploy"
	resources := &fakeResources{
		accessEntries: map[string]*ekstypes.AccessEntry{role: {ClusterName: sdkaws.String("shop-prod"), PrincipalArn: sdkaws.String(role), Type: sdkaws.String("STANDARD"), KubernetesGroups: []string{"deployers"}}},
		accessPolicies: map[string][]ekstypes.AssociatedAccessPolicy{role: {{
			PolicyArn:   sdkaws.String("arn:aws:eks::aws:cluster-access-policy/AmazonEKSEditPolicy"),
			AccessScope: &ekstypes.AccessScope{Type: ekstypes.AccessScopeTypeNamespace, Namespaces: []string{"shop"}},
		}}},
	}
	c := configurationClient(cfg, &fakeConfiguration{}, resources)
	entries, _, err := c.EKSAccessEntries(context.Background(), scope, "shop-prod")
	if err != nil || len(entries) != 1 {
		t.Fatalf("entries = %+v, err = %v", entries, err)
	}
	if p := entries[0].Policies; len(p) != 1 || p[0].Policy != "AmazonEKSEditPolicy" || p[0].Scope != "namespace" || !slices.Equal(p[0].Namespaces, []string{"shop"}) {
		t.Errorf("policies = %+v", p)
	}
	_, _, err = c.EKSAccessEntries(context.Background(), scope, "other")
	wantCode(t, "unbound cluster", err, api.CodeInternal)
	resources.accessEntries[role].ClusterName = sdkaws.String("other")
	_, _, err = c.EKSAccessEntries(context.Background(), scope, "shop-prod")
	wantCode(t, "entry of another cluster", err, api.CodeInternal)
}

func TestSecretMetadataOnly(t *testing.T) {
	if n := reflect.TypeFor[secretsAPI]().NumMethod(); n != 1 {
		t.Fatalf("secretsAPI has %d methods; it may describe secrets only, never read a value", n)
	}
	cfg, scope := configurationScope(t)
	fake := &fakeConfiguration{secret: &secretsmanager.DescribeSecretOutput{
		Name:               sdkaws.String("shop/db"),
		Description:        sdkaws.String("password is hunter2"),
		Tags:               []smtypes.Tag{{Key: sdkaws.String("note"), Value: sdkaws.String("tag-secret")}},
		RotationEnabled:    sdkaws.Bool(true),
		RotationRules:      &smtypes.RotationRulesType{AutomaticallyAfterDays: sdkaws.Int64(30)},
		VersionIdsToStages: map[string][]string{"v1": {"AWSCURRENT"}, "v2": {"AWSPENDING"}, "v0": {"AWSPREVIOUS"}},
	}}
	secret, err := configurationClient(cfg, fake, nil).Secret(context.Background(), scope, "shop/db")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(secret.Stages, []string{"AWSCURRENT", "AWSPENDING", "AWSPREVIOUS"}) || secret.Versions != 3 || secret.RotationSchedule != "every 30 days" {
		t.Errorf("secret = %+v", secret)
	}
	data, err := json.Marshal(secret)
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"hunter2", "tag-secret"} {
		if strings.Contains(string(data), leak) {
			t.Errorf("secret metadata leaks %q: %s", leak, data)
		}
	}
	fake.secret.Name = sdkaws.String("shop/db-AbCdEf")
	_, err = configurationClient(cfg, fake, nil).Secret(context.Background(), scope, "shop/db")
	wantCode(t, "another secret returned", err, api.CodeInternal)
	_, err = configurationClient(cfg, fake, nil).Secret(context.Background(), scope, "shop/other")
	wantCode(t, "unbound secret", err, api.CodeInternal)
	_, err = configurationClient(cfg, &fakeConfiguration{secretErr: &smtypes.ResourceNotFoundException{}}, nil).Secret(context.Background(), scope, "shop/db")
	wantCode(t, "missing secret", err, api.CodeUpstreamError)
}

func TestSecurityGroupRules(t *testing.T) {
	cfg, scope := configurationScope(t)
	fake := &fakeConfiguration{groups: []ec2types.SecurityGroup{{
		GroupId: sdkaws.String(testSG), GroupName: sdkaws.String("shop-web"), OwnerId: sdkaws.String("123456789012"),
		IpPermissions: []ec2types.IpPermission{
			{IpProtocol: sdkaws.String("tcp"), FromPort: sdkaws.Int32(443), ToPort: sdkaws.Int32(443), IpRanges: []ec2types.IpRange{{CidrIp: sdkaws.String("0.0.0.0/0")}}, Ipv6Ranges: []ec2types.Ipv6Range{{CidrIpv6: sdkaws.String("::/0")}}},
			{IpProtocol: sdkaws.String("tcp"), FromPort: sdkaws.Int32(1024), ToPort: sdkaws.Int32(65535), UserIdGroupPairs: []ec2types.UserIdGroupPair{
				{GroupId: sdkaws.String("sg-1"), UserId: sdkaws.String("123456789012")}, {GroupId: sdkaws.String("sg-2"), UserId: sdkaws.String("210987654321")},
			}},
		},
		IpPermissionsEgress: []ec2types.IpPermission{{IpProtocol: sdkaws.String("-1"), PrefixListIds: []ec2types.PrefixListId{{PrefixListId: sdkaws.String("pl-1")}}}},
	}}}
	group, err := configurationClient(cfg, fake, nil).SecurityGroup(context.Background(), scope, testSG)
	if err != nil {
		t.Fatal(err)
	}
	want := []api.SecurityGroupRule{{Protocol: "tcp", Ports: "443", Peers: []string{"0.0.0.0/0", "::/0"}}, {Protocol: "tcp", Ports: "1024-65535", Peers: []string{"sg-1", "210987654321/sg-2"}}}
	if !reflect.DeepEqual(group.Ingress, want) || !reflect.DeepEqual(group.Egress, []api.SecurityGroupRule{{Protocol: "all", Ports: "all", Peers: []string{"pl-1"}}}) {
		t.Errorf("rules = %+v / %+v", group.Ingress, group.Egress)
	}
	_, err = configurationClient(cfg, fake, nil).SecurityGroup(context.Background(), scope, "sg-0000000000000000f")
	wantCode(t, "unbound group", err, api.CodeInternal)
	_, err = configurationClient(cfg, &fakeConfiguration{groupErr: &smithy.GenericAPIError{Code: "InvalidGroup.NotFound"}}, nil).SecurityGroup(context.Background(), scope, testSG)
	wantCode(t, "missing group", err, api.CodeUpstreamError)
}

func TestNetworkOfVPC(t *testing.T) {
	cfg, scope := configurationScope(t)
	fake := &fakeConfiguration{
		vpcs:        []ec2types.Vpc{{VpcId: sdkaws.String(testVPC), State: ec2types.VpcStateAvailable, CidrBlockAssociationSet: []ec2types.VpcCidrBlockAssociation{{CidrBlock: sdkaws.String("10.0.0.0/16")}}}},
		natGateways: []ec2types.NatGateway{{VpcId: sdkaws.String(testVPC), NatGatewayId: sdkaws.String("nat-1"), State: ec2types.NatGatewayStateAvailable, NatGatewayAddresses: []ec2types.NatGatewayAddress{{PublicIp: sdkaws.String("203.0.113.7")}}}},
		endpoints: []ec2types.VpcEndpoint{
			{VpcId: sdkaws.String(testVPC), VpcEndpointId: sdkaws.String("vpce-2"), ServiceName: sdkaws.String("com.amazonaws.eu-central-1.s3"), VpcEndpointType: ec2types.VpcEndpointTypeGateway},
			{VpcId: sdkaws.String(testVPC), VpcEndpointId: sdkaws.String("vpce-1"), ServiceName: sdkaws.String("com.amazonaws.eu-central-1.ecr.api"), VpcEndpointType: ec2types.VpcEndpointTypeInterface},
		},
		firewall:   &r53rtypes.FirewallConfig{ResourceId: sdkaws.String(testVPC), FirewallFailOpen: r53rtypes.FirewallFailOpenStatusDisabled},
		ruleGroups: []r53rtypes.FirewallRuleGroupAssociation{{VpcId: sdkaws.String(testVPC), Name: sdkaws.String("b"), Priority: sdkaws.Int32(200)}, {VpcId: sdkaws.String(testVPC), Name: sdkaws.String("a"), Priority: sdkaws.Int32(101)}},
		logLinks:   []r53rtypes.ResolverQueryLogConfigAssociation{{ResourceId: sdkaws.String(testVPC), ResolverQueryLogConfigId: sdkaws.String("rqlc-1"), Status: r53rtypes.ResolverQueryLogConfigAssociationStatusActive}},
		logConfigs: map[string]*r53rtypes.ResolverQueryLogConfig{"rqlc-1": {Id: sdkaws.String("rqlc-1"), DestinationArn: sdkaws.String("arn:aws:logs:eu-central-1:123456789012:log-group:dns")}},
	}
	network, err := configurationClient(cfg, fake, nil).Network(context.Background(), scope, testVPC)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(network.CIDRs, []string{"10.0.0.0/16"}) || len(network.NATGateways) != 1 || network.NATGateways[0].PublicIPs[0] != "203.0.113.7" {
		t.Errorf("network = %+v", network)
	}
	if network.Endpoints[0].ID != "vpce-1" || network.DNSFirewall.FailOpen != "DISABLED" || network.DNSFirewall.RuleGroups[0].Name != "a" {
		t.Errorf("endpoints = %+v, firewall = %+v", network.Endpoints, network.DNSFirewall)
	}
	if len(network.QueryLogs) != 1 || !strings.HasSuffix(network.QueryLogs[0].Destination, ":log-group:dns") {
		t.Errorf("query logs = %+v", network.QueryLogs)
	}
	fake.endpoints = append(fake.endpoints, ec2types.VpcEndpoint{VpcId: sdkaws.String("vpc-other")})
	_, err = configurationClient(cfg, fake, nil).Network(context.Background(), scope, testVPC)
	wantCode(t, "endpoint of another VPC", err, api.CodeInternal)
	_, err = configurationClient(cfg, fake, nil).Network(context.Background(), scope, "vpc-00000000000000000")
	wantCode(t, "unbound VPC", err, api.CodeInternal)
}

func TestRepositorySettings(t *testing.T) {
	cfg, scope := configurationScope(t)
	fake := &fakeConfiguration{repositories: []ecrtypes.Repository{{
		RepositoryName: sdkaws.String("shop/api"), ImageTagMutability: ecrtypes.ImageTagMutabilityMutable,
		ImageScanningConfiguration: &ecrtypes.ImageScanningConfiguration{ScanOnPush: true},
		EncryptionConfiguration:    &ecrtypes.EncryptionConfiguration{EncryptionType: ecrtypes.EncryptionTypeAes256},
	}}}
	repo, err := configurationClient(cfg, fake, nil).Repository(context.Background(), scope, "shop/api")
	if err != nil || repo.TagMutability != "MUTABLE" || !repo.ScanOnPush || repo.Encryption != "AES256" {
		t.Errorf("repository = %+v, err = %v", repo, err)
	}
	fake.repositories[0].RepositoryName = sdkaws.String("shop/other")
	_, err = configurationClient(cfg, fake, nil).Repository(context.Background(), scope, "shop/api")
	wantCode(t, "another repository returned", err, api.CodeInternal)
}

func TestAlarmWithHistory(t *testing.T) {
	cfg, scope := configurationScope(t)
	updated := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	fake := &fakeConfiguration{
		metricAlarms: []cwtypes.MetricAlarm{{
			AlarmName: sdkaws.String("shop-lag"), StateValue: cwtypes.StateValueAlarm, StateUpdatedTimestamp: &updated,
			Namespace: sdkaws.String("Shop"), MetricName: sdkaws.String("OrderSyncLag"), Statistic: cwtypes.StatisticMaximum,
			ComparisonOperator: cwtypes.ComparisonOperatorGreaterThanThreshold, Threshold: sdkaws.Float64(600), EvaluationPeriods: sdkaws.Int32(3), Period: sdkaws.Int32(60),
			Dimensions: []cwtypes.Dimension{{Name: sdkaws.String("Env"), Value: sdkaws.String("prod")}},
		}},
		history: []cwtypes.AlarmHistoryItem{{AlarmName: sdkaws.String("shop-lag"), Timestamp: &updated, HistorySummary: sdkaws.String("Alarm updated from OK to ALARM")}},
	}
	from, to := updated.Add(-time.Hour), updated.Add(time.Hour)
	alarm, _, err := configurationClient(cfg, fake, nil).Alarm(context.Background(), scope, "shop-lag", from, to)
	if err != nil {
		t.Fatal(err)
	}
	if alarm.Condition != "Shop OrderSyncLag Maximum > 600 for 3 of 3 x 60s" || alarm.Dimensions["Env"] != "prod" || len(alarm.History) != 1 {
		t.Errorf("alarm = %+v", alarm)
	}
	if in := fake.historyInput; !in.StartDate.Equal(from) || !in.EndDate.Equal(to) || in.HistoryItemType != cwtypes.HistoryItemTypeStateUpdate {
		t.Errorf("history input = %+v", in)
	}
	fake.history[0].AlarmName = sdkaws.String("other")
	_, _, err = configurationClient(cfg, fake, nil).Alarm(context.Background(), scope, "shop-lag", from, to)
	wantCode(t, "history of another alarm", err, api.CodeInternal)
	_, _, err = configurationClient(cfg, &fakeConfiguration{}, nil).Alarm(context.Background(), scope, "shop-lag", from, to)
	wantCode(t, "missing alarm", err, api.CodeUpstreamError)
	_, _, err = configurationClient(cfg, fake, nil).Alarm(context.Background(), scope, "shop", from, to)
	wantCode(t, "unbound alarm", err, api.CodeInternal)
}

func TestAutoScalingActivitiesInRange(t *testing.T) {
	cfg, scope := configurationScope(t)
	base := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	activity := func(hours int, cause string) astypes.Activity {
		start := base.Add(time.Duration(hours) * time.Hour)
		return astypes.Activity{AutoScalingGroupName: sdkaws.String("shop-runners"), StartTime: &start, StatusCode: astypes.ScalingActivityStatusCodeSuccessful, Cause: sdkaws.String(cause)}
	}
	fake := &fakeConfiguration{
		scalingGroups: []astypes.AutoScalingGroup{{
			AutoScalingGroupName: sdkaws.String("shop-runners"), MinSize: sdkaws.Int32(0), MaxSize: sdkaws.Int32(4), DesiredCapacity: sdkaws.Int32(2),
			Instances: []astypes.Instance{{LifecycleState: astypes.LifecycleStateInService}, {LifecycleState: astypes.LifecycleStatePending}},
			MixedInstancesPolicy: &astypes.MixedInstancesPolicy{
				LaunchTemplate:        &astypes.LaunchTemplate{LaunchTemplateSpecification: &astypes.LaunchTemplateSpecification{LaunchTemplateName: sdkaws.String("runner"), Version: sdkaws.String("$Latest")}, Overrides: []astypes.LaunchTemplateOverrides{{InstanceType: sdkaws.String("c7g.large")}}},
				InstancesDistribution: &astypes.InstancesDistribution{OnDemandPercentageAboveBaseCapacity: sdkaws.Int32(0), SpotAllocationStrategy: sdkaws.String("price-capacity-optimized")},
			},
		}},
		activityPages: [][]astypes.Activity{
			{activity(2, "after the range"), activity(0, "instance was taken out of service in response to an EC2 instance rebalance recommendation")},
			{activity(-1, "scale out"), activity(-5, "before the range"), activity(-6, "never read")},
		},
	}
	group, truncated, err := configurationClient(cfg, fake, nil).AutoScalingGroup(context.Background(), scope, "shop-runners", base.Add(-2*time.Hour), base.Add(time.Hour))
	if err != nil || truncated {
		t.Fatalf("truncated = %t, err = %v", truncated, err)
	}
	if group.InService != 1 || group.Instances != 2 || group.LaunchTemplate != "runner:$Latest" || *group.OnDemandPercent != 0 || group.InstanceTypes[0] != "c7g.large" {
		t.Errorf("group = %+v", group)
	}
	if len(group.Activities) != 2 || !strings.Contains(group.Activities[0].Cause, "rebalance") || group.Activities[1].Cause != "scale out" || fake.activityCalls != 2 {
		t.Errorf("activities = %+v, calls = %d", group.Activities, fake.activityCalls)
	}
	_, _, err = configurationClient(cfg, fake, nil).AutoScalingGroup(context.Background(), scope, "other", base, base)
	wantCode(t, "unbound group", err, api.CodeInternal)

	fake.activityCalls, fake.activityPages = 0, nil
	for range maxScalingActivityPages + 5 {
		fake.activityPages = append(fake.activityPages, []astypes.Activity{activity(10, "newer than the range")})
	}
	_, truncated, err = configurationClient(cfg, fake, nil).AutoScalingGroup(context.Background(), scope, "shop-runners", base.Add(-2*time.Hour), base)
	if err != nil || !truncated || fake.activityCalls != maxScalingActivityPages {
		t.Errorf("an old range: truncated = %t, calls = %d, err = %v", truncated, fake.activityCalls, err)
	}
}
