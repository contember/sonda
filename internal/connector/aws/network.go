package aws

import (
	"context"
	"fmt"
	"slices"
	"strings"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/route53resolver"
	r53rtypes "github.com/aws/aws-sdk-go-v2/service/route53resolver/types"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/authz"
)

// ec2API is the part of the EC2 client the connector uses: describe calls only.
type ec2API interface {
	DescribeSecurityGroups(ctx context.Context, in *ec2.DescribeSecurityGroupsInput, opts ...func(*ec2.Options)) (*ec2.DescribeSecurityGroupsOutput, error)
	DescribeVpcs(ctx context.Context, in *ec2.DescribeVpcsInput, opts ...func(*ec2.Options)) (*ec2.DescribeVpcsOutput, error)
	DescribeNatGateways(ctx context.Context, in *ec2.DescribeNatGatewaysInput, opts ...func(*ec2.Options)) (*ec2.DescribeNatGatewaysOutput, error)
	DescribeVpcEndpoints(ctx context.Context, in *ec2.DescribeVpcEndpointsInput, opts ...func(*ec2.Options)) (*ec2.DescribeVpcEndpointsOutput, error)
}

// resolverAPI is the part of the Route 53 Resolver client the connector uses: read calls only.
type resolverAPI interface {
	ListFirewallRuleGroupAssociations(ctx context.Context, in *route53resolver.ListFirewallRuleGroupAssociationsInput, opts ...func(*route53resolver.Options)) (*route53resolver.ListFirewallRuleGroupAssociationsOutput, error)
	GetFirewallConfig(ctx context.Context, in *route53resolver.GetFirewallConfigInput, opts ...func(*route53resolver.Options)) (*route53resolver.GetFirewallConfigOutput, error)
	ListResolverQueryLogConfigAssociations(ctx context.Context, in *route53resolver.ListResolverQueryLogConfigAssociationsInput, opts ...func(*route53resolver.Options)) (*route53resolver.ListResolverQueryLogConfigAssociationsOutput, error)
	GetResolverQueryLogConfig(ctx context.Context, in *route53resolver.GetResolverQueryLogConfigInput, opts ...func(*route53resolver.Options)) (*route53resolver.GetResolverQueryLogConfigOutput, error)
}

// maxNetworkItems stops each list of one VPC: NAT gateways, endpoints, rule groups, query logs.
const maxNetworkItems = 100

// SecurityGroup describes a bound security group with its rules.
func (c *Client) SecurityGroup(ctx context.Context, scope authz.ResourceScope, id string) (api.SecurityGroup, error) {
	if !scope.HasSecurityGroup(id) {
		return api.SecurityGroup{}, c.outsideScope()
	}
	out, err := c.ec2.DescribeSecurityGroups(ctx, &ec2.DescribeSecurityGroupsInput{GroupIds: []string{id}})
	if isCode(err, "InvalidGroup.NotFound") || (err == nil && len(out.SecurityGroups) == 0) {
		return api.SecurityGroup{}, apierr.Upstream("source %s: security group %s not found", c.source.Name, id)
	}
	if err != nil {
		return api.SecurityGroup{}, c.apiError("DescribeSecurityGroups", err)
	}
	if len(out.SecurityGroups) != 1 || sdkaws.ToString(out.SecurityGroups[0].GroupId) != id {
		return api.SecurityGroup{}, c.outsideScope()
	}
	g := out.SecurityGroups[0]
	owner := sdkaws.ToString(g.OwnerId)
	return api.SecurityGroup{
		ID:          id,
		Name:        sdkaws.ToString(g.GroupName),
		VPC:         sdkaws.ToString(g.VpcId),
		Description: sdkaws.ToString(g.Description),
		Ingress:     securityGroupRules(g.IpPermissions, owner),
		Egress:      securityGroupRules(g.IpPermissionsEgress, owner),
	}, nil
}

func securityGroupRules(permissions []ec2types.IpPermission, owner string) []api.SecurityGroupRule {
	rules := make([]api.SecurityGroupRule, 0, len(permissions))
	for _, p := range permissions {
		rule := api.SecurityGroupRule{Protocol: sdkaws.ToString(p.IpProtocol), Ports: "all", Peers: []string{}}
		if rule.Protocol == "-1" {
			rule.Protocol = "all"
		}
		from, to := p.FromPort, p.ToPort
		switch {
		case rule.Protocol == "all" || from == nil || *from == -1:
		case rule.Protocol == "icmp" || rule.Protocol == "icmpv6":
			rule.Ports = fmt.Sprintf("type %d code %d", *from, sdkaws.ToInt32(to))
		case to == nil || *to == *from:
			rule.Ports = fmt.Sprint(*from)
		default:
			rule.Ports = fmt.Sprintf("%d-%d", *from, *to)
		}
		for _, r := range p.IpRanges {
			rule.Peers = append(rule.Peers, sdkaws.ToString(r.CidrIp))
		}
		for _, r := range p.Ipv6Ranges {
			rule.Peers = append(rule.Peers, sdkaws.ToString(r.CidrIpv6))
		}
		for _, r := range p.PrefixListIds {
			rule.Peers = append(rule.Peers, sdkaws.ToString(r.PrefixListId))
		}
		for _, r := range p.UserIdGroupPairs {
			peer := sdkaws.ToString(r.GroupId)
			if account := sdkaws.ToString(r.UserId); account != "" && account != owner {
				peer = account + "/" + peer
			}
			rule.Peers = append(rule.Peers, peer)
		}
		rules = append(rules, rule)
	}
	return rules
}

// Network describes a bound VPC with its NAT gateways, VPC endpoints, DNS Firewall rule group
// associations and Resolver query logging. Every listed item must belong to the VPC.
func (c *Client) Network(ctx context.Context, scope authz.ResourceScope, vpc string) (api.Network, error) {
	if !scope.HasVPC(vpc) {
		return api.Network{}, c.outsideScope()
	}
	out, err := c.ec2.DescribeVpcs(ctx, &ec2.DescribeVpcsInput{VpcIds: []string{vpc}})
	if isCode(err, "InvalidVpcID.NotFound") || (err == nil && len(out.Vpcs) == 0) {
		return api.Network{}, apierr.Upstream("source %s: VPC %s not found", c.source.Name, vpc)
	}
	if err != nil {
		return api.Network{}, c.apiError("DescribeVpcs", err)
	}
	if len(out.Vpcs) != 1 || sdkaws.ToString(out.Vpcs[0].VpcId) != vpc {
		return api.Network{}, c.outsideScope()
	}
	network := api.Network{VPC: vpc, State: string(out.Vpcs[0].State), CIDRs: []string{}, NATGateways: []api.NATGateway{}, Endpoints: []api.VPCEndpoint{}, QueryLogs: []api.ResolverLogging{}}
	network.DNSFirewall.RuleGroups = []api.FirewallAssociation{}
	for _, block := range out.Vpcs[0].CidrBlockAssociationSet {
		network.CIDRs = append(network.CIDRs, sdkaws.ToString(block.CidrBlock))
	}
	for _, block := range out.Vpcs[0].Ipv6CidrBlockAssociationSet {
		network.CIDRs = append(network.CIDRs, sdkaws.ToString(block.Ipv6CidrBlock))
	}
	if err := c.natGateways(ctx, vpc, &network); err != nil {
		return api.Network{}, err
	}
	if err := c.vpcEndpoints(ctx, vpc, &network); err != nil {
		return api.Network{}, err
	}
	if err := c.dnsFirewall(ctx, vpc, &network); err != nil {
		return api.Network{}, err
	}
	if err := c.queryLogs(ctx, vpc, &network); err != nil {
		return api.Network{}, err
	}
	return network, nil
}

func vpcFilter(vpc string) []ec2types.Filter {
	return []ec2types.Filter{{Name: sdkaws.String("vpc-id"), Values: []string{vpc}}}
}

func (c *Client) natGateways(ctx context.Context, vpc string, network *api.Network) error {
	var next *string
	for {
		out, err := c.ec2.DescribeNatGateways(ctx, &ec2.DescribeNatGatewaysInput{Filter: vpcFilter(vpc), NextToken: next})
		if err != nil {
			return c.apiError("DescribeNatGateways", err)
		}
		for _, g := range out.NatGateways {
			if sdkaws.ToString(g.VpcId) != vpc {
				return c.outsideScope()
			}
			gateway := api.NATGateway{
				ID:           sdkaws.ToString(g.NatGatewayId),
				State:        string(g.State),
				Subnet:       sdkaws.ToString(g.SubnetId),
				Connectivity: string(g.ConnectivityType),
				Failure:      strings.TrimSpace(sdkaws.ToString(g.FailureCode) + " " + sdkaws.ToString(g.FailureMessage)),
			}
			for _, a := range g.NatGatewayAddresses {
				if ip := sdkaws.ToString(a.PublicIp); ip != "" {
					gateway.PublicIPs = append(gateway.PublicIPs, ip)
				}
			}
			network.NATGateways = append(network.NATGateways, gateway)
		}
		if len(network.NATGateways) >= maxNetworkItems {
			network.TruncatedLists = network.TruncatedLists || len(network.NATGateways) > maxNetworkItems || out.NextToken != nil
			network.NATGateways = network.NATGateways[:maxNetworkItems]
			return nil
		}
		if out.NextToken == nil {
			return nil
		}
		next = out.NextToken
	}
}

func (c *Client) vpcEndpoints(ctx context.Context, vpc string, network *api.Network) error {
	var next *string
	for {
		out, err := c.ec2.DescribeVpcEndpoints(ctx, &ec2.DescribeVpcEndpointsInput{Filters: vpcFilter(vpc), NextToken: next})
		if err != nil {
			return c.apiError("DescribeVpcEndpoints", err)
		}
		for _, e := range out.VpcEndpoints {
			if sdkaws.ToString(e.VpcId) != vpc {
				return c.outsideScope()
			}
			endpoint := api.VPCEndpoint{
				ID:          sdkaws.ToString(e.VpcEndpointId),
				Service:     sdkaws.ToString(e.ServiceName),
				Type:        string(e.VpcEndpointType),
				State:       string(e.State),
				PrivateDNS:  sdkaws.ToBool(e.PrivateDnsEnabled),
				Subnets:     e.SubnetIds,
				RouteTables: e.RouteTableIds,
			}
			for _, g := range e.Groups {
				endpoint.SecurityGroups = append(endpoint.SecurityGroups, sdkaws.ToString(g.GroupId))
			}
			network.Endpoints = append(network.Endpoints, endpoint)
		}
		if len(network.Endpoints) >= maxNetworkItems {
			network.TruncatedLists = network.TruncatedLists || len(network.Endpoints) > maxNetworkItems || out.NextToken != nil
			network.Endpoints = network.Endpoints[:maxNetworkItems]
			break
		}
		if out.NextToken == nil {
			break
		}
		next = out.NextToken
	}
	slices.SortFunc(network.Endpoints, func(a, b api.VPCEndpoint) int { return strings.Compare(a.Service, b.Service) })
	return nil
}

func (c *Client) dnsFirewall(ctx context.Context, vpc string, network *api.Network) error {
	config, err := c.resolver.GetFirewallConfig(ctx, &route53resolver.GetFirewallConfigInput{ResourceId: sdkaws.String(vpc)})
	if err != nil {
		return c.apiError("GetFirewallConfig", err)
	}
	if config.FirewallConfig != nil {
		if sdkaws.ToString(config.FirewallConfig.ResourceId) != vpc {
			return c.outsideScope()
		}
		network.DNSFirewall.FailOpen = string(config.FirewallConfig.FirewallFailOpen)
	}
	var next *string
	for {
		out, err := c.resolver.ListFirewallRuleGroupAssociations(ctx, &route53resolver.ListFirewallRuleGroupAssociationsInput{VpcId: sdkaws.String(vpc), NextToken: next})
		if err != nil {
			return c.apiError("ListFirewallRuleGroupAssociations", err)
		}
		for _, a := range out.FirewallRuleGroupAssociations {
			if sdkaws.ToString(a.VpcId) != vpc {
				return c.outsideScope()
			}
			network.DNSFirewall.RuleGroups = append(network.DNSFirewall.RuleGroups, api.FirewallAssociation{
				Name:               sdkaws.ToString(a.Name),
				RuleGroup:          sdkaws.ToString(a.FirewallRuleGroupId),
				Priority:           int(sdkaws.ToInt32(a.Priority)),
				Status:             string(a.Status),
				MutationProtection: string(a.MutationProtection),
			})
		}
		if len(network.DNSFirewall.RuleGroups) >= maxNetworkItems {
			network.TruncatedLists = network.TruncatedLists || len(network.DNSFirewall.RuleGroups) > maxNetworkItems || out.NextToken != nil
			network.DNSFirewall.RuleGroups = network.DNSFirewall.RuleGroups[:maxNetworkItems]
			break
		}
		if out.NextToken == nil {
			break
		}
		next = out.NextToken
	}
	slices.SortStableFunc(network.DNSFirewall.RuleGroups, func(a, b api.FirewallAssociation) int { return a.Priority - b.Priority })
	return nil
}

func (c *Client) queryLogs(ctx context.Context, vpc string, network *api.Network) error {
	var (
		associations []r53rtypes.ResolverQueryLogConfigAssociation
		next         *string
	)
	for {
		out, err := c.resolver.ListResolverQueryLogConfigAssociations(ctx, &route53resolver.ListResolverQueryLogConfigAssociationsInput{
			Filters:   []r53rtypes.Filter{{Name: sdkaws.String("ResourceId"), Values: []string{vpc}}},
			NextToken: next,
		})
		if err != nil {
			return c.apiError("ListResolverQueryLogConfigAssociations", err)
		}
		for _, a := range out.ResolverQueryLogConfigAssociations {
			if sdkaws.ToString(a.ResourceId) != vpc {
				return c.outsideScope()
			}
		}
		associations = append(associations, out.ResolverQueryLogConfigAssociations...)
		if len(associations) >= maxNetworkItems {
			network.TruncatedLists = network.TruncatedLists || len(associations) > maxNetworkItems || out.NextToken != nil
			associations = associations[:maxNetworkItems]
			break
		}
		if out.NextToken == nil {
			break
		}
		next = out.NextToken
	}
	for _, a := range associations {
		logging := api.ResolverLogging{ID: sdkaws.ToString(a.ResolverQueryLogConfigId), Status: string(a.Status)}
		// The configuration names its destination; the association only links it to the VPC.
		out, err := c.resolver.GetResolverQueryLogConfig(ctx, &route53resolver.GetResolverQueryLogConfigInput{ResolverQueryLogConfigId: a.ResolverQueryLogConfigId})
		if err != nil {
			return c.apiError("GetResolverQueryLogConfig", err)
		}
		if config := out.ResolverQueryLogConfig; config != nil {
			if sdkaws.ToString(config.Id) != logging.ID {
				return c.outsideScope()
			}
			logging.Name, logging.Destination = sdkaws.ToString(config.Name), sdkaws.ToString(config.DestinationArn)
		}
		network.QueryLogs = append(network.QueryLogs, logging)
	}
	return nil
}
