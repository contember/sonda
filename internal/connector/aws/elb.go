package aws

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	elb "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	elbtypes "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/authz"
)

// elbAPI is the part of the Elastic Load Balancing v2 client the connector uses: describe calls only.
type elbAPI interface {
	DescribeLoadBalancers(ctx context.Context, in *elb.DescribeLoadBalancersInput, opts ...func(*elb.Options)) (*elb.DescribeLoadBalancersOutput, error)
	DescribeListeners(ctx context.Context, in *elb.DescribeListenersInput, opts ...func(*elb.Options)) (*elb.DescribeListenersOutput, error)
	DescribeListenerCertificates(ctx context.Context, in *elb.DescribeListenerCertificatesInput, opts ...func(*elb.Options)) (*elb.DescribeListenerCertificatesOutput, error)
	DescribeSSLPolicies(ctx context.Context, in *elb.DescribeSSLPoliciesInput, opts ...func(*elb.Options)) (*elb.DescribeSSLPoliciesOutput, error)
}

const (
	// maxListeners stops the listener list of one load balancer; ELB allows 50.
	maxListeners = 50
	// maxListenerCertificates stops the certificate list of one listener.
	maxListenerCertificates = 100
)

// LoadBalancer describes a bound load balancer with its listeners, their certificates and the
// security policies they use. It reports whether a list was cut.
func (c *Client) LoadBalancer(ctx context.Context, scope authz.ResourceScope, arn string) (api.LoadBalancer, bool, error) {
	if !scope.HasLoadBalancer(arn) {
		return api.LoadBalancer{}, false, c.outsideScope()
	}
	out, err := c.elb.DescribeLoadBalancers(ctx, &elb.DescribeLoadBalancersInput{LoadBalancerArns: []string{arn}})
	var notFound *elbtypes.LoadBalancerNotFoundException
	if errors.As(err, &notFound) || (err == nil && len(out.LoadBalancers) == 0) {
		return api.LoadBalancer{}, false, apierr.Upstream("source %s: load balancer %s not found", c.source.Name, arn)
	}
	if err != nil {
		return api.LoadBalancer{}, false, c.apiError("DescribeLoadBalancers", err)
	}
	if len(out.LoadBalancers) != 1 || sdkaws.ToString(out.LoadBalancers[0].LoadBalancerArn) != arn {
		return api.LoadBalancer{}, false, c.outsideScope()
	}
	lb := out.LoadBalancers[0]
	shaped := api.LoadBalancer{
		ARN:            arn,
		Name:           sdkaws.ToString(lb.LoadBalancerName),
		Type:           string(lb.Type),
		Scheme:         string(lb.Scheme),
		DNSName:        sdkaws.ToString(lb.DNSName),
		IPAddressType:  string(lb.IpAddressType),
		SecurityGroups: lb.SecurityGroups,
		Listeners:      []api.Listener{},
	}
	if lb.State != nil {
		shaped.State = string(lb.State.Code)
	}
	listeners, truncated, err := c.listeners(ctx, arn)
	if err != nil {
		return api.LoadBalancer{}, false, err
	}
	var policies []string
	for _, l := range listeners {
		listener := api.Listener{
			Port:           int(sdkaws.ToInt32(l.Port)),
			Protocol:       string(l.Protocol),
			SSLPolicy:      sdkaws.ToString(l.SslPolicy),
			ALPN:           strings.Join(l.AlpnPolicy, ","),
			DefaultActions: actionSummaries(l.DefaultActions),
		}
		if l.MutualAuthentication != nil {
			listener.MutualTLS = sdkaws.ToString(l.MutualAuthentication.Mode)
		}
		if listener.SSLPolicy != "" {
			policies = append(policies, listener.SSLPolicy)
			certificates, cut, err := c.listenerCertificates(ctx, sdkaws.ToString(l.ListenerArn))
			if err != nil {
				return api.LoadBalancer{}, false, err
			}
			truncated = truncated || cut
			listener.Certificates = certificates
		}
		shaped.Listeners = append(shaped.Listeners, listener)
	}
	slices.SortFunc(shaped.Listeners, func(a, b api.Listener) int { return a.Port - b.Port })
	slices.Sort(policies)
	if policies = slices.Compact(policies); len(policies) > 0 {
		if shaped.SSLPolicies, err = c.sslPolicies(ctx, policies); err != nil {
			return api.LoadBalancer{}, false, err
		}
	}
	return shaped, truncated, nil
}

func (c *Client) listeners(ctx context.Context, arn string) ([]elbtypes.Listener, bool, error) {
	var (
		listeners []elbtypes.Listener
		marker    *string
	)
	for {
		out, err := c.elb.DescribeListeners(ctx, &elb.DescribeListenersInput{LoadBalancerArn: sdkaws.String(arn), Marker: marker})
		if err != nil {
			return nil, false, c.apiError("DescribeListeners", err)
		}
		for _, l := range out.Listeners {
			if sdkaws.ToString(l.LoadBalancerArn) != arn {
				return nil, false, c.outsideScope()
			}
		}
		listeners = append(listeners, out.Listeners...)
		if len(listeners) >= maxListeners {
			return listeners[:maxListeners], len(listeners) > maxListeners || out.NextMarker != nil, nil
		}
		if out.NextMarker == nil {
			return listeners, false, nil
		}
		marker = out.NextMarker
	}
}

// listenerCertificates lists the certificates of a listener the caller read from a bound load
// balancer, the default one included.
func (c *Client) listenerCertificates(ctx context.Context, listenerARN string) ([]api.ListenerCertificate, bool, error) {
	var (
		certificates []api.ListenerCertificate
		marker       *string
	)
	for {
		out, err := c.elb.DescribeListenerCertificates(ctx, &elb.DescribeListenerCertificatesInput{ListenerArn: sdkaws.String(listenerARN), Marker: marker})
		if err != nil {
			return nil, false, c.apiError("DescribeListenerCertificates", err)
		}
		for _, cert := range out.Certificates {
			certificates = append(certificates, api.ListenerCertificate{ARN: sdkaws.ToString(cert.CertificateArn), Default: sdkaws.ToBool(cert.IsDefault)})
		}
		if len(certificates) >= maxListenerCertificates {
			return certificates[:maxListenerCertificates], len(certificates) > maxListenerCertificates || out.NextMarker != nil, nil
		}
		if out.NextMarker == nil {
			// The default certificate first, then by ARN.
			slices.SortStableFunc(certificates, func(a, b api.ListenerCertificate) int {
				if a.Default != b.Default {
					if a.Default {
						return -1
					}
					return 1
				}
				return strings.Compare(a.ARN, b.ARN)
			})
			return certificates, false, nil
		}
		marker = out.NextMarker
	}
}

// sslPolicies reads security policies from the ELB catalog; they belong to no account.
func (c *Client) sslPolicies(ctx context.Context, names []string) ([]api.SSLPolicy, error) {
	out, err := c.elb.DescribeSSLPolicies(ctx, &elb.DescribeSSLPoliciesInput{Names: names})
	if err != nil {
		return nil, c.apiError("DescribeSSLPolicies", err)
	}
	var policies []api.SSLPolicy
	for _, p := range out.SslPolicies {
		name := sdkaws.ToString(p.Name)
		if !slices.Contains(names, name) {
			continue
		}
		policy := api.SSLPolicy{Name: name, Protocols: p.SslProtocols, Ciphers: []string{}}
		slices.SortStableFunc(p.Ciphers, func(a, b elbtypes.Cipher) int { return int(sdkaws.ToInt32(a.Priority) - sdkaws.ToInt32(b.Priority)) })
		for _, cipher := range p.Ciphers {
			policy.Ciphers = append(policy.Ciphers, sdkaws.ToString(cipher.Name))
		}
		policies = append(policies, policy)
	}
	slices.SortFunc(policies, func(a, b api.SSLPolicy) int { return strings.Compare(a.Name, b.Name) })
	return policies, nil
}

// actionSummaries describes the default actions of a listener in order, without the bodies of
// fixed responses or the secrets of authentication actions.
func actionSummaries(actions []elbtypes.Action) []string {
	slices.SortStableFunc(actions, func(a, b elbtypes.Action) int { return int(sdkaws.ToInt32(a.Order) - sdkaws.ToInt32(b.Order)) })
	summaries := make([]string, 0, len(actions))
	for _, a := range actions {
		summary := string(a.Type)
		switch {
		case a.RedirectConfig != nil:
			r := a.RedirectConfig
			summary += fmt.Sprintf(" %s:%s %s", valueOr(sdkaws.ToString(r.Protocol), "#{protocol}"), valueOr(sdkaws.ToString(r.Port), "#{port}"), r.StatusCode)
		case a.FixedResponseConfig != nil:
			summary += " " + sdkaws.ToString(a.FixedResponseConfig.StatusCode)
		case a.ForwardConfig != nil:
			for _, tg := range a.ForwardConfig.TargetGroups {
				summary += " " + targetGroupName(sdkaws.ToString(tg.TargetGroupArn))
			}
		case a.TargetGroupArn != nil:
			summary += " " + targetGroupName(sdkaws.ToString(a.TargetGroupArn))
		}
		summaries = append(summaries, summary)
	}
	return summaries
}

// targetGroupName shortens a target group ARN to its name.
func targetGroupName(arn string) string {
	parts := strings.Split(arn, "/")
	if len(parts) >= 2 {
		return parts[len(parts)-2]
	}
	return arn
}

func valueOr(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}
