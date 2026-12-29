// Package authz authenticates identities and resolves their grants into scopes.
// A scope is the only way to reach a source, a Sentry project or a label selector.
package authz

import (
	"context"
	"crypto/sha256"
	"errors"
	"maps"
	"slices"
	"sort"
	"strings"

	"github.com/prometheus/prometheus/model/labels"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/config"
	"github.com/contember/sonda/internal/identities"
	"github.com/contember/sonda/internal/telemetry"
)

type Authorizer struct {
	cfg        *config.Config
	identities identities.Store
}

func New(cfg *config.Config, store identities.Store) *Authorizer {
	return &Authorizer{cfg: cfg, identities: store}
}

// Identity is an authenticated identity with its effective limits.
type Identity struct {
	Name   string
	Grants []identities.Grant
	Limits config.Limits
}

// Authenticate looks the identity up by the token's SHA-256. The lookup needs no
// constant-time compare: timing can reveal at most the hash, not the token.
func (a *Authorizer) Authenticate(ctx context.Context, token string) (*Identity, error) {
	if token == "" {
		return nil, unauthenticated()
	}
	stored, err := a.identities.FindByTokenHash(ctx, sha256.Sum256([]byte(token)))
	if errors.Is(err, identities.ErrNotFound) {
		return nil, unauthenticated()
	}
	if err != nil {
		return nil, err
	}
	return &Identity{Name: stored.Name, Grants: stored.ActiveGrants(), Limits: stored.Limits.Apply(a.cfg.Limits)}, nil
}

// The message must not say "bearer token": the redaction takes the word after "bearer" for a secret.
func unauthenticated() error {
	return apierr.New(api.CodeUnauthenticated, "missing or invalid access token")
}

// Services returns the services the identity has at least one grant for, sorted by name.
func (a *Authorizer) Services(identity *Identity) []*config.Service {
	var services []*config.Service
	for _, svc := range a.cfg.Services {
		if len(a.environments(identity, svc)) > 0 {
			services = append(services, svc)
		}
	}
	sort.Slice(services, func(i, j int) bool { return services[i].Name < services[j].Name })
	return services
}

// Service returns the service if the identity has any grant for it. An unknown service and
// a service without a grant return the same error.
func (a *Authorizer) Service(identity *Identity, name string) (*config.Service, error) {
	svc, ok := a.cfg.Services[name]
	if !ok || len(a.environments(identity, svc)) == 0 {
		return nil, apierr.NotFound("service %q not found", name)
	}
	return svc, nil
}

// Environments returns the granted environments of a service with their granted
// capabilities, sorted by name.
func (a *Authorizer) Environments(identity *Identity, svc *config.Service) []api.EnvironmentDetail {
	granted := a.environments(identity, svc)
	names := make([]string, 0, len(granted))
	for name := range granted {
		names = append(names, name)
	}
	sort.Strings(names)
	details := make([]api.EnvironmentDetail, 0, len(names))
	for _, name := range names {
		details = append(details, api.EnvironmentDetail{
			Name:         name,
			Capabilities: granted[name],
			Backends:     backends(svc.Environments[name], granted[name]),
		})
	}
	return details
}

func backends(env *config.Environment, capabilities []api.Capability) map[api.Capability]api.BackendInfo {
	result := make(map[api.Capability]api.BackendInfo, len(capabilities))
	for _, capability := range capabilities {
		switch capability {
		case api.CapabilityErrors:
			result[capability] = api.BackendInfo{Source: string(env.Errors.Source.Type), Dialect: env.Errors.Dialect()}
		case api.CapabilityLogs:
			result[capability] = api.BackendInfo{Source: string(env.Logs.Source.Type), Dialect: env.Logs.Dialect(), AggregateFields: slices.Clone(env.Logs.AggregateFields)}
		case api.CapabilityMetrics:
			result[capability] = api.BackendInfo{Source: string(env.Metrics.Source.Type), Dialect: env.Metrics.Dialect()}
		case api.CapabilityTraces:
			result[capability] = api.BackendInfo{Source: string(env.Traces.Source.Type), Dialect: env.Traces.Dialect()}
		case api.CapabilityWorkloads:
			result[capability] = api.BackendInfo{Source: string(env.Workloads.Source.Type)}
		case api.CapabilityImages:
			result[capability] = api.BackendInfo{Source: string(env.Images.Source.Type)}
		case api.CapabilityResources:
			result[capability] = api.BackendInfo{Source: string(env.Resources.Source.Type)}
		case api.CapabilityAlerts:
			result[capability] = api.BackendInfo{Source: string(env.Alerts.Source.Type)}
		case api.CapabilityWorkflows:
			result[capability] = api.BackendInfo{Source: string(env.Workflows.Source.Type)}
		case api.CapabilityData:
			result[capability] = api.BackendInfo{Source: string(env.Data.Source.Type), Dialect: env.Data.Dialect()}
		case api.CapabilityAudit:
			result[capability] = api.BackendInfo{Source: string(env.Audit.Source.Type)}
		case api.CapabilityCosts:
			result[capability] = api.BackendInfo{Source: string(env.Costs.Source.Type)}
		}
	}
	return result
}

// environments maps each granted environment to the capabilities that are both granted
// and configured.
func (a *Authorizer) environments(identity *Identity, svc *config.Service) map[string][]api.Capability {
	result := map[string][]api.Capability{}
	for envName, env := range svc.Environments {
		for _, capability := range env.Capabilities() {
			if a.granted(identity, svc, envName, capability) {
				result[envName] = append(result[envName], capability)
			}
		}
	}
	return result
}

// Handshake allows reading the TLS or SSH handshake of a public host. Only a grant naming the
// capability opens it; without one the answer is the same as for an unknown service.
func (a *Authorizer) Handshake(identity *Identity) error {
	return serverWide(identity, api.CapabilityHandshake)
}

// serverWide allows a server-wide capability only to an identity with a grant naming it, and
// answers others as for an unknown service.
func serverWide(identity *Identity, capability api.Capability) error {
	if slices.ContainsFunc(identity.Grants, func(g identities.Grant) bool {
		return g.Covers("", "", "", capability)
	}) {
		return nil
	}
	return apierr.NotFound("not found")
}

// DashboardScope allows reading the dashboards of a grafana source. name may be empty when
// exactly one grafana source is configured. Only a grant naming dashboards opens it.
func (a *Authorizer) DashboardScope(identity *Identity, name string) (DashboardScope, error) {
	if err := serverWide(identity, api.CapabilityDashboards); err != nil {
		return DashboardScope{}, err
	}
	var names []string
	for _, src := range a.cfg.Sources {
		if src.Type == config.SourceGrafana {
			names = append(names, src.Name)
		}
	}
	sort.Strings(names)
	if name == "" {
		switch len(names) {
		case 0:
			return DashboardScope{}, apierr.NotFound("no grafana source is configured")
		case 1:
			name = names[0]
		default:
			return DashboardScope{}, apierr.InvalidRequest("source is required, one of: %s", strings.Join(names, ", "))
		}
	}
	if !slices.Contains(names, name) {
		return DashboardScope{}, apierr.NotFound("grafana source %q not found", name)
	}
	return DashboardScope{source: a.cfg.Sources[name]}, nil
}

// granted reports whether a grant of the identity covers the service's project, or the service
// itself for a per-service capability.
func (a *Authorizer) granted(identity *Identity, svc *config.Service, env string, capability api.Capability) bool {
	return slices.ContainsFunc(identity.Grants, func(g identities.Grant) bool {
		return g.Covers(svc.Project.Name, svc.Name, env, capability)
	})
}

// resolve finds the environment for a capability. An empty environment name is allowed
// when exactly one granted environment offers the capability.
func (a *Authorizer) resolve(identity *Identity, service, envName string, capability api.Capability) (Target, *config.Environment, error) {
	svc, err := a.Service(identity, service)
	if err != nil {
		return Target{}, nil, err
	}
	var candidates []string
	for name, caps := range a.environments(identity, svc) {
		if slices.Contains(caps, capability) {
			candidates = append(candidates, name)
		}
	}
	sort.Strings(candidates)
	if envName == "" {
		switch len(candidates) {
		case 0:
			return Target{}, nil, apierr.NotFound("capability %s is not available for service %q", capability, service)
		case 1:
			envName = candidates[0]
		default:
			return Target{}, nil, apierr.InvalidRequest("environment is required for service %q, one of: %s", service, strings.Join(candidates, ", "))
		}
	}
	if !slices.Contains(candidates, envName) {
		return Target{}, nil, apierr.NotFound("capability %s is not available for %s/%s", capability, service, envName)
	}
	return Target{service: service, environment: envName}, svc.Environments[envName], nil
}

func (a *Authorizer) ErrorScope(identity *Identity, service, env string) (ErrorScope, error) {
	target, environment, err := a.resolve(identity, service, env, api.CapabilityErrors)
	if err != nil {
		return ErrorScope{}, err
	}
	return ErrorScope{Target: target, binding: environment.Errors}, nil
}

func (a *Authorizer) LogScope(identity *Identity, service, env string) (LogScope, error) {
	target, environment, err := a.resolve(identity, service, env, api.CapabilityLogs)
	if err != nil {
		return LogScope{}, err
	}
	return LogScope{Target: target, binding: environment.Logs}, nil
}

func (a *Authorizer) MetricScope(identity *Identity, service, env string) (MetricScope, error) {
	target, environment, err := a.resolve(identity, service, env, api.CapabilityMetrics)
	if err != nil {
		return MetricScope{}, err
	}
	return MetricScope{Target: target, binding: environment.Metrics}, nil
}

func (a *Authorizer) TraceScope(identity *Identity, service, env string) (TraceScope, error) {
	target, environment, err := a.resolve(identity, service, env, api.CapabilityTraces)
	if err != nil {
		return TraceScope{}, err
	}
	return TraceScope{Target: target, binding: environment.Traces}, nil
}

func (a *Authorizer) WorkloadScope(identity *Identity, service, env string) (WorkloadScope, error) {
	target, environment, err := a.resolve(identity, service, env, api.CapabilityWorkloads)
	if err != nil {
		return WorkloadScope{}, err
	}
	return WorkloadScope{Target: target, binding: environment.Workloads}, nil
}

func (a *Authorizer) ImageScope(identity *Identity, service, env string) (ImageScope, error) {
	target, environment, err := a.resolve(identity, service, env, api.CapabilityImages)
	if err != nil {
		return ImageScope{}, err
	}
	return ImageScope{Target: target, source: environment.Images.Source, repositories: environment.Images.Repositories}, nil
}

func (a *Authorizer) ResourceScope(identity *Identity, service, env string) (ResourceScope, error) {
	target, environment, err := a.resolve(identity, service, env, api.CapabilityResources)
	if err != nil {
		return ResourceScope{}, err
	}
	return ResourceScope{Target: target, binding: environment.Resources}, nil
}

// AlertScope restricts the alerts and rules of the binding's rulers to those matching the
// service's selector.
func (a *Authorizer) AlertScope(identity *Identity, service, env string) (AlertScope, error) {
	target, environment, err := a.resolve(identity, service, env, api.CapabilityAlerts)
	if err != nil {
		return AlertScope{}, err
	}
	binding := environment.Alerts
	return AlertScope{
		SelectorScope: SelectorScope{Target: target, source: binding.Source, selector: binding.Selector},
		lokiRuler:     binding.LokiRuler,
	}, nil
}

// WorkflowScope restricts a Cloudflare account to the Workflows of the service's Worker script.
func (a *Authorizer) WorkflowScope(identity *Identity, service, env string) (CloudflareScope, error) {
	target, environment, err := a.resolve(identity, service, env, api.CapabilityWorkflows)
	if err != nil {
		return CloudflareScope{}, err
	}
	return CloudflareScope{Target: target, source: environment.Workflows.Source, script: environment.Workflows.Script}, nil
}

// AuditScope opens the GuardDuty findings and CloudTrail events of the account of the
// service's audit source.
func (a *Authorizer) AuditScope(identity *Identity, service, env string) (AccountScope, error) {
	target, environment, err := a.resolve(identity, service, env, api.CapabilityAudit)
	if err != nil {
		return AccountScope{}, err
	}
	return AccountScope{Target: target, source: environment.Audit.Source}, nil
}

// CostScope opens the costs and budgets of the account of the service's costs source.
func (a *Authorizer) CostScope(identity *Identity, service, env string) (AccountScope, error) {
	target, environment, err := a.resolve(identity, service, env, api.CapabilityCosts)
	if err != nil {
		return AccountScope{}, err
	}
	return AccountScope{Target: target, source: environment.Costs.Source}, nil
}

func (a *Authorizer) DataScope(identity *Identity, service, env string) (DataScope, error) {
	target, environment, err := a.resolve(identity, service, env, api.CapabilityData)
	if err != nil {
		return DataScope{}, err
	}
	return DataScope{Target: target, binding: environment.Data}, nil
}

// ContemberScopes returns the scope of every Contember data binding, for server-side checks
// at startup. They are not tied to an identity and must not serve requests.
func (a *Authorizer) ContemberScopes() []ContemberScope {
	var scopes []ContemberScope
	for _, svc := range a.cfg.Services {
		for envName, env := range svc.Environments {
			if env.Data != nil && env.Data.Source.Type == config.SourceContember {
				scopes = append(scopes, ContemberScope{Target: Target{service: svc.Name, environment: envName}, binding: env.Data})
			}
		}
	}
	sort.Slice(scopes, func(i, j int) bool {
		if scopes[i].service != scopes[j].service {
			return scopes[i].service < scopes[j].service
		}
		return scopes[i].environment < scopes[j].environment
	})
	return scopes
}

// TraceVisibility reports which backend service names of the scope's source the identity may see in
// full: names of trace bindings on the same source, in any service and environment the identity has a
// traces grant for.
func (a *Authorizer) TraceVisibility(identity *Identity, scope TraceScope) func(service string) bool {
	visible := map[string]bool{}
	for _, svc := range a.cfg.Services {
		for envName, env := range svc.Environments {
			if env.Traces == nil || env.Traces.Source != scope.Source() {
				continue
			}
			if a.granted(identity, svc, envName, api.CapabilityTraces) {
				visible[traceServiceName(env.Traces)] = true
			}
		}
	}
	return func(service string) bool { return visible[service] }
}

// DashboardScope is a grafana source whose dashboards an identity may read: their panels and
// query text, never their data.
type DashboardScope struct {
	source *config.Source
}

func (s DashboardScope) Source() *config.Source { return s.source }

type Target struct {
	service     string
	environment string
}

func (t Target) Service() string     { return t.service }
func (t Target) Environment() string { return t.environment }

// ErrorScope restricts an error source to one service. Exactly one of Sentry and BetterStack
// reports true, by source type.
type ErrorScope struct {
	Target
	binding *config.ErrorBinding
}

func (s ErrorScope) Source() *config.Source { return s.binding.Source }

func (s ErrorScope) Sentry() (SentryErrorScope, bool) {
	if s.binding.Source.Type != config.SourceSentry {
		return SentryErrorScope{}, false
	}
	return SentryErrorScope{Target: s.Target, binding: s.binding}, true
}

func (s ErrorScope) BetterStack() (BetterStackErrorScope, bool) {
	if s.binding.Source.Type != config.SourceBetterStack {
		return BetterStackErrorScope{}, false
	}
	return BetterStackErrorScope{Target: s.Target, source: s.binding.Source, application: s.binding.Application, environment: s.binding.Environment}, true
}

// SentryErrorScope restricts Sentry issues to one project, environment and optional search terms.
type SentryErrorScope struct {
	Target
	binding *config.ErrorBinding
}

func (s SentryErrorScope) Source() *config.Source    { return s.binding.Source }
func (s SentryErrorScope) Project() string           { return s.binding.Project }
func (s SentryErrorScope) SentryEnvironment() string { return s.binding.Environment }
func (s SentryErrorScope) SentryQuery() string       { return s.binding.Query }

// BetterStackErrorScope restricts Better Stack error tracking to one application and one of
// the environments its SDK reports.
type BetterStackErrorScope struct {
	Target
	source      *config.Source
	application string
	environment string
}

func (s BetterStackErrorScope) Source() *config.Source         { return s.source }
func (s BetterStackErrorScope) TeamID() string                 { return s.source.BetterStackTeamID }
func (s BetterStackErrorScope) Application() string            { return s.application }
func (s BetterStackErrorScope) BetterStackEnvironment() string { return s.environment }

// SelectorScope restricts a Loki or Prometheus source to the service's label selector.
type SelectorScope struct {
	Target
	source   *config.Source
	selector *config.Selector
}

func (s SelectorScope) Source() *config.Source { return s.source }

// Matchers returns a deep copy, so callers cannot change the scope.
func (s SelectorScope) Matchers() []*labels.Matcher {
	matchers := make([]*labels.Matcher, len(s.selector.Matchers))
	for i, m := range s.selector.Matchers {
		matchers[i] = labels.MustNewMatcher(m.Type, m.Name, m.Value)
	}
	return matchers
}

func (s SelectorScope) Selector() string {
	parts := make([]string, len(s.selector.Matchers))
	for i, m := range s.selector.Matchers {
		parts[i] = m.String()
	}
	return "{" + strings.Join(parts, ", ") + "}"
}

// AlertScope is the selector over alert and rule labels, applied to the rulers of the alerts
// source and, when the binding names one, of a Loki source.
type AlertScope struct {
	SelectorScope
	lokiRuler *config.Source
}

// Rulers returns the sources whose rulers hold the service's alerts and rules, the alerts
// source first.
func (s AlertScope) Rulers() []*config.Source {
	if s.lokiRuler == nil {
		return []*config.Source{s.source}
	}
	return []*config.Source{s.source, s.lokiRuler}
}

// LogScope restricts a log source to one service. Exactly one of Loki, Cloudflare, R2,
// CloudWatch, ALB and Vercel reports true, by source type and binding.
type LogScope struct {
	Target
	binding *config.LogBinding
}

func (s LogScope) Source() *config.Source { return s.binding.Source }
func (s LogScope) Dialect() api.Dialect   { return s.binding.Dialect() }

// ReadLimits bounds what one query reads; it is zero for a source other than Loki.
func (s LogScope) ReadLimits() config.LogReadLimits { return s.binding.Read }

func (s LogScope) Loki() (SelectorScope, bool) {
	if s.binding.Source.Type != config.SourceLoki {
		return SelectorScope{}, false
	}
	return SelectorScope{Target: s.Target, source: s.binding.Source, selector: s.binding.Selector}, true
}

func (s LogScope) Cloudflare() (CloudflareScope, bool) {
	if s.binding.Source.Type != config.SourceCloudflare || s.binding.R2 != nil {
		return CloudflareScope{}, false
	}
	return CloudflareScope{Target: s.Target, source: s.binding.Source, script: s.binding.Script}, true
}

func (s LogScope) R2() (R2LogScope, bool) {
	if s.binding.Source.Type != config.SourceCloudflare || s.binding.R2 == nil {
		return R2LogScope{}, false
	}
	return R2LogScope{Target: s.Target, source: s.binding.Source, logs: *s.binding.R2}, true
}

func (s LogScope) CloudWatch() (LogGroupScope, bool) {
	if s.binding.Source.Type != config.SourceAWS || s.binding.ALB != nil {
		return LogGroupScope{}, false
	}
	return LogGroupScope{Target: s.Target, source: s.binding.Source, groups: s.binding.LogGroups, aggregateFields: s.binding.AggregateFields}, true
}

func (s LogScope) ALB() (ALBLogScope, bool) {
	if s.binding.Source.Type != config.SourceAWS || s.binding.ALB == nil {
		return ALBLogScope{}, false
	}
	return ALBLogScope{Target: s.Target, source: s.binding.Source, logs: *s.binding.ALB}, true
}

func (s LogScope) Vercel() (VercelScope, bool) {
	if s.binding.Source.Type != config.SourceVercel {
		return VercelScope{}, false
	}
	return VercelScope{Target: s.Target, source: s.binding.Source, project: s.binding.Project, environment: s.binding.Environment}, true
}

// MetricScope restricts a metrics source to one service. Exactly one of Prometheus,
// Cloudflare and CloudWatch reports true, by source type.
type MetricScope struct {
	Target
	binding *config.MetricBinding
}

func (s MetricScope) Source() *config.Source { return s.binding.Source }
func (s MetricScope) Dialect() api.Dialect   { return s.binding.Dialect() }

func (s MetricScope) Prometheus() (SelectorScope, bool) {
	if s.binding.Source.Type != config.SourcePrometheus {
		return SelectorScope{}, false
	}
	return SelectorScope{Target: s.Target, source: s.binding.Source, selector: s.binding.Selector}, true
}

func (s MetricScope) Cloudflare() (CloudflareScope, bool) {
	if s.binding.Source.Type != config.SourceCloudflare {
		return CloudflareScope{}, false
	}
	return CloudflareScope{Target: s.Target, source: s.binding.Source, script: s.binding.Script, resources: s.binding.CloudflareResources}, true
}

func (s MetricScope) CloudWatch() (CloudWatchMetricScope, bool) {
	if s.binding.Source.Type != config.SourceAWS {
		return CloudWatchMetricScope{}, false
	}
	return CloudWatchMetricScope{
		Target:     s.Target,
		source:     s.binding.Source,
		namespace:  s.binding.Namespace,
		dimensions: s.binding.Dimensions,
	}, true
}

// TraceScope restricts a trace source to one service. Exactly one of Tempo, Cloudflare and Sentry
// reports true, by source type.
type TraceScope struct {
	Target
	binding *config.TraceBinding
}

func (s TraceScope) Source() *config.Source { return s.binding.Source }
func (s TraceScope) Dialect() api.Dialect   { return s.binding.Dialect() }

// ServiceName is the name the backend records spans of this service under.
func (s TraceScope) ServiceName() string { return traceServiceName(s.binding) }

func (s TraceScope) Tempo() (TempoScope, bool) {
	if s.binding.Source.Type != config.SourceTempo {
		return TempoScope{}, false
	}
	return TempoScope{Target: s.Target, source: s.binding.Source, serviceName: s.binding.ServiceName}, true
}

func (s TraceScope) Cloudflare() (CloudflareScope, bool) {
	if s.binding.Source.Type != config.SourceCloudflare {
		return CloudflareScope{}, false
	}
	return CloudflareScope{Target: s.Target, source: s.binding.Source, script: s.binding.Script}, true
}

func (s TraceScope) Sentry() (SentrySpanScope, bool) {
	if s.binding.Source.Type != config.SourceSentry {
		return SentrySpanScope{}, false
	}
	return SentrySpanScope{Target: s.Target, source: s.binding.Source, project: s.binding.Project, environment: s.binding.Environment}, true
}

// traceServiceName is the Tempo service name, the Cloudflare script or the Sentry project slug.
func traceServiceName(b *config.TraceBinding) string {
	switch b.Source.Type {
	case config.SourceCloudflare:
		return b.Script
	case config.SourceSentry:
		return b.Project
	}
	return b.ServiceName
}

// SentrySpanScope restricts the Sentry spans dataset to one project and environment.
type SentrySpanScope struct {
	Target
	source      *config.Source
	project     string
	environment string
}

func (s SentrySpanScope) Source() *config.Source    { return s.source }
func (s SentrySpanScope) Project() string           { return s.project }
func (s SentrySpanScope) SentryEnvironment() string { return s.environment }

// CloudflareScope restricts a Cloudflare account to one Worker script and, for metrics, to
// the account resources bound to the service.
type CloudflareScope struct {
	Target
	source    *config.Source
	script    string
	resources map[telemetry.CloudflareResource]map[string]string
}

func (s CloudflareScope) Source() *config.Source { return s.source }
func (s CloudflareScope) AccountID() string      { return s.source.CloudflareAccountID }
func (s CloudflareScope) Script() string         { return s.script }

// Resources returns a copy of the bound resources of the kind, by name; empty if none are bound.
func (s CloudflareScope) Resources(kind telemetry.CloudflareResource) map[string]string {
	return maps.Clone(s.resources[kind])
}

// VercelScope restricts a Vercel team to one project and one of its environments.
type VercelScope struct {
	Target
	source      *config.Source
	project     string
	environment string
}

func (s VercelScope) Source() *config.Source    { return s.source }
func (s VercelScope) TeamID() string            { return s.source.VercelTeamID }
func (s VercelScope) Project() string           { return s.project }
func (s VercelScope) VercelEnvironment() string { return s.environment }

// WorkloadScope restricts a workloads source to one service. Exactly one of Kubernetes, Nodes,
// ECS and Fly reports true, by the binding's variant.
type WorkloadScope struct {
	Target
	binding *config.WorkloadBinding
}

func (s WorkloadScope) Source() *config.Source { return s.binding.Source }

func (s WorkloadScope) Kubernetes() (KubernetesScope, bool) {
	if s.binding.Source.Type != config.SourceKubernetes || s.binding.Nodes {
		return KubernetesScope{}, false
	}
	return KubernetesScope{Target: s.Target, binding: s.binding}, true
}

func (s WorkloadScope) Nodes() (NodeScope, bool) {
	if s.binding.Source.Type != config.SourceKubernetes || !s.binding.Nodes {
		return NodeScope{}, false
	}
	return NodeScope{Target: s.Target, source: s.binding.Source}, true
}

func (s WorkloadScope) ECS() (ECSScope, bool) {
	if s.binding.Source.Type != config.SourceAWS {
		return ECSScope{}, false
	}
	return ECSScope{Target: s.Target, source: s.binding.Source, cluster: s.binding.Cluster, service: s.binding.ECSService}, true
}

func (s WorkloadScope) Fly() (FlyScope, bool) {
	if s.binding.Source.Type != config.SourceFly {
		return FlyScope{}, false
	}
	return FlyScope{Target: s.Target, source: s.binding.Source, app: s.binding.FlyApp}, true
}

// KubernetesScope restricts a Kubernetes cluster to the objects of one namespace that carry
// all of the service's labels.
type KubernetesScope struct {
	Target
	binding *config.WorkloadBinding
}

func (s KubernetesScope) Source() *config.Source { return s.binding.Source }
func (s KubernetesScope) Namespace() string      { return s.binding.Namespace }

// Labels returns a copy, so callers cannot change the scope.
func (s KubernetesScope) Labels() map[string]string { return maps.Clone(s.binding.Labels) }

// NodeScope opens the nodes of one Kubernetes cluster and their events.
type NodeScope struct {
	Target
	source *config.Source
}

func (s NodeScope) Source() *config.Source { return s.source }

// ECSScope restricts an AWS account to the tasks of one ECS service in one cluster.
type ECSScope struct {
	Target
	source  *config.Source
	cluster string
	service string
}

func (s ECSScope) Source() *config.Source { return s.source }
func (s ECSScope) Cluster() string        { return s.cluster }
func (s ECSScope) ECSService() string     { return s.service }

// FlyScope restricts a Fly.io organization to the Machines of one app.
type FlyScope struct {
	Target
	source *config.Source
	app    string
}

func (s FlyScope) Source() *config.Source { return s.source }
func (s FlyScope) App() string            { return s.app }

// ImageScope restricts an AWS account to the service's ECR repositories.
type ImageScope struct {
	Target
	source       *config.Source
	repositories []string
}

func (s ImageScope) Source() *config.Source { return s.source }

// Repositories returns a copy, so callers cannot change the scope.
func (s ImageScope) Repositories() []string { return slices.Clone(s.repositories) }

// Has reports whether repository is one of the scope's repositories.
func (s ImageScope) Has(repository string) bool { return slices.Contains(s.repositories, repository) }

// AccountScope opens one capability over the whole AWS account of its source, in the source's
// region. The connector limits every read to that account, also where AWS could return others.
type AccountScope struct {
	Target
	source *config.Source
}

func (s AccountScope) Source() *config.Source { return s.source }

// ResourceScope restricts an AWS account to the service's managed resources: RDS clusters,
// instances and parameter groups, ElastiCache replication groups, ACM certificates, Lambda
// functions, EKS clusters and their access entries, load balancers, secrets (metadata only),
// security groups, VPCs, ECR repositories, CloudWatch alarms, Auto Scaling groups and
// CloudWatch Logs log groups (metadata only) and S3 buckets (versioning and lifecycle only). Accessors return copies, so callers cannot change the scope.
type ResourceScope struct {
	Target
	binding *config.ResourceBinding
}

func (s ResourceScope) Source() *config.Source { return s.binding.Source }
func (s ResourceScope) RDSClusters() []string  { return slices.Clone(s.binding.RDSClusters) }
func (s ResourceScope) RDSInstances() []string { return slices.Clone(s.binding.RDSInstances) }
func (s ResourceScope) ElastiCache() []string  { return slices.Clone(s.binding.ElastiCache) }
func (s ResourceScope) Certificates() []string { return slices.Clone(s.binding.Certificates) }
func (s ResourceScope) Lambdas() []string      { return slices.Clone(s.binding.Lambdas) }
func (s ResourceScope) EKSClusters() []string  { return slices.Clone(s.binding.EKSClusters) }

func (s ResourceScope) HasRDSCluster(id string) bool {
	return slices.Contains(s.binding.RDSClusters, id)
}
func (s ResourceScope) HasRDSInstance(id string) bool {
	return slices.Contains(s.binding.RDSInstances, id)
}
func (s ResourceScope) HasElastiCache(id string) bool {
	return slices.Contains(s.binding.ElastiCache, id)
}
func (s ResourceScope) HasCertificate(arn string) bool {
	return slices.Contains(s.binding.Certificates, arn)
}
func (s ResourceScope) HasLambda(name string) bool {
	return slices.Contains(s.binding.Lambdas, name)
}
func (s ResourceScope) HasEKSCluster(name string) bool {
	return slices.Contains(s.binding.EKSClusters, name)
}

func (s ResourceScope) LoadBalancers() []string { return slices.Clone(s.binding.LoadBalancers) }
func (s ResourceScope) RDSClusterParameterGroups() []string {
	return slices.Clone(s.binding.RDSClusterParameterGroups)
}
func (s ResourceScope) RDSParameterGroups() []string {
	return slices.Clone(s.binding.RDSParameterGroups)
}
func (s ResourceScope) EKSAccessEntries() []string  { return slices.Clone(s.binding.EKSAccessEntries) }
func (s ResourceScope) Secrets() []string           { return slices.Clone(s.binding.Secrets) }
func (s ResourceScope) SecurityGroups() []string    { return slices.Clone(s.binding.SecurityGroups) }
func (s ResourceScope) VPCs() []string              { return slices.Clone(s.binding.VPCs) }
func (s ResourceScope) ECRRepositories() []string   { return slices.Clone(s.binding.ECRRepositories) }
func (s ResourceScope) Alarms() []string            { return slices.Clone(s.binding.Alarms) }
func (s ResourceScope) AutoScalingGroups() []string { return slices.Clone(s.binding.AutoScalingGroups) }
func (s ResourceScope) LogGroups() []string         { return slices.Clone(s.binding.LogGroups) }
func (s ResourceScope) S3Buckets() []string         { return slices.Clone(s.binding.S3Buckets) }
func (s ResourceScope) BackupVaults() []string      { return slices.Clone(s.binding.BackupVaults) }

func (s ResourceScope) HasLoadBalancer(arn string) bool {
	return slices.Contains(s.binding.LoadBalancers, arn)
}
func (s ResourceScope) HasRDSClusterParameterGroup(name string) bool {
	return slices.Contains(s.binding.RDSClusterParameterGroups, name)
}
func (s ResourceScope) HasRDSParameterGroup(name string) bool {
	return slices.Contains(s.binding.RDSParameterGroups, name)
}
func (s ResourceScope) HasEKSAccessEntries(cluster string) bool {
	return slices.Contains(s.binding.EKSAccessEntries, cluster)
}
func (s ResourceScope) HasSecret(name string) bool {
	return slices.Contains(s.binding.Secrets, name)
}
func (s ResourceScope) HasSecurityGroup(id string) bool {
	return slices.Contains(s.binding.SecurityGroups, id)
}
func (s ResourceScope) HasVPC(id string) bool {
	return slices.Contains(s.binding.VPCs, id)
}
func (s ResourceScope) HasECRRepository(name string) bool {
	return slices.Contains(s.binding.ECRRepositories, name)
}
func (s ResourceScope) HasAlarm(name string) bool {
	return slices.Contains(s.binding.Alarms, name)
}
func (s ResourceScope) HasAutoScalingGroup(name string) bool {
	return slices.Contains(s.binding.AutoScalingGroups, name)
}
func (s ResourceScope) HasLogGroup(name string) bool {
	return slices.Contains(s.binding.LogGroups, name)
}
func (s ResourceScope) HasS3Bucket(name string) bool {
	return slices.Contains(s.binding.S3Buckets, name)
}
func (s ResourceScope) HasBackupVault(name string) bool {
	return slices.Contains(s.binding.BackupVaults, name)
}

// LogGroupScope restricts an AWS account to the service's CloudWatch log groups.
type LogGroupScope struct {
	Target
	source          *config.Source
	groups          []string
	aggregateFields []string
}

func (s LogGroupScope) Source() *config.Source { return s.source }

// LogGroups returns a copy, so callers cannot change the scope.
func (s LogGroupScope) LogGroups() []string { return slices.Clone(s.groups) }

// AggregateFields returns the field allowlist of an aggregate-only binding as a copy; nil when
// the binding returns events.
func (s LogGroupScope) AggregateFields() []string { return slices.Clone(s.aggregateFields) }

// ALBLogScope restricts an AWS account to the access log files of one load balancer.
type ALBLogScope struct {
	Target
	source *config.Source
	logs   config.ALBLogs
}

func (s ALBLogScope) Source() *config.Source { return s.source }

// Logs returns a copy, so callers cannot change the scope.
func (s ALBLogScope) Logs() config.ALBLogs { return s.logs }

// R2LogScope restricts an R2 bucket to the objects under one key prefix.
type R2LogScope struct {
	Target
	source *config.Source
	logs   config.R2Logs
}

func (s R2LogScope) Source() *config.Source { return s.source }
func (s R2LogScope) Bucket() string         { return s.logs.Bucket }

// Prefix ends with a slash; every key the scope reads starts with it.
func (s R2LogScope) Prefix() string { return s.logs.Prefix }

// CloudWatchMetricScope restricts an AWS account to one metric namespace and the service's
// dimensions.
type CloudWatchMetricScope struct {
	Target
	source     *config.Source
	namespace  string
	dimensions map[string][]string
}

func (s CloudWatchMetricScope) Source() *config.Source { return s.source }
func (s CloudWatchMetricScope) Namespace() string      { return s.namespace }

// Dimensions returns the allowed values of each dimension as a copy, so callers cannot change the
// scope.
func (s CloudWatchMetricScope) Dimensions() map[string][]string {
	out := make(map[string][]string, len(s.dimensions))
	for name, values := range s.dimensions {
		out[name] = slices.Clone(values)
	}
	return out
}

// TempoScope restricts a Tempo source to spans of one resource.service.name.
type TempoScope struct {
	Target
	source      *config.Source
	serviceName string
}

func (s TempoScope) Source() *config.Source { return s.source }
func (s TempoScope) ServiceName() string    { return s.serviceName }

// DataScope restricts a data source to one service: a Contember project stage, or one
// database behind an SQL relay.
type DataScope struct {
	Target
	binding *config.DataBinding
}

func (s DataScope) Source() *config.Source { return s.binding.Source }
func (s DataScope) Dialect() api.Dialect   { return s.binding.Dialect() }

func (s DataScope) Contember() (ContemberScope, bool) {
	if s.binding.Source.Type != config.SourceContember {
		return ContemberScope{}, false
	}
	return ContemberScope{Target: s.Target, binding: s.binding}, true
}

func (s DataScope) SQL() (SQLScope, bool) {
	if s.binding.Source.Type != config.SourceAWS {
		return SQLScope{}, false
	}
	return SQLScope{Target: s.Target, binding: s.binding}, true
}

// SQLScope restricts an aws source to one database, read through one sonda-sql-relay Lambda
// function. The database's read-only role is the primary boundary.
type SQLScope struct {
	Target
	binding *config.DataBinding
}

func (s SQLScope) Source() *config.Source { return s.binding.Source }
func (s SQLScope) Function() string       { return s.binding.SQLFunction }
func (s SQLScope) Database() string       { return s.binding.Database }

// ContemberScope restricts a Contember engine to one project stage, the allowed entities and
// the fields that are allowed and not denied. The API key's role is the primary boundary; this scope
// narrows it further.
type ContemberScope struct {
	Target
	binding *config.DataBinding
}

func (s ContemberScope) Source() *config.Source { return s.binding.Source }
func (s ContemberScope) Project() string        { return s.binding.Project }
func (s ContemberScope) Stage() string          { return s.binding.Stage }

// Entities returns a copy of the allow list; empty allows every entity the role can read.
func (s ContemberScope) Entities() []string { return slices.Clone(s.binding.Entities) }

// Denied reports whether a field is hidden: missing in the entity's allow_fields, or named by
// deny_fields (Entity.field or *.field). The stricter list wins.
func (s ContemberScope) Denied(entity, field string) bool {
	if allowed, ok := s.binding.AllowFields[entity]; ok && !slices.Contains(allowed, field) {
		return true
	}
	return slices.Contains(s.binding.DenyFields, entity+"."+field) || slices.Contains(s.binding.DenyFields, "*."+field)
}

// AllowFields returns a copy of the entity's field allow list; nil opens every field of it.
func (s ContemberScope) AllowFields(entity string) []string {
	return slices.Clone(s.binding.AllowFields[entity])
}

// DenyFields returns a copy of the configured deny list.
func (s ContemberScope) DenyFields() []string { return slices.Clone(s.binding.DenyFields) }
