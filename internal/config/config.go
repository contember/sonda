// Package config loads and validates the Sonda server configuration.
// The YAML file is parsed into raw structs first, then validated into the typed Config.
package config

import (
	"crypto/x509"
	"slices"
	"time"

	"github.com/prometheus/prometheus/model/labels"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/telemetry"
)

type Config struct {
	Server   Server
	Admin    *Admin
	Identity *Identity
	Grafana  *Grafana
	Sources  map[string]*Source
	Projects map[string]*Project
	// Services holds the services of all projects; service names are unique across projects.
	Services map[string]*Service
	Limits   Limits
	Redact   []string
	// Warnings are problems that do not stop the server, such as a credential written into
	// the file. check and serve print them.
	Warnings []string
}

type Server struct {
	Listen   string
	Database string
}

// Admin enables the admin UI under /admin. Without it the UI is not served.
type Admin struct {
	// Token is the break-glass sign-in, empty when only OAuth is configured. Every use is audited.
	Token string
	// OAuth lets people sign in through an OAuth 2.1 authorization server; nil disables it.
	OAuth *AdminOAuth
	// RequestWebhook is a Slack incoming webhook told who requests access to what; empty for none.
	// The URL is a secret. It needs OAuth, whose URL the notice links to.
	RequestWebhook string
}

// AdminOAuth signs people in with the authorization code flow and PKCE. Sonda is a public
// client identified by a client ID metadata document it serves under URL.
type AdminOAuth struct {
	// Issuer is the authorization server's issuer, which serves its RFC 8414 metadata.
	Issuer string
	// URL is the public URL of this Sonda, the base of its client ID, redirect URI and resource.
	URL string
}

// Identity makes Sonda an OIDC issuer of its own workload identity at Issuer, the public
// https URL of this Sonda, so cloud providers can trust Sonda without long-lived credentials.
type Identity struct {
	Issuer string
}

type Grafana struct {
	URL string
}

type SourceType string

const (
	SourceSentry     SourceType = "sentry"
	SourceLoki       SourceType = "loki"
	SourcePrometheus SourceType = "prometheus"
	SourceCloudflare SourceType = "cloudflare"
	SourceAWS        SourceType = "aws"
	SourceTempo      SourceType = "tempo"
	SourceKubernetes SourceType = "kubernetes"
	SourceGrafana    SourceType = "grafana"
	SourceVercel     SourceType = "vercel"
	SourceContember  SourceType = "contember"
	// SourceBetterStack is Better Stack error tracking, read through its Errors and Telemetry APIs.
	SourceBetterStack SourceType = "betterstack"
	// SourceFly is the Fly.io Machines API.
	SourceFly SourceType = "fly"
)

type Source struct {
	Name    string
	Type    SourceType
	URL     string
	Auth    Auth
	Headers map[string]string
	// SentryOrg is set for Sentry sources only.
	SentryOrg string
	// GrafanaDatasourceUID is used only to build Explore links.
	GrafanaDatasourceUID string
	// CloudflareAccountID is set for Cloudflare sources only.
	CloudflareAccountID string
	// R2 is set for Cloudflare sources that read R2 objects.
	R2 *R2Credentials
	// VercelTeamID is set for Vercel sources only.
	VercelTeamID string
	// BetterStackTeamID is the optional team of a Better Stack source, e.g. t123; a token that
	// sees several teams needs it.
	BetterStackTeamID string
	// BetterStackTelemetryURL is where a Better Stack source runs Telemetry queries; URL serves
	// the Errors API.
	BetterStackTelemetryURL string
	// AWS is set for AWS sources only.
	AWS *AWSSource
	// RootCAs verifies the server certificate instead of the system roots when set.
	RootCAs *x509.CertPool
	// ArgoCDNamespace is where a Kubernetes source reads Argo CD Applications; empty for none.
	ArgoCDNamespace string
}

// Origins lists every URL the source is called at, so credentials go to each of them and
// nowhere else.
func (s *Source) Origins() []string {
	var origins []string
	for _, u := range []string{s.URL, s.BetterStackTelemetryURL} {
		if u != "" {
			origins = append(origins, u)
		}
	}
	return origins
}

// R2Credentials are the S3 credentials of an R2 API token, used for the account's R2 endpoint.
type R2Credentials struct {
	AccessKeyID     string
	SecretAccessKey string
	// Endpoint is https://<account_id>.r2.cloudflarestorage.com, derived from the account ID.
	Endpoint string
}

type AWSSource struct {
	Region      string
	Credentials AWSCredentials
	RoleARN     string // optional with the default credential chain; required with the identity
	ExternalID  string // optional, only with RoleARN and the default credential chain
	// MaxScanBytes stops a Logs Insights query that scans more, because scanning is billed.
	MaxScanBytes int64
}

// AWSCredentials selects what an AWS source authenticates with.
type AWSCredentials string

const (
	// AWSDefaultChain uses the default credential chain, then assumes RoleARN when set.
	AWSDefaultChain AWSCredentials = "default"
	// AWSIdentity assumes RoleARN with a token of Sonda's own identity (AssumeRoleWithWebIdentity).
	AWSIdentity AWSCredentials = "identity"
)

type AuthType string

const (
	AuthNone   AuthType = "none"
	AuthBearer AuthType = "bearer"
	AuthBasic  AuthType = "basic"
	// AuthEKS sends an EKS bearer token signed with the credentials of an AWS source.
	AuthEKS AuthType = "eks"
)

type Auth struct {
	Type  AuthType
	Token string
	// TokenFile is read on every request instead of Token, because Kubernetes rotates
	// projected service account tokens. It is set only for in-cluster Kubernetes sources.
	TokenFile string
	Username  string
	Password  string
	// EKS is set for eks auth only.
	EKS *EKSAuth
}

// EKSAuth authenticates to the Kubernetes API of an EKS cluster, directly or through its
// service proxy, as the IAM principal of an AWS source.
type EKSAuth struct {
	Cluster string
	// AWS is the aws source whose credentials sign the token; its region is the cluster's.
	AWS *Source
}

// Project groups the services of one product. Identities are granted access per project, so
// a grant covers every service of the project that configures the granted capability.
type Project struct {
	Name        string
	Description string
	Services    map[string]*Service
}

// Offers reports whether any service of the project configures the capability in the environment.
func (p *Project) Offers(env string, capability api.Capability) bool {
	for _, svc := range p.Services {
		if e, ok := svc.Environments[env]; ok && slices.Contains(e.Capabilities(), capability) {
			return true
		}
	}
	return false
}

type Service struct {
	Name         string
	Project      *Project
	Description  string
	Repository   string
	Environments map[string]*Environment
	Signals      map[string]Signal
}

// Signal is a named metrics query stored in the service's metrics dialect, without scope.
type Signal struct {
	Dialect api.Dialect
	Query   string // PromQL, or the JSON of a structured metric query
}

type Environment struct {
	Name      string
	Errors    *ErrorBinding
	Logs      *LogBinding
	Metrics   *MetricBinding
	Traces    *TraceBinding
	Workloads *WorkloadBinding
	Images    *ImageBinding
	Resources *ResourceBinding
	Alerts    *AlertBinding
	Workflows *WorkflowBinding
	Data      *DataBinding
	Audit     *AccountBinding
	Costs     *AccountBinding
}

// AccountBinding binds a capability that reads the whole AWS account of its source, in the
// source's region, e.g. its GuardDuty findings and CloudTrail events, or its costs.
type AccountBinding struct {
	Source *Source
}

// WorkflowBinding scopes a Cloudflare account to the Workflows whose Worker script is Script.
type WorkflowBinding struct {
	Source *Source
	Script string
}

// AlertBinding scopes the alerts and rules of a Prometheus-compatible ruler (Prometheus, Mimir,
// or Grafana-managed alerting), and of LokiRuler when set, to those whose labels match Selector.
type AlertBinding struct {
	Source   *Source
	Selector *Selector
	// LokiRuler is a loki source whose ruler evaluates the service's log alerts; nil without one.
	LokiRuler *Source
}

// ErrorBinding scopes an error source to one service: Project (sentry) or Application
// (betterstack), and the environment the SDK reports.
type ErrorBinding struct {
	Source      *Source
	Project     string
	Application string
	Environment string
	// Query holds Sentry search terms ANDed with every issue and event search, for services
	// that share a project, e.g. "server_name:engine-e0-*". Empty when the project is the scope.
	Query string
}

func (b *ErrorBinding) Dialect() api.Dialect {
	switch b.Source.Type {
	case SourceSentry:
		return api.DialectSentrySearch
	case SourceBetterStack:
		return api.DialectBetterStackSearch
	}
	return ""
}

// Selector is a label selector that scopes a Loki or Prometheus source. Matchers always
// contain an = or =~ matcher that rejects the empty value, so the scope is never "everything".
type Selector struct {
	Text     string
	Matchers []*labels.Matcher
}

// LogBinding scopes a log source to one service. Exactly one variant is set, by source type:
// Selector (loki), Script or R2 (cloudflare), LogGroups or ALB (aws), Project with Environment
// (vercel).
type LogBinding struct {
	Source   *Source
	Selector *Selector
	// Read bounds what one query reads; set for loki only.
	Read      LogReadLimits
	Script    string
	LogGroups []string
	// AggregateFields makes a LogGroups binding aggregate-only: queries must have a stats stage
	// and may reference only these fields and @timestamp. A "*" segment stands for one array
	// index, as in labels.*.name. Empty for a binding that returns events.
	AggregateFields []string
	ALB             *ALBLogs
	R2              *R2Logs
	Project         string
	Environment     string
}

// LogReadLimits bounds the time of logs one query reads from a store that scans every line of
// the range: the time range plus the "[...]" window, for each stream selector.
type LogReadLimits struct {
	// MaxRange refuses a query that reads more.
	MaxRange time.Duration
	// HeavyRange makes a query that reads more heavy; an identity runs one heavy query at a time.
	HeavyRange time.Duration
}

// ALBLogs locates the access logs one Application Load Balancer writes to S3.
type ALBLogs struct {
	Bucket string
	// Prefix is the bucket prefix the load balancer was configured with, without slashes at
	// either end; empty for none.
	Prefix       string
	LoadBalancer string // the ARN
	Account      string
	Region       string
	// FileID names the load balancer in the log file names, e.g. app.my-alb.50dc6c495c0c9188.
	FileID string
}

// R2Logs locates the objects under one key prefix of an R2 bucket, one log per object.
type R2Logs struct {
	Bucket string
	// Prefix is not empty, has no leading slash and ends with a slash.
	Prefix string
}

func (b *LogBinding) Dialect() api.Dialect {
	switch b.Source.Type {
	case SourceLoki:
		return api.DialectLogQL
	case SourceCloudflare:
		if b.R2 != nil {
			return api.DialectR2Object
		}
		return api.DialectCloudflareQuery
	case SourceAWS:
		if b.ALB != nil {
			return api.DialectALBAccessLog
		}
		return api.DialectLogsInsights
	case SourceVercel:
		return api.DialectVercelKQL
	}
	return ""
}

// MetricBinding scopes a metrics source to one service. Exactly one variant is set, by source
// type: Selector (prometheus), Script with optional CloudflareResources (cloudflare),
// Namespace with Dimensions (aws).
type MetricBinding struct {
	Source   *Source
	Selector *Selector
	Script   string
	// CloudflareResources maps resource names to IDs per kind; kinds without resources are absent.
	CloudflareResources map[telemetry.CloudflareResource]map[string]string
	Namespace           string
	// Dimensions maps each dimension to its allowed values; a metric is read once per
	// combination of them. Empty for a custom namespace bound as a whole.
	Dimensions map[string][]string
}

func (b *MetricBinding) Dialect() api.Dialect {
	switch b.Source.Type {
	case SourcePrometheus:
		return api.DialectPromQL
	case SourceCloudflare:
		return api.DialectCloudflareMetric
	case SourceAWS:
		return api.DialectCloudWatchMetric
	}
	return ""
}

// TraceBinding scopes a trace source to one service. Exactly one variant is set, by source
// type: ServiceName (tempo, resource.service.name), Script (cloudflare).
// TraceBinding scopes a trace source to one service. Exactly one variant is set, by source
// type: ServiceName (tempo), Script (cloudflare), Project with Environment (sentry).
type TraceBinding struct {
	Source      *Source
	ServiceName string
	Script      string
	Project     string
	Environment string
}

func (b *TraceBinding) Dialect() api.Dialect {
	switch b.Source.Type {
	case SourceTempo:
		return api.DialectTraceQL
	case SourceCloudflare:
		return api.DialectCloudflareQuery
	case SourceSentry:
		return api.DialectSentrySearch
	}
	return ""
}

// WorkloadBinding scopes a workloads source to one service. Exactly one variant is set:
// Namespace with Labels (kubernetes: the pods and ReplicaSets in Namespace that carry all of
// Labels), Nodes (kubernetes: the cluster's nodes), Cluster with ECSService (aws: the tasks of
// one ECS service), FlyApp (fly: the Machines of one app).
type WorkloadBinding struct {
	Source     *Source
	Namespace  string
	Labels     map[string]string
	Nodes      bool
	Cluster    string
	ECSService string
	FlyApp     string
}

// ImageBinding scopes an AWS account to the images of the service's ECR repositories, in the
// source's region.
type ImageBinding struct {
	Source       *Source
	Repositories []string
}

// ResourceBinding scopes an AWS account to the managed resources of one service, in the
// source's region. Lists hold exact identifiers; Certificates and LoadBalancers hold ARNs.
type ResourceBinding struct {
	Source       *Source
	RDSClusters  []string
	RDSInstances []string
	ElastiCache  []string
	Certificates []string
	Lambdas      []string
	EKSClusters  []string
	// LoadBalancers are ARNs of Application or Network Load Balancers.
	LoadBalancers []string
	// RDSClusterParameterGroups and RDSParameterGroups name parameter groups whose values are read.
	RDSClusterParameterGroups []string
	RDSParameterGroups        []string
	// EKSAccessEntries names EKS clusters whose access entries are read.
	EKSAccessEntries []string
	// Secrets names Secrets Manager secrets whose metadata (never the value) is read.
	Secrets           []string
	SecurityGroups    []string
	VPCs              []string
	ECRRepositories   []string
	Alarms            []string
	AutoScalingGroups []string
	// LogGroups names CloudWatch Logs log groups whose metadata (never their events) is read.
	LogGroups []string
	// S3Buckets names S3 buckets whose versioning and lifecycle (never their objects) are read.
	S3Buckets []string
	// BackupVaults names AWS Backup vaults whose recovery points and jobs are read.
	BackupVaults []string
}

// DataBinding scopes a data source to one service. Exactly one variant is set, by source type:
// a Contember project stage with an optional Entities allow list, AllowFields and DenyFields
// ("Entity.field" or "*.field") (contember); one Database served by the sonda-sql-relay Lambda function
// SQLFunction in the source's account and region (aws).
type DataBinding struct {
	Source   *Source
	Project  string
	Stage    string
	Entities []string
	// AllowFields lists the readable fields of an entity in Entities. An entity without an entry
	// opens every field, also one added later. DenyFields still applies to a listed field.
	AllowFields map[string][]string
	DenyFields  []string
	SQLFunction string
	Database    string
}

func (b *DataBinding) Dialect() api.Dialect {
	if b.Source.Type == SourceAWS {
		return api.DialectPostgresSQL
	}
	return api.DialectContemberGraphQL
}

func (e *Environment) Capabilities() []api.Capability {
	var caps []api.Capability
	if e.Errors != nil {
		caps = append(caps, api.CapabilityErrors)
	}
	if e.Logs != nil {
		caps = append(caps, api.CapabilityLogs)
	}
	if e.Metrics != nil {
		caps = append(caps, api.CapabilityMetrics)
	}
	if e.Traces != nil {
		caps = append(caps, api.CapabilityTraces)
	}
	if e.Workloads != nil {
		caps = append(caps, api.CapabilityWorkloads)
	}
	if e.Images != nil {
		caps = append(caps, api.CapabilityImages)
	}
	if e.Resources != nil {
		caps = append(caps, api.CapabilityResources)
	}
	if e.Alerts != nil {
		caps = append(caps, api.CapabilityAlerts)
	}
	if e.Workflows != nil {
		caps = append(caps, api.CapabilityWorkflows)
	}
	if e.Data != nil {
		caps = append(caps, api.CapabilityData)
	}
	if e.Audit != nil {
		caps = append(caps, api.CapabilityAudit)
	}
	if e.Costs != nil {
		caps = append(caps, api.CapabilityCosts)
	}
	return caps
}

type Limits struct {
	MaxRange          time.Duration
	MaxLogLines       int
	MaxResponseBytes  int
	QueryTimeout      time.Duration
	ConcurrentQueries int
	RequestsPerMinute int
	// MaxMetricPoints bounds the points per series of a metric or LogQL range query: a step
	// finer than range/MaxMetricPoints is refused.
	MaxMetricPoints int
	// LogRead is the default of the loki bindings that set no limits of their own. It has no
	// per-identity overrides.
	LogRead LogReadLimits
	// Data limits apply to data queries. They have no per-identity overrides.
	DataMaxRows       int
	DataMaxDepth      int
	DataMaxFields     int
	DataMaxQueryBytes int
}

// MetricPointsCeiling is the highest max_metric_points: Prometheus and Loki refuse range
// queries of more than 11,000 points per series.
const MetricPointsCeiling = 11000

var DefaultLimits = Limits{
	MaxRange:          7 * 24 * time.Hour,
	MaxLogLines:       500,
	MaxResponseBytes:  64 * 1024,
	QueryTimeout:      30 * time.Second,
	ConcurrentQueries: 4,
	RequestsPerMinute: 60,
	MaxMetricPoints:   60,
	LogRead:           LogReadLimits{MaxRange: 3 * time.Hour, HeavyRange: 2 * time.Hour},
	DataMaxRows:       500,
	DataMaxDepth:      5,
	DataMaxFields:     200,
	DataMaxQueryBytes: 16 * 1024,
}
