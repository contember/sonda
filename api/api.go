// Package api defines the HTTP API contract shared by sonda-server and the sonda CLI.
// It must stay free of server dependencies, so the CLI stays small.
package api

import (
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
)

type Response[T any] struct {
	Data T    `json:"data"`
	Meta Meta `json:"meta"`
}

type Meta struct {
	Service     string      `json:"service,omitempty"`
	Environment string      `json:"environment,omitempty"`
	Range       *TimeRange  `json:"range,omitempty"`
	Sources     []SourceRef `json:"sources,omitempty"`
	Truncated   bool        `json:"truncated,omitempty"`
	Sampled     bool        `json:"sampled,omitempty"`
	ResultID    string      `json:"resultId,omitempty"`
	// Untrusted lists JSON paths of fields that carry raw telemetry.
	Untrusted []string `json:"untrusted,omitempty"`
}

type TimeRange struct {
	From time.Time `json:"from"`
	To   time.Time `json:"to"`
}

// SourceRef points a human to the upstream data. URL is empty when no link can be built.
type SourceRef struct {
	Kind  string `json:"kind"`
	URL   string `json:"url,omitempty"`
	Query string `json:"query,omitempty"`
}

type ErrorResponse struct {
	Error ErrorBody `json:"error"`
}

type ErrorBody struct {
	Code    ErrorCode `json:"code"`
	Message string    `json:"message"`
	// Reason narrows the code from a fixed set, so a caller can store it without parsing the
	// message. Only the handshake and JWKS endpoints set it so far.
	Reason ErrorReason `json:"reason,omitempty"`
}

type ErrorReason string

const (
	ReasonDNSFailed       ErrorReason = "dns_failed"
	ReasonNotPublic       ErrorReason = "not_public"
	ReasonConnectFailed   ErrorReason = "connect_failed"
	ReasonHandshakeFailed ErrorReason = "handshake_failed"
	ReasonTimeout         ErrorReason = "timeout"
	ReasonTooLarge        ErrorReason = "too_large"
	ReasonNotJSON         ErrorReason = "not_json"
	ReasonNotJWKS         ErrorReason = "not_jwks"
	ReasonBadKey          ErrorReason = "bad_key"
)

// ReasonStatus is the reason for an HTTP answer other than 200: status_<code>.
func ReasonStatus(code int) ErrorReason {
	return ErrorReason("status_" + strconv.Itoa(code))
}

type ErrorCode string

const (
	CodeUnauthenticated ErrorCode = "unauthenticated"
	CodeNotFound        ErrorCode = "not_found"
	CodeInvalidRequest  ErrorCode = "invalid_request"
	CodeInvalidQuery    ErrorCode = "invalid_query"
	CodeLimitExceeded   ErrorCode = "limit_exceeded"
	CodeRateLimited     ErrorCode = "rate_limited"
	CodeUpstreamError   ErrorCode = "upstream_error"
	CodeTimeout         ErrorCode = "timeout"
	CodeInternal        ErrorCode = "internal"
)

type Capability string

const (
	CapabilityErrors    Capability = "errors"
	CapabilityLogs      Capability = "logs"
	CapabilityMetrics   Capability = "metrics"
	CapabilityTraces    Capability = "traces"
	CapabilityWorkloads Capability = "workloads"
	CapabilityImages    Capability = "images"
	CapabilityResources Capability = "resources"
	CapabilityAlerts    Capability = "alerts"
	CapabilityWorkflows Capability = "workflows"
	CapabilityData      Capability = "data"
	// CapabilityAudit reads an AWS account's GuardDuty findings and CloudTrail events. They name
	// people and their addresses, so only a grant naming it opens it, never the * capability.
	CapabilityAudit Capability = "audit"
	// CapabilityCosts reads an AWS account's Cost Explorer costs and budgets. Cost data is
	// account-wide and each read is billed, so only a grant naming it opens it.
	CapabilityCosts Capability = "costs"
	// CapabilityHandshake reads the TLS or SSH handshake or the JWKS of a public host. It
	// belongs to no service, so it is not in Capabilities, and only a grant naming it opens it.
	CapabilityHandshake Capability = "handshake"
	// CapabilityDashboards reads the panels and query text of Grafana dashboards, never their
	// data. Like handshake it belongs to no service and only a grant naming it opens it.
	CapabilityDashboards Capability = "dashboards"
)

// Capabilities lists every capability in display order.
var Capabilities = []Capability{CapabilityErrors, CapabilityLogs, CapabilityMetrics, CapabilityTraces, CapabilityWorkloads, CapabilityImages, CapabilityResources, CapabilityAlerts, CapabilityWorkflows, CapabilityData, CapabilityAudit, CapabilityCosts}

func ParseCapability(s string) (Capability, error) {
	if c := Capability(s); slices.Contains(Capabilities, c) {
		return c, nil
	}
	return "", fmt.Errorf("unknown capability %q (expected errors, logs, metrics, traces, workloads, images, resources, alerts, workflows, data, audit or costs)", s)
}

// Dialect names the query language of a native query endpoint.
type Dialect string

const (
	DialectLogQL            Dialect = "logql"
	DialectPromQL           Dialect = "promql"
	DialectTraceQL          Dialect = "traceql"
	DialectCloudflareQuery  Dialect = "cloudflare-query"
	DialectCloudflareMetric Dialect = "cloudflare-metric"
	DialectLogsInsights     Dialect = "logs-insights"
	DialectCloudWatchMetric Dialect = "cloudwatch-metric"
	DialectSentrySearch     Dialect = "sentry-search"
	DialectVercelKQL        Dialect = "vercel-kql"
	DialectContemberGraphQL Dialect = "contember-graphql"
	DialectALBAccessLog     Dialect = "alb-access-log"
	// DialectBetterStackSearch is the text Better Stack matches as a substring of an error's
	// type or message.
	DialectBetterStackSearch Dialect = "betterstack-search"
	DialectR2Object          Dialect = "r2-object"
	// DialectPostgresSQL is one read-only PostgreSQL SELECT, WITH or EXPLAIN statement.
	DialectPostgresSQL Dialect = "postgres-sql"
)

// BackendInfo tells the agent which source type serves a capability and which query dialect
// its native query endpoint accepts; for errors, the syntax of the search query.
type BackendInfo struct {
	Source  string  `json:"source"`
	Dialect Dialect `json:"dialect,omitempty"`
	// AggregateFields is set for an aggregate-only logs binding: queries must aggregate with
	// stats and may reference only these fields and @timestamp. A "*" segment stands for one
	// array index, as in labels.*.name.
	AggregateFields []string `json:"aggregateFields,omitempty"`
}

// Window selects an environment and a time range. Since is a duration like "1h" or "7d"
// relative to To (or now). From/To take precedence over Since.
type Window struct {
	Environment string     `json:"env,omitempty"`
	From        *time.Time `json:"from,omitempty"`
	To          *time.Time `json:"to,omitempty"`
	Since       string     `json:"since,omitempty"`
}

type ServiceSummary struct {
	Name         string   `json:"name"`
	Project      string   `json:"project"`
	Description  string   `json:"description,omitempty"`
	Environments []string `json:"environments"`
	// Capabilities are granted in at least one environment; describe shows them per environment.
	Capabilities []CapabilitySummary `json:"capabilities"`
}

type CapabilitySummary struct {
	Name Capability `json:"name"`
	// Sources are the source types serving the capability across environments, e.g. loki.
	Sources []string `json:"sources"`
}

type ServiceDetail struct {
	Name         string              `json:"name"`
	Project      string              `json:"project"`
	Description  string              `json:"description,omitempty"`
	Repository   string              `json:"repository,omitempty"`
	Environments []EnvironmentDetail `json:"environments"`
	Signals      []string            `json:"signals,omitempty"`
}

type EnvironmentDetail struct {
	Name         string                     `json:"name"`
	Capabilities []Capability               `json:"capabilities"`
	Backends     map[Capability]BackendInfo `json:"backends,omitempty"`
}

type Issue struct {
	ID      string `json:"id"`
	ShortID string `json:"shortId"`
	Title   string `json:"title"`
	Culprit string `json:"culprit,omitempty"`
	Level   string `json:"level,omitempty"`
	// Count and Users cover the requested range.
	Count     int64     `json:"count"`
	Users     int64     `json:"users"`
	FirstSeen time.Time `json:"firstSeen"`
	LastSeen  time.Time `json:"lastSeen"`
	// New is true when the issue was first seen inside the requested range.
	New  bool   `json:"new"`
	Link string `json:"link,omitempty"`
}

type IssueDetail struct {
	Issue       Issue  `json:"issue"`
	LatestEvent *Event `json:"latestEvent,omitempty"`
}

type Event struct {
	ID         string            `json:"id"`
	Timestamp  time.Time         `json:"timestamp"`
	Message    string            `json:"message,omitempty"`
	Release    string            `json:"release,omitempty"`
	TraceID    string            `json:"traceId,omitempty"`
	Tags       map[string]string `json:"tags,omitempty"`
	Exceptions []Exception       `json:"exceptions,omitempty"`
}

type Exception struct {
	Type  string `json:"type"`
	Value string `json:"value,omitempty"`
	// Frames are newest first. Library frames are omitted when in-app frames exist.
	Frames []Frame `json:"frames,omitempty"`
}

type Frame struct {
	File     string `json:"file,omitempty"`
	Function string `json:"function,omitempty"`
	Line     int    `json:"line,omitempty"`
	Column   int    `json:"column,omitempty"`
	InApp    bool   `json:"inApp"`
}

type Release struct {
	Version    string    `json:"version"`
	Created    time.Time `json:"created"`
	LastDeploy *Deploy   `json:"lastDeploy,omitempty"`
}

type Deploy struct {
	Environment string    `json:"environment"`
	Finished    time.Time `json:"finished"`
}

type LogSearchRequest struct {
	Window
	// Contains adds case-sensitive line filters (|= "...").
	Contains []string `json:"contains,omitempty"`
	// Where adds field conditions, `field=value` or `field!=value`, combined by AND.
	Where []string `json:"where,omitempty"`
	// Pipeline is a LogQL pipeline appended after the service selector, e.g. `| json | level="error"`.
	// Only Loki sources accept it.
	Pipeline string `json:"pipeline,omitempty"`
	// Limit caps the number of sampled lines used for grouping.
	Limit int `json:"limit,omitempty"`
}

type LogSearchResult struct {
	Query string `json:"query"`
	// Total is the number of matching lines in the range: exact for Loki and CloudWatch, weighted
	// by sampling for Cloudflare, exact for Vercel up to a cap.
	Total int64 `json:"total"`
	// TotalLowerBound is true when the source stopped counting, so there are more than Total.
	TotalLowerBound bool `json:"totalLowerBound,omitempty"`
	SampleSize      int  `json:"sampleSize"`
	// SampleRange is the time span of the sampled lines, which are the newest matches.
	SampleRange *TimeRange `json:"sampleRange,omitempty"`
	Groups      []LogGroup `json:"groups"`
	// Ungrouped counts sampled lines too short or too long to cluster.
	Ungrouped int `json:"ungrouped"`
}

type LogGroup struct {
	Index   int    `json:"index"`
	Pattern string `json:"pattern"`
	// SampleCount is the number of sampled lines in the group.
	SampleCount int `json:"sampleCount"`
	// EstimatedCount extrapolates SampleCount to Total.
	EstimatedCount int64     `json:"estimatedCount"`
	Example        string    `json:"example"`
	FirstSeen      time.Time `json:"firstSeen"`
	LastSeen       time.Time `json:"lastSeen"`
}

type LogQueryRequest struct {
	Window
	Query string `json:"query"`
	Limit int    `json:"limit,omitempty"`
	// Step applies to metric LogQL queries, e.g. "1m".
	Step string `json:"step,omitempty"`
}

type LogQueryResult struct {
	Query string `json:"query"`
	// Streams holds the label sets; each line refers to one by index.
	Streams []map[string]string `json:"streams,omitempty"`
	Lines   []LogLine           `json:"lines,omitempty"`
	Series  []Series            `json:"series,omitempty"`
}

type LogLine struct {
	Time   time.Time `json:"time"`
	Stream int       `json:"stream"`
	Line   string    `json:"line"`
}

type LogFields struct {
	Labels []LogLabel `json:"labels"`
	Fields []LogField `json:"fields,omitempty"`
}

type LogLabel struct {
	Name   string   `json:"name"`
	Values []string `json:"values"`
	// MoreValues is true when Values was cut.
	MoreValues bool `json:"moreValues,omitempty"`
}

type LogField struct {
	Name        string   `json:"name"`
	Type        string   `json:"type,omitempty"`
	Cardinality int      `json:"cardinality,omitempty"`
	Parsers     []string `json:"parsers,omitempty"`
}

type MetricQueryRequest struct {
	Window
	Query string `json:"query"`
	Step  string `json:"step,omitempty"`
}

type MetricResult struct {
	Query  string   `json:"query"`
	Step   string   `json:"step"`
	Series []Series `json:"series"`
}

type Series struct {
	Labels  map[string]string `json:"labels"`
	Summary SeriesSummary     `json:"summary"`
	Points  []Point           `json:"points,omitempty"`
}

// SeriesSummary is computed over finite values only. Pointer fields are nil when the
// series has no finite value.
type SeriesSummary struct {
	Count int      `json:"count"`
	Min   *float64 `json:"min,omitempty"`
	Max   *float64 `json:"max,omitempty"`
	Avg   *float64 `json:"avg,omitempty"`
	First *float64 `json:"first,omitempty"`
	Last  *float64 `json:"last,omitempty"`
}

// Point is encoded as [unixSeconds, value]. NaN and infinite values encode as null,
// because JSON has no representation for them.
type Point struct {
	Time  int64
	Value float64
}

func (p Point) MarshalJSON() ([]byte, error) {
	if math.IsNaN(p.Value) || math.IsInf(p.Value, 0) {
		return json.Marshal([]any{p.Time, nil})
	}
	return json.Marshal([]any{p.Time, p.Value})
}

func (p *Point) UnmarshalJSON(data []byte) error {
	var raw [2]*float64
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	if raw[0] == nil {
		return fmt.Errorf("point without timestamp")
	}
	p.Time = int64(*raw[0])
	p.Value = math.NaN()
	if raw[1] != nil {
		p.Value = *raw[1]
	}
	return nil
}

type MetricInfo struct {
	Name string `json:"name"`
	Type string `json:"type,omitempty"`
	Help string `json:"help,omitempty"`
}

type Overview struct {
	Releases  *OverviewPart[[]Release]        `json:"releases,omitempty"`
	Issues    *OverviewPart[[]Issue]          `json:"issues,omitempty"`
	Signals   []SignalOverview                `json:"signals,omitempty"`
	Workloads *OverviewPart[*WorkloadSummary] `json:"workloads,omitempty"`
	Alerts    *OverviewPart[[]Alert]          `json:"alerts,omitempty"`
}

// OverviewPart carries either items or the error that prevented loading them, so one
// failing source does not fail the whole overview.
type OverviewPart[T any] struct {
	Items T      `json:"items"`
	Error string `json:"error,omitempty"`
}

type SignalOverview struct {
	Name   string           `json:"name"`
	Series []LabeledSummary `json:"series,omitempty"`
	Error  string           `json:"error,omitempty"`
}

type LabeledSummary struct {
	Labels  map[string]string `json:"labels"`
	Summary SeriesSummary     `json:"summary"`
}

type TraceSearchRequest struct {
	Window
	MinDuration string `json:"minDuration,omitempty"` // e.g. "500ms"
	MaxDuration string `json:"maxDuration,omitempty"`
	// Errors keeps only traces with an error span of the service.
	Errors bool `json:"errors,omitempty"`
	// Name keeps spans whose name contains the text.
	Name string `json:"name,omitempty"`
	// Where filters span attributes, `field=value` or `field!=value`, combined by AND.
	Where []string `json:"where,omitempty"`
	Limit int      `json:"limit,omitempty"`
}

type TraceQueryRequest struct {
	Window
	Query string `json:"query"`
	Limit int    `json:"limit,omitempty"`
}

type TraceSearchResult struct {
	Query  string         `json:"query"`
	Traces []TraceSummary `json:"traces"`
}

type TraceSummary struct {
	TraceID     string    `json:"traceId"`
	RootService string    `json:"rootService,omitempty"`
	RootName    string    `json:"rootName,omitempty"`
	Start       time.Time `json:"start"`
	DurationMs  float64   `json:"durationMs"`
	SpanCount   int       `json:"spanCount,omitempty"`
	ErrorCount  int       `json:"errorCount,omitempty"`
	Matched     []Span    `json:"matched,omitempty"`
}

type Trace struct {
	TraceID  string   `json:"traceId"`
	Services []string `json:"services"`
	// Spans are ordered depth-first from the roots, children by start time.
	Spans []Span `json:"spans"`
}

// Span of a trace. Granted is false for spans of services the identity cannot see; such
// spans keep only identifiers, service, timing and status.
type Span struct {
	SpanID        string            `json:"spanId"`
	ParentID      string            `json:"parentId,omitempty"`
	Depth         int               `json:"depth"`
	Service       string            `json:"service"`
	Granted       bool              `json:"granted"`
	Name          string            `json:"name,omitempty"`
	Kind          string            `json:"kind,omitempty"`
	Start         time.Time         `json:"start"`
	DurationMs    float64           `json:"durationMs"`
	Status        string            `json:"status,omitempty"`
	StatusMessage string            `json:"statusMessage,omitempty"`
	Attributes    map[string]string `json:"attributes,omitempty"`
	Events        []SpanEvent       `json:"events,omitempty"`
}

type SpanEvent struct {
	Time       time.Time         `json:"time"`
	Name       string            `json:"name"`
	Attributes map[string]string `json:"attributes,omitempty"`
}

type ResultPage struct {
	Kind       string              `json:"kind"`
	Group      *int                `json:"group,omitempty"`
	Total      int                 `json:"total"`
	Offset     int                 `json:"offset"`
	NextOffset *int                `json:"nextOffset,omitempty"`
	Streams    []map[string]string `json:"streams,omitempty"`
	Lines      []LogLine           `json:"lines"`
}

// Workloads is the current state of the service's pods and rollouts, and the events of its
// objects in the requested range.
type Workloads struct {
	Pods []Pod `json:"pods"`
	// StoppedTasks are the ECS tasks that stopped recently, newest first, whatever the range. ECS
	// keeps them for about an hour. Nil on other platforms.
	StoppedTasks []StoppedTask `json:"stoppedTasks,omitzero"`
	// Rollouts are the service's ReplicaSets, newest first.
	Rollouts []Rollout `json:"rollouts"`
	// Events are newest first; repeated events are counted, not listed.
	Events []WorkloadEvent `json:"events"`
	// Nodes are set only for a binding of a cluster's nodes; it has no pods or rollouts.
	Nodes []Node `json:"nodes,omitempty"`
}

type Pod struct {
	Name  string `json:"name"`
	Phase string `json:"phase"`
	Ready bool   `json:"ready"`
	// Restarts sums the container restarts since the pod was created.
	Restarts   int         `json:"restarts"`
	Owner      string      `json:"owner,omitempty"` // e.g. ReplicaSet/engine-api-7d9f
	Node       string      `json:"node,omitempty"`
	Started    *time.Time  `json:"started,omitempty"`
	Reason     string      `json:"reason,omitempty"` // e.g. Evicted
	Containers []Container `json:"containers"`
}

// StoppedTask is an ECS task that stopped or is stopping.
type StoppedTask struct {
	Name     string     `json:"name"`
	Phase    string     `json:"phase"`              // STOPPED, or e.g. DEPROVISIONING while it stops
	Owner    string     `json:"owner,omitempty"`    // e.g. Deployment/ecs-svc/123
	Revision string     `json:"revision,omitempty"` // task definition family:revision
	Started  *time.Time `json:"started,omitempty"`
	// Stopped is absent until the task has stopped.
	Stopped *time.Time `json:"stopped,omitempty"`
	// StopCode is the ECS code, e.g. EssentialContainerExited or ServiceSchedulerInitiated.
	StopCode   string             `json:"stopCode,omitempty"`
	Reason     string             `json:"reason,omitempty"`
	Containers []StoppedContainer `json:"containers"`
}

type StoppedContainer struct {
	Name string `json:"name"`
	// ExitCode is absent when the container never ran or ECS reports none.
	ExitCode *int   `json:"exitCode,omitempty"`
	Reason   string `json:"reason,omitempty"` // e.g. OutOfMemoryError: …
}

type Container struct {
	Name  string `json:"name"`
	Image string `json:"image"`
	// Digest is the manifest digest of the image the container runs (sha256:…), resolved by the
	// runtime even when Image names a tag. Empty until the image is pulled.
	Digest   string `json:"digest,omitempty"`
	Ready    bool   `json:"ready"`
	Restarts int    `json:"restarts"`
	// State is running, waiting or terminated; Reason explains waiting and terminated states.
	State           string       `json:"state"`
	Reason          string       `json:"reason,omitempty"`
	Message         string       `json:"message,omitempty"`
	LastTermination *Termination `json:"lastTermination,omitempty"`
	// Usage is the current use reported by the cluster's metrics API; absent without one.
	Usage *Usage `json:"usage,omitempty"`
}

// Usage is the CPU and memory a container or node uses now.
type Usage struct {
	CPUMillicores int64 `json:"cpuMillicores"`
	MemoryBytes   int64 `json:"memoryBytes"`
}

// Node is a node of a Kubernetes cluster.
type Node struct {
	Name          string    `json:"name"`
	Ready         bool      `json:"ready"`
	Unschedulable bool      `json:"unschedulable,omitempty"`
	Created       time.Time `json:"created"`
	// Problems are the conditions that are not in their healthy state, e.g. MemoryPressure or
	// Ready=False, with their reason.
	Problems         []string          `json:"problems,omitempty"`
	InstanceType     string            `json:"instanceType,omitempty"`
	Zone             string            `json:"zone,omitempty"`
	NodeGroup        string            `json:"nodeGroup,omitempty"`
	CapacityType     string            `json:"capacityType,omitempty"`
	KubeletVersion   string            `json:"kubeletVersion"`
	OSImage          string            `json:"osImage,omitempty"`
	ContainerRuntime string            `json:"containerRuntime,omitempty"`
	Allocatable      map[string]string `json:"allocatable,omitempty"`
	Taints           []string          `json:"taints,omitempty"`
	Usage            *Usage            `json:"usage,omitempty"`
}

type Termination struct {
	Reason   string    `json:"reason,omitempty"` // e.g. OOMKilled, Error
	ExitCode int       `json:"exitCode"`
	Finished time.Time `json:"finished"`
	Message  string    `json:"message,omitempty"`
}

type Rollout struct {
	Name          string    `json:"name"`
	Owner         string    `json:"owner,omitempty"` // e.g. Deployment/engine-api
	Revision      string    `json:"revision,omitempty"`
	Images        []string  `json:"images"`
	Created       time.Time `json:"created"`
	Replicas      int       `json:"replicas"`
	ReadyReplicas int       `json:"readyReplicas"`
	// State is the rollout state of an ECS deployment: COMPLETED, IN_PROGRESS or FAILED.
	State string `json:"state,omitempty"`
}

type WorkloadEvent struct {
	Type      string    `json:"type"` // Normal or Warning
	Reason    string    `json:"reason"`
	Object    string    `json:"object"` // e.g. Pod/engine-api-7d9f-x2k4p
	Message   string    `json:"message"`
	Count     int       `json:"count"`
	FirstSeen time.Time `json:"firstSeen"`
	LastSeen  time.Time `json:"lastSeen"`
}

// WorkloadSummary condenses Workloads for the overview.
type WorkloadSummary struct {
	Pods     int `json:"pods"`
	Ready    int `json:"ready"`
	Restarts int `json:"restarts"`
	// Problems name pods that are not ready, wait or were terminated abnormally in the range.
	Problems []string `json:"problems,omitempty"`
	Warnings int      `json:"warnings"`
	// Rollout is the newest ReplicaSet with replicas.
	Rollout *Rollout `json:"rollout,omitempty"`
	// Nodes and NodesReady are set for a binding of a cluster's nodes.
	Nodes      int `json:"nodes,omitempty"`
	NodesReady int `json:"nodesReady,omitempty"`
}

// WorkloadObjects is the configuration of the objects that run a service: on Kubernetes its
// controllers and the objects that select its pods, on ECS the service and its task
// definitions. Values of environment variables and ConfigMaps are never included.
type WorkloadObjects struct {
	Controllers       []Controller       `json:"controllers"`
	Autoscalers       []Autoscaler       `json:"autoscalers,omitempty"`
	DisruptionBudgets []DisruptionBudget `json:"disruptionBudgets,omitempty"`
	Services          []NetworkService   `json:"services,omitempty"`
	Ingresses         []Ingress          `json:"ingresses,omitempty"`
	IngressRoutes     []IngressRoute     `json:"ingressRoutes,omitempty"`
	Middlewares       []Middleware       `json:"middlewares,omitempty"`
	NetworkPolicies   []NetworkPolicy    `json:"networkPolicies,omitempty"`
	ConfigMaps        []ConfigMap        `json:"configMaps,omitempty"`
	Applications      []Application      `json:"applications,omitempty"`
	TaskDefinitions   []TaskDefinition   `json:"taskDefinitions,omitempty"`
}

// Controller is a Deployment, StatefulSet, DaemonSet, Job or CronJob, or an ECS service.
type Controller struct {
	Kind    string    `json:"kind"`
	Name    string    `json:"name"`
	Created time.Time `json:"created"`
	// Replicas is the desired count; nil for kinds without one.
	Replicas          *int   `json:"replicas,omitempty"`
	ReadyReplicas     int    `json:"readyReplicas,omitempty"`
	UpdatedReplicas   int    `json:"updatedReplicas,omitempty"`
	AvailableReplicas int    `json:"availableReplicas,omitempty"`
	Strategy          string `json:"strategy,omitempty"`
	Paused            bool   `json:"paused,omitempty"`
	// Jobs and CronJobs.
	Schedule     string     `json:"schedule,omitempty"`
	Suspended    bool       `json:"suspended,omitempty"`
	LastSchedule *time.Time `json:"lastSchedule,omitempty"`
	LastSuccess  *time.Time `json:"lastSuccess,omitempty"`
	Active       int        `json:"active,omitempty"`
	Succeeded    int        `json:"succeeded,omitempty"`
	Failed       int        `json:"failed,omitempty"`
	Started      *time.Time `json:"started,omitempty"`
	Completed    *time.Time `json:"completed,omitempty"`
	// Details are platform settings as text, e.g. the launch type or the load balancers of an
	// ECS service.
	Details    map[string]string `json:"details,omitempty"`
	Conditions []ObjectCondition `json:"conditions,omitempty"`
	Containers []ContainerSpec   `json:"containers,omitempty"`
}

type ObjectCondition struct {
	Type    string     `json:"type"`
	Status  string     `json:"status"`
	Reason  string     `json:"reason,omitempty"`
	Message string     `json:"message,omitempty"`
	Changed *time.Time `json:"changed,omitempty"`
}

// ContainerSpec is a container of a pod template or task definition. Env lists variable names
// only: a literal value can hold a secret.
type ContainerSpec struct {
	Name     string            `json:"name"`
	Image    string            `json:"image"`
	Init     bool              `json:"init,omitempty"`
	Requests map[string]string `json:"requests,omitempty"`
	Limits   map[string]string `json:"limits,omitempty"`
	Env      []string          `json:"env,omitempty"`
	// SecretEnv names the variables whose value comes from a secret store.
	SecretEnv []string `json:"secretEnv,omitempty"`
	// EnvRefs maps a Kubernetes variable taken from a key to Secret/<name>:<key> or
	// ConfigMap/<name>:<key>. Never a value; ECS valueFrom references are dropped.
	EnvRefs map[string]string `json:"envRefs,omitempty"`
	// EnvFrom names the objects whose keys become variables, e.g. ConfigMap/engine-config.
	EnvFrom  []string          `json:"envFrom,omitempty"`
	Ports    []string          `json:"ports,omitempty"`
	Probes   map[string]string `json:"probes,omitempty"`
	LogGroup string            `json:"logGroup,omitempty"`
}

// Autoscaler is a HorizontalPodAutoscaler of one of the service's controllers.
type Autoscaler struct {
	Name            string            `json:"name"`
	Target          string            `json:"target"`
	MinReplicas     int               `json:"minReplicas"`
	MaxReplicas     int               `json:"maxReplicas"`
	CurrentReplicas int               `json:"currentReplicas"`
	DesiredReplicas int               `json:"desiredReplicas"`
	Metrics         []string          `json:"metrics,omitempty"`
	LastScale       *time.Time        `json:"lastScale,omitempty"`
	Conditions      []ObjectCondition `json:"conditions,omitempty"`
}

// DisruptionBudget is a PodDisruptionBudget that selects the service's pods.
type DisruptionBudget struct {
	Name               string `json:"name"`
	MinAvailable       string `json:"minAvailable,omitempty"`
	MaxUnavailable     string `json:"maxUnavailable,omitempty"`
	CurrentHealthy     int    `json:"currentHealthy"`
	DesiredHealthy     int    `json:"desiredHealthy"`
	ExpectedPods       int    `json:"expectedPods"`
	DisruptionsAllowed int    `json:"disruptionsAllowed"`
}

// NetworkService is a Kubernetes Service that selects the service's pods.
type NetworkService struct {
	Name              string            `json:"name"`
	Type              string            `json:"type"`
	Selector          map[string]string `json:"selector"`
	Ports             []string          `json:"ports"`
	ReadyEndpoints    int               `json:"readyEndpoints"`
	NotReadyEndpoints int               `json:"notReadyEndpoints"`
	LoadBalancer      []string          `json:"loadBalancer,omitempty"`
}

// Ingress keeps only the rules that route to the service's Services.
type Ingress struct {
	Name      string   `json:"name"`
	Class     string   `json:"class,omitempty"`
	Rules     []string `json:"rules"`
	TLSHosts  []string `json:"tlsHosts,omitempty"`
	Addresses []string `json:"addresses,omitempty"`
}

// IngressRoute is a Traefik IngressRoute that keeps only the routes to the service's Services,
// and of each route only those Services. Match rules are not returned: they can compare headers
// and query parameters with secrets.
type IngressRoute struct {
	Name        string      `json:"name"`
	EntryPoints []string    `json:"entryPoints,omitempty"`
	Routes      []Route     `json:"routes"`
	TLS         *IngressTLS `json:"tls,omitempty"`
}

// Route is a route of an IngressRoute; Index is its position in spec.routes.
type Route struct {
	Index       int             `json:"index"`
	Priority    int             `json:"priority,omitempty"`
	Services    []RouteService  `json:"services"`
	Middlewares []MiddlewareRef `json:"middlewares,omitempty"`
}

type RouteService struct {
	Name string `json:"name"`
	Port string `json:"port,omitempty"`
}

// MiddlewareRef names a Middleware; an empty namespace is the route's own.
type MiddlewareRef struct {
	Name      string `json:"name"`
	Namespace string `json:"namespace,omitempty"`
}

// IngressTLS is set when the route terminates TLS; it names where the certificate comes from,
// never its contents. Both empty means Traefik's default certificate.
type IngressTLS struct {
	SecretName   string `json:"secretName,omitempty"`
	CertResolver string `json:"certResolver,omitempty"`
}

// Middleware is a Traefik Middleware a related IngressRoute or Ingress applies, with its types
// (e.g. headers, ipAllowList) and none of its settings.
type Middleware struct {
	Name  string   `json:"name"`
	Types []string `json:"types,omitempty"`
}

// NetworkPolicy is a policy whose pod selector matches the service's pods, its rules as text.
type NetworkPolicy struct {
	Name        string   `json:"name"`
	PolicyTypes []string `json:"policyTypes"`
	Ingress     []string `json:"ingress,omitempty"`
	Egress      []string `json:"egress,omitempty"`
}

// ConfigMap is a ConfigMap the service's pods reference, with its keys and no values.
type ConfigMap struct {
	Name    string     `json:"name"`
	Keys    []string   `json:"keys,omitempty"`
	Created *time.Time `json:"created,omitempty"`
	// Missing is true when a pod template references a ConfigMap that does not exist.
	Missing bool `json:"missing,omitempty"`
}

// Application is the status of an Argo CD Application that manages the service's
// controllers. Resources lists only the service's own objects. A Shared Application also
// manages other objects: Sync and Health are then those of the service's own resources, and
// HealthMessage, OperationDetail and Conditions are left out.
type Application struct {
	Name            string            `json:"name"`
	Project         string            `json:"project,omitempty"`
	Shared          bool              `json:"shared,omitempty"`
	Sync            string            `json:"sync"`
	Revision        string            `json:"revision,omitempty"`
	Sources         []AppSource       `json:"sources,omitempty"`
	Health          string            `json:"health"`
	HealthMessage   string            `json:"healthMessage,omitempty"`
	Operation       string            `json:"operation,omitempty"`
	OperationDetail string            `json:"operationDetail,omitempty"`
	OperationEnded  *time.Time        `json:"operationEnded,omitempty"`
	Reconciled      *time.Time        `json:"reconciled,omitempty"`
	Conditions      []ObjectCondition `json:"conditions,omitempty"`
	Resources       []AppResource     `json:"resources"`
}

// AppSource is where an Application takes its manifests from: a path in a Git repository or a
// Helm chart, at TargetRevision. Ref names a source other sources read values files from.
type AppSource struct {
	Repo           string `json:"repo"`
	Path           string `json:"path,omitempty"`
	Chart          string `json:"chart,omitempty"`
	TargetRevision string `json:"targetRevision,omitempty"`
	Ref            string `json:"ref,omitempty"`
}

type AppResource struct {
	Object string `json:"object"` // e.g. Deployment/engine-api
	Sync   string `json:"sync,omitempty"`
	Health string `json:"health,omitempty"`
}

// TaskDefinition is an ECS task definition a deployment of the service runs.
type TaskDefinition struct {
	Family        string          `json:"family"`
	Revision      int             `json:"revision"`
	Status        string          `json:"status"`
	Registered    *time.Time      `json:"registered,omitempty"`
	CPU           string          `json:"cpu,omitempty"`
	Memory        string          `json:"memory,omitempty"`
	NetworkMode   string          `json:"networkMode,omitempty"`
	Compatibility []string        `json:"compatibility,omitempty"`
	TaskRole      string          `json:"taskRole,omitempty"`
	ExecutionRole string          `json:"executionRole,omitempty"`
	Containers    []ContainerSpec `json:"containers"`
}

// ImagesRequest selects images of a service: those with Digests, or the newest Limit. An empty
// Repository means every repository of the service.
type ImagesRequest struct {
	Environment string
	Repository  string
	Digests     []string
	Limit       int
}

// Image is a container image in one of the service's registry repositories.
type Image struct {
	Repository string     `json:"repository"`
	Digest     string     `json:"digest"`
	Tags       []string   `json:"tags"`
	PushedAt   *time.Time `json:"pushedAt,omitempty"`
	SizeBytes  int64      `json:"sizeBytes,omitempty"`
	// LastPulled is the registry's record of the last pull; it lags by up to a day. For an
	// index it may record Sonda's own reads of the index manifest.
	LastPulled *time.Time `json:"lastPulled,omitempty"`
	// Artifact marks a manifest that is not a container image and so has no scan: "attestation"
	// (buildx provenance or SBOM of an image) or "build-cache" (a buildx cache export).
	Artifact string `json:"artifact,omitempty"`
	// Scan is the latest scan of this manifest, absent when the registry has none. An index (a
	// multi-platform image, or one pushed with attestations) is never scanned itself: Platforms
	// carry the scans of the image manifests it lists.
	Scan *ImageScan `json:"scan,omitempty"`
	// Platforms is present for an index only, [] when it lists no image manifest.
	Platforms []ImagePlatform `json:"platforms,omitzero"`
	// Annotations are the OCI annotations the pusher wrote into this manifest, e.g. a runtime
	// version passed with buildx --annotation; values are redacted. Only the image detail reads them.
	Annotations map[string]string `json:"annotations,omitempty"`
}

// ImagePlatform is an image manifest an index lists for one platform, attestations left out.
type ImagePlatform struct {
	Digest string `json:"digest"`
	// Platform is os/architecture[/variant] as the index states it, e.g. linux/arm64; empty
	// when it states none or not a plain lowercase name.
	Platform string `json:"platform"`
	// Scan is absent when the registry has no scan of the manifest.
	Scan *ImageScan `json:"scan,omitempty"`
	// Annotations are the OCI annotations the pusher wrote into this manifest, e.g. a runtime
	// version passed with buildx --annotation; values are redacted. Only the image detail reads them.
	Annotations map[string]string `json:"annotations,omitempty"`
}

// ImageScan is the registry's vulnerability scan of an image.
type ImageScan struct {
	// Status is e.g. COMPLETE, IN_PROGRESS, FAILED, UNSUPPORTED_IMAGE or ACTIVE (continuous
	// scanning); Description explains a failure.
	Status      string     `json:"status"`
	Description string     `json:"description,omitempty"`
	CompletedAt *time.Time `json:"completedAt,omitempty"`
	// SourceUpdatedAt is when the vulnerability database the scan used was last updated. A
	// basic scan runs at push, so it is as old as the push unless the image was scanned again.
	SourceUpdatedAt *time.Time `json:"sourceUpdatedAt,omitempty"`
	// Counts are the findings per severity of a scan with a result, e.g. {"CRITICAL": 1,
	// "HIGH": 4}; {} when it found none, absent while the scan has no result (in progress, failed).
	Counts map[string]int `json:"counts,omitzero"`
}

// ScanSeverities lists the severities of registry scan findings, most severe first.
var ScanSeverities = []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL", "UNDEFINED", "UNTRIAGED"}

// SeverityRank orders a severity by ScanSeverities; unknown severities come last.
func SeverityRank(severity string) int {
	if i := slices.Index(ScanSeverities, strings.ToUpper(severity)); i >= 0 {
		return i
	}
	return len(ScanSeverities)
}

// ImageFinding is one vulnerability the registry's scan found in an image.
type ImageFinding struct {
	// ID is the vulnerability ID, e.g. CVE-2024-1234 or a GHSA ID.
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Package  string `json:"package,omitempty"`
	Version  string `json:"version,omitempty"`
	// FixedIn is the first fixed version, when the scan reports it (enhanced scanning).
	FixedIn string `json:"fixedIn,omitempty"`
	URI     string `json:"uri,omitempty"`
	// Platform is the platform the finding is in, set for an index; see ImagePlatform.
	Platform string `json:"platform,omitempty"`
}

// ImageDetail is one image with its scan findings, most severe first.
type ImageDetail struct {
	Image
	Findings []ImageFinding `json:"findings"`
}

// Resources is the configuration state of the managed resources bound to a service: versions,
// upgrades, maintenance, backups and expiry. Every list is present, empty when nothing is bound.
type Resources struct {
	Databases    []Database          `json:"databases"`
	Caches       []Cache             `json:"caches"`
	Certificates []Certificate       `json:"certificates"`
	Functions    []Function          `json:"functions"`
	Clusters     []KubernetesCluster `json:"clusters"`
	// Events are the database events in the range, newest first.
	Events []ResourceEvent `json:"events"`

	// The kinds below are present only when the binding names them.
	LoadBalancers     []LoadBalancer       `json:"loadBalancers,omitempty"`
	ParameterGroups   []ParameterGroup     `json:"parameterGroups,omitempty"`
	ClusterAccess     []ClusterAccess      `json:"clusterAccess,omitempty"`
	Secrets           []Secret             `json:"secrets,omitempty"`
	SecurityGroups    []SecurityGroup      `json:"securityGroups,omitempty"`
	Networks          []Network            `json:"networks,omitempty"`
	Repositories      []Repository         `json:"repositories,omitempty"`
	Alarms            []Alarm              `json:"alarms,omitempty"`
	AutoScalingGroups []AutoScalingGroup   `json:"autoScalingGroups,omitempty"`
	LogGroups         []CloudWatchLogGroup `json:"logGroups,omitempty"`
	Buckets           []Bucket             `json:"buckets,omitempty"`
	BackupVaults      []BackupVault        `json:"backupVaults,omitempty"`
}

// ResourceKinds are the binding lists of a resources binding, in the order the response lists
// them; the kinds parameter of a resources read selects among them.
var ResourceKinds = []string{
	"rds_clusters", "rds_instances", "elasticache", "certificates", "lambdas", "eks_clusters",
	"load_balancers", "rds_cluster_parameter_groups", "rds_parameter_groups", "eks_access_entries",
	"secrets", "security_groups", "vpcs", "ecr_repositories", "alarms", "autoscaling_groups", "log_groups",
	"s3_buckets", "backup_vaults",
}

// LoadBalancer is an Application or Network Load Balancer with its listeners.
type LoadBalancer struct {
	ARN            string     `json:"arn"`
	Name           string     `json:"name"`
	Type           string     `json:"type"`   // application, network
	Scheme         string     `json:"scheme"` // internet-facing, internal
	State          string     `json:"state"`
	DNSName        string     `json:"dnsName,omitempty"`
	IPAddressType  string     `json:"ipAddressType,omitempty"`
	SecurityGroups []string   `json:"securityGroups,omitempty"`
	Listeners      []Listener `json:"listeners"`
	// SSLPolicies describes each security policy a listener uses, once.
	SSLPolicies []SSLPolicy `json:"sslPolicies,omitempty"`
}

type Listener struct {
	Port      int    `json:"port"`
	Protocol  string `json:"protocol"`
	SSLPolicy string `json:"sslPolicy,omitempty"`
	ALPN      string `json:"alpn,omitempty"`
	// MutualTLS is the mutual authentication mode: off, passthrough or verify.
	MutualTLS string `json:"mutualTLS,omitempty"`
	// DefaultActions summarize the default rule, e.g. "redirect HTTPS:443 HTTP_301".
	DefaultActions []string              `json:"defaultActions"`
	Certificates   []ListenerCertificate `json:"certificates,omitempty"`
}

type ListenerCertificate struct {
	ARN     string `json:"arn"`
	Default bool   `json:"default,omitempty"`
}

type SSLPolicy struct {
	Name      string   `json:"name"`
	Protocols []string `json:"protocols"`
	Ciphers   []string `json:"ciphers"`
}

// ParameterGroup holds the parameters of an RDS DB cluster parameter group (Kind cluster) or DB
// parameter group (Kind instance) that have a value.
type ParameterGroup struct {
	Name       string      `json:"name"`
	Kind       string      `json:"kind"`
	Parameters []Parameter `json:"parameters"`
}

type Parameter struct {
	Name  string `json:"name"`
	Value string `json:"value"`
	// Source is user (modified), system or engine-default.
	Source      string `json:"source"`
	ApplyType   string `json:"applyType,omitempty"`   // static, dynamic
	ApplyMethod string `json:"applyMethod,omitempty"` // immediate, pending-reboot
}

// ClusterAccess lists the access entries of an EKS cluster: which IAM principals reach the
// Kubernetes API, as which user and groups, with which access policies.
type ClusterAccess struct {
	Cluster string        `json:"cluster"`
	Entries []AccessEntry `json:"entries"`
}

type AccessEntry struct {
	Principal string         `json:"principal"`
	Type      string         `json:"type,omitempty"`
	Username  string         `json:"username,omitempty"`
	Groups    []string       `json:"groups,omitempty"`
	Policies  []AccessPolicy `json:"policies,omitempty"`
	Created   *time.Time     `json:"created,omitempty"`
}

type AccessPolicy struct {
	Policy string `json:"policy"`
	// Scope is cluster or namespace; Namespaces lists the namespaces of a namespace scope.
	Scope      string   `json:"scope"`
	Namespaces []string `json:"namespaces,omitempty"`
}

// Secret is the metadata of a Secrets Manager secret. Sonda never reads its value.
type Secret struct {
	Name             string `json:"name"`
	KMSKey           string `json:"kmsKey,omitempty"`
	RotationEnabled  bool   `json:"rotationEnabled"`
	RotationSchedule string `json:"rotationSchedule,omitempty"`
	RotationFunction string `json:"rotationFunction,omitempty"`
	OwningService    string `json:"owningService,omitempty"`
	// Stages are the staging labels of its versions; AWSPENDING left over marks a stuck rotation.
	Stages       []string        `json:"stages"`
	Versions     int             `json:"versions"`
	Created      *time.Time      `json:"created,omitempty"`
	LastChanged  *time.Time      `json:"lastChanged,omitempty"`
	LastRotated  *time.Time      `json:"lastRotated,omitempty"`
	LastAccessed *time.Time      `json:"lastAccessed,omitempty"`
	NextRotation *time.Time      `json:"nextRotation,omitempty"`
	Deleted      *time.Time      `json:"deleted,omitempty"`
	Replicas     []SecretReplica `json:"replicas,omitempty"`
}

type SecretReplica struct {
	Region string `json:"region"`
	Status string `json:"status"`
}

// CloudWatchLogGroup is the metadata of a CloudWatch Logs log group; it holds no events.
type CloudWatchLogGroup struct {
	Name    string     `json:"name"`
	Created *time.Time `json:"created,omitempty"`
	// RetentionDays is how long events are kept; null means they never expire.
	RetentionDays *int  `json:"retentionDays"`
	StoredBytes   int64 `json:"storedBytes"`
	// KMSKey is the ARN of the key that encrypts the events; empty means AWS-owned encryption.
	KMSKey string `json:"kmsKey,omitempty"`
	Class  string `json:"class,omitempty"` // e.g. STANDARD, INFREQUENT_ACCESS
	// DataProtection is the status of a data protection policy, e.g. ACTIVATED; empty means none.
	DataProtection     string `json:"dataProtection,omitempty"`
	DeletionProtection bool   `json:"deletionProtection"`
}

// Bucket is the versioning and lifecycle configuration of an S3 bucket; it holds no object keys
// or contents.
type Bucket struct {
	Name string `json:"name"`
	// Versioning is Enabled or Suspended; empty means versioning was never enabled.
	Versioning string `json:"versioning,omitempty"`
	MFADelete  string `json:"mfaDelete,omitempty"`
	// Lifecycle is empty when the bucket has no lifecycle configuration: objects never expire.
	Lifecycle []LifecycleRule `json:"lifecycle"`
	// TransitionMinimumSize is the bucket's default minimum object size for transitions, e.g.
	// all_storage_classes_128K (smaller objects never transition); empty without a configuration.
	TransitionMinimumSize string `json:"transitionMinimumSize,omitempty"`
}

// LifecycleRule is one rule of a bucket's lifecycle configuration. The filter fields are empty
// when the rule applies to every object.
type LifecycleRule struct {
	ID      string `json:"id,omitempty"`
	Enabled bool   `json:"enabled"`
	Prefix  string `json:"prefix,omitempty"`
	// Tags are the tags an object must carry for the rule to apply.
	Tags                  map[string]string `json:"tags,omitempty"`
	ObjectSizeGreaterThan *int64            `json:"objectSizeGreaterThan,omitempty"`
	ObjectSizeLessThan    *int64            `json:"objectSizeLessThan,omitempty"`
	// ExpirationDays and ExpirationDate expire current versions; ExpiredObjectDeleteMarker
	// removes delete markers without noncurrent versions.
	ExpirationDays            *int       `json:"expirationDays,omitempty"`
	ExpirationDate            *time.Time `json:"expirationDate,omitempty"`
	ExpiredObjectDeleteMarker bool       `json:"expiredObjectDeleteMarker,omitempty"`
	// NoncurrentExpirationDays expires noncurrent versions, keeping NewerNoncurrentVersions of them.
	NoncurrentExpirationDays *int                  `json:"noncurrentExpirationDays,omitempty"`
	NewerNoncurrentVersions  *int                  `json:"newerNoncurrentVersions,omitempty"`
	Transitions              []LifecycleTransition `json:"transitions,omitempty"`
	AbortMultipartUploadDays *int                  `json:"abortMultipartUploadDays,omitempty"`
}

// LifecycleTransition moves objects to another storage class; Noncurrent marks a transition of
// noncurrent versions, whose Days count from when they became noncurrent.
type LifecycleTransition struct {
	StorageClass            string     `json:"storageClass"`
	Days                    *int       `json:"days,omitempty"`
	Date                    *time.Time `json:"date,omitempty"`
	Noncurrent              bool       `json:"noncurrent,omitempty"`
	NewerNoncurrentVersions *int       `json:"newerNoncurrentVersions,omitempty"`
}

// BackupVault is an AWS Backup vault with its newest recovery points, and its backup and copy jobs
// created in the range, newest first.
type BackupVault struct {
	Name string `json:"name"`
	ARN  string `json:"arn"`
	// Type is BACKUP_VAULT, LOGICALLY_AIR_GAPPED_BACKUP_VAULT or RESTORE_ACCESS_BACKUP_VAULT.
	Type    string     `json:"type"`
	State   string     `json:"state,omitempty"`
	Created *time.Time `json:"created,omitempty"`
	// Locked says Vault Lock protects the vault. From LockDate on, nobody can change or remove the
	// lock (compliance mode); without a date, a privileged identity can (governance mode).
	Locked           bool       `json:"locked"`
	LockDate         *time.Time `json:"lockDate,omitempty"`
	MinRetentionDays *int64     `json:"minRetentionDays,omitempty"`
	MaxRetentionDays *int64     `json:"maxRetentionDays,omitempty"`
	// RecoveryPointCount counts every recovery point; RecoveryPoints lists the newest.
	RecoveryPointCount int64           `json:"recoveryPointCount"`
	RecoveryPoints     []RecoveryPoint `json:"recoveryPoints"`
	BackupJobs         []BackupJob     `json:"backupJobs"`
	// CopyJobs are the copies into the vault and out of it. AWS lists a copy job in the account
	// that started it.
	CopyJobs []CopyJob `json:"copyJobs"`
}

type RecoveryPoint struct {
	ARN           string     `json:"arn"`
	Resource      string     `json:"resource"` // ARN of the backed up resource
	ResourceType  string     `json:"resourceType,omitempty"`
	Status        string     `json:"status"` // e.g. COMPLETED, PARTIAL, EXPIRED
	StatusMessage string     `json:"statusMessage,omitempty"`
	Created       *time.Time `json:"created,omitempty"`
	Completed     *time.Time `json:"completed,omitempty"`
	SizeBytes     *int64     `json:"sizeBytes,omitempty"`
	Encrypted     bool       `json:"encrypted"`
	// SourceVault is the ARN of the vault a copy came from.
	SourceVault          string     `json:"sourceVault,omitempty"`
	DeleteAfterDays      *int64     `json:"deleteAfterDays,omitempty"`
	ColdStorageAfterDays *int64     `json:"coldStorageAfterDays,omitempty"`
	DeleteAt             *time.Time `json:"deleteAt,omitempty"`
}

type BackupJob struct {
	ID            string     `json:"id"`
	State         string     `json:"state"` // e.g. COMPLETED, FAILED, EXPIRED
	StatusMessage string     `json:"statusMessage,omitempty"`
	Resource      string     `json:"resource"`
	ResourceType  string     `json:"resourceType,omitempty"`
	Created       *time.Time `json:"created,omitempty"`
	Completed     *time.Time `json:"completed,omitempty"`
	SizeBytes     *int64     `json:"sizeBytes,omitempty"`
	RecoveryPoint string     `json:"recoveryPoint,omitempty"`
}

// CopyJob copies a recovery point between two vaults, named by ARN because one of them can be in
// another account or region.
type CopyJob struct {
	ID                       string     `json:"id"`
	State                    string     `json:"state"`
	StatusMessage            string     `json:"statusMessage,omitempty"`
	Resource                 string     `json:"resource"`
	ResourceType             string     `json:"resourceType,omitempty"`
	Created                  *time.Time `json:"created,omitempty"`
	Completed                *time.Time `json:"completed,omitempty"`
	SizeBytes                *int64     `json:"sizeBytes,omitempty"`
	SourceVault              string     `json:"sourceVault"`
	SourceRecoveryPoint      string     `json:"sourceRecoveryPoint,omitempty"`
	DestinationVault         string     `json:"destinationVault"`
	DestinationVaultType     string     `json:"destinationVaultType,omitempty"`
	DestinationRecoveryPoint string     `json:"destinationRecoveryPoint,omitempty"`
}

type SecurityGroup struct {
	ID          string              `json:"id"`
	Name        string              `json:"name"`
	VPC         string              `json:"vpc,omitempty"`
	Description string              `json:"description,omitempty"`
	Ingress     []SecurityGroupRule `json:"ingress"`
	Egress      []SecurityGroupRule `json:"egress"`
}

// SecurityGroupRule allows traffic of a protocol and port range from or to its peers: CIDR
// blocks, prefix lists (pl-...) and security groups (sg-..., with the account when foreign).
type SecurityGroupRule struct {
	Protocol string   `json:"protocol"` // tcp, udp, icmp, all or a protocol number
	Ports    string   `json:"ports"`    // e.g. 443, 1024-65535, all
	Peers    []string `json:"peers"`
}

// Network is a VPC with its NAT gateways, VPC endpoints and Route 53 Resolver configuration.
type Network struct {
	VPC            string            `json:"vpc"`
	State          string            `json:"state"`
	CIDRs          []string          `json:"cidrs"`
	NATGateways    []NATGateway      `json:"natGateways"`
	Endpoints      []VPCEndpoint     `json:"endpoints"`
	DNSFirewall    DNSFirewall       `json:"dnsFirewall"`
	QueryLogs      []ResolverLogging `json:"queryLogs"`
	TruncatedLists bool              `json:"truncatedLists,omitempty"`
}

type NATGateway struct {
	ID           string   `json:"id"`
	State        string   `json:"state"`
	Subnet       string   `json:"subnet"`
	Connectivity string   `json:"connectivity"` // public, private
	PublicIPs    []string `json:"publicIPs,omitempty"`
	Failure      string   `json:"failure,omitempty"`
}

type VPCEndpoint struct {
	ID             string   `json:"id"`
	Service        string   `json:"service"`
	Type           string   `json:"type"` // Interface, Gateway, GatewayLoadBalancer, ...
	State          string   `json:"state"`
	PrivateDNS     bool     `json:"privateDNS,omitempty"`
	Subnets        []string `json:"subnets,omitempty"`
	SecurityGroups []string `json:"securityGroups,omitempty"`
	RouteTables    []string `json:"routeTables,omitempty"`
}

// DNSFirewall is the Route 53 Resolver DNS Firewall of a VPC: whether queries pass when the
// firewall fails, and the rule groups associated with the VPC in priority order.
type DNSFirewall struct {
	FailOpen   string                `json:"failOpen,omitempty"` // ENABLED, DISABLED, USE_LOCAL_RESOURCE_SETTING
	RuleGroups []FirewallAssociation `json:"ruleGroups"`
}

type FirewallAssociation struct {
	Name               string `json:"name"`
	RuleGroup          string `json:"ruleGroup"`
	Priority           int    `json:"priority"`
	Status             string `json:"status"`
	MutationProtection string `json:"mutationProtection,omitempty"`
}

// ResolverLogging is a Resolver query logging configuration associated with the VPC.
type ResolverLogging struct {
	ID          string `json:"id"`
	Name        string `json:"name,omitempty"`
	Destination string `json:"destination,omitempty"`
	Status      string `json:"status"`
}

// Repository is the configuration of an ECR repository.
type Repository struct {
	Name          string     `json:"name"`
	URI           string     `json:"uri,omitempty"`
	TagMutability string     `json:"tagMutability"`
	ScanOnPush    bool       `json:"scanOnPush"`
	Encryption    string     `json:"encryption,omitempty"`
	KMSKey        string     `json:"kmsKey,omitempty"`
	Created       *time.Time `json:"created,omitempty"`
}

// Alarm is a CloudWatch metric or composite alarm with its state changes in the range.
type Alarm struct {
	Name         string     `json:"name"`
	Type         string     `json:"type"` // metric, composite
	State        string     `json:"state"`
	StateReason  string     `json:"stateReason,omitempty"`
	StateUpdated *time.Time `json:"stateUpdated,omitempty"`
	// Condition summarizes a metric alarm, e.g. "AWS/SQS ApproximateAgeOfOldestMessage Maximum > 600 for 3 of 3 x 60s".
	Condition      string            `json:"condition,omitempty"`
	Dimensions     map[string]string `json:"dimensions,omitempty"`
	MissingData    string            `json:"missingData,omitempty"`
	Rule           string            `json:"rule,omitempty"`
	ActionsEnabled bool              `json:"actionsEnabled"`
	Actions        []string          `json:"actions,omitempty"`
	// History holds the state changes in the range, newest first.
	History []AlarmHistoryItem `json:"history"`
}

type AlarmHistoryItem struct {
	Time    time.Time `json:"time"`
	Summary string    `json:"summary"`
}

// AutoScalingGroup is an EC2 Auto Scaling group with its scaling activities in the range.
type AutoScalingGroup struct {
	Name           string `json:"name"`
	Min            int    `json:"min"`
	Max            int    `json:"max"`
	Desired        int    `json:"desired"`
	Instances      int    `json:"instances"`
	InService      int    `json:"inService"`
	Status         string `json:"status,omitempty"`
	LaunchTemplate string `json:"launchTemplate,omitempty"`
	// InstanceTypes, OnDemandBase, OnDemandPercent and SpotStrategy come from a mixed instances policy.
	InstanceTypes      []string `json:"instanceTypes,omitempty"`
	OnDemandBase       *int     `json:"onDemandBase,omitempty"`
	OnDemandPercent    *int     `json:"onDemandPercent,omitempty"`
	SpotStrategy       string   `json:"spotStrategy,omitempty"`
	CapacityRebalance  bool     `json:"capacityRebalance,omitempty"`
	SuspendedProcesses []string `json:"suspendedProcesses,omitempty"`
	// Activities are the scaling activities in the range, newest first; spot interruptions
	// show as terminations whose cause names the interruption.
	Activities []ScalingActivity `json:"activities"`
}

type ScalingActivity struct {
	Start       *time.Time `json:"start,omitempty"`
	End         *time.Time `json:"end,omitempty"`
	Status      string     `json:"status"`
	Description string     `json:"description"`
	Cause       string     `json:"cause,omitempty"`
	Message     string     `json:"message,omitempty"`
}

// Database is an RDS or Aurora DB cluster (Kind cluster) or a standalone DB instance (Kind
// instance).
type Database struct {
	Identifier    string `json:"identifier"`
	Kind          string `json:"kind"`
	Engine        string `json:"engine"`
	EngineVersion string `json:"engineVersion"`
	// VersionStatus is the status of the engine version in RDS, e.g. available or deprecated.
	VersionStatus string `json:"versionStatus,omitempty"`
	// Upgrades are the versions RDS can upgrade the engine to, split into minor and major.
	Upgrades Upgrades `json:"upgrades"`
	// Support lists the support periods of the engine's major version, e.g. the end of
	// standard support and of RDS Extended Support.
	Support []SupportPeriod `json:"support,omitempty"`
	// Lifecycle is the resource's own support setting, e.g. open-source-rds-extended-support.
	Lifecycle string `json:"lifecycle,omitempty"`
	Status    string `json:"status"`
	// Members are the instances of a cluster.
	Members []DatabaseInstance `json:"members,omitempty"`
	// Instance describes a standalone instance.
	Instance                *DatabaseInstance  `json:"instance,omitempty"`
	BackupRetentionDays     int                `json:"backupRetentionDays"`
	BackupWindow            string             `json:"backupWindow,omitempty"`
	MaintenanceWindow       string             `json:"maintenanceWindow,omitempty"`
	LatestRestorableTime    *time.Time         `json:"latestRestorableTime,omitempty"`
	EarliestRestorableTime  *time.Time         `json:"earliestRestorableTime,omitempty"`
	DeletionProtection      bool               `json:"deletionProtection"`
	AutoMinorVersionUpgrade bool               `json:"autoMinorVersionUpgrade"`
	StorageEncrypted        bool               `json:"storageEncrypted"`
	ParameterGroup          string             `json:"parameterGroup,omitempty"`
	PendingMaintenance      []MaintenanceItem  `json:"pendingMaintenance"`
	PendingModified         map[string]string  `json:"pendingModified,omitempty"`
	Snapshots               []DatabaseSnapshot `json:"snapshots"`
}

type Upgrades struct {
	Minor []string `json:"minor"`
	Major []string `json:"major"`
}

// SupportPeriod is one support period of an engine version, e.g. open-source-rds-standard-support.
type SupportPeriod struct {
	Name  string     `json:"name"`
	Start *time.Time `json:"start,omitempty"`
	End   *time.Time `json:"end,omitempty"`
}

// DatabaseInstance is a DB instance, alone or as a cluster member.
type DatabaseInstance struct {
	Identifier       string `json:"identifier"`
	Class            string `json:"class"`
	Writer           bool   `json:"writer,omitempty"`
	Status           string `json:"status"`
	AvailabilityZone string `json:"availabilityZone,omitempty"`
	MultiAZ          bool   `json:"multiAZ,omitempty"`
	EngineVersion    string `json:"engineVersion,omitempty"`
	StorageGB        int    `json:"storageGB,omitempty"`
	StorageType      string `json:"storageType,omitempty"`
	// ParameterApply is the apply status of the instance's parameter group, e.g. in-sync or
	// pending-reboot.
	ParameterApply string `json:"parameterApply,omitempty"`
	// CA is the certificate authority of the server certificate and CAValidTill its expiry.
	CA                 string            `json:"ca,omitempty"`
	CAValidTill        *time.Time        `json:"caValidTill,omitempty"`
	PendingMaintenance []MaintenanceItem `json:"pendingMaintenance,omitempty"`
}

// MaintenanceItem is a maintenance action that RDS or ElastiCache has scheduled or offers.
type MaintenanceItem struct {
	Action      string `json:"action"`
	Description string `json:"description,omitempty"`
	// Status is the opt-in status (RDS) or the update action status (ElastiCache).
	Status           string     `json:"status,omitempty"`
	Severity         string     `json:"severity,omitempty"`
	AutoAppliedAfter *time.Time `json:"autoAppliedAfter,omitempty"`
	ForcedApplyDate  *time.Time `json:"forcedApplyDate,omitempty"`
	CurrentApplyDate *time.Time `json:"currentApplyDate,omitempty"`
	// ApplyBy is the date by which ElastiCache recommends applying the update.
	ApplyBy *time.Time `json:"applyBy,omitempty"`
	// AvailableAt is when the ElastiCache update became available to this resource.
	AvailableAt *time.Time `json:"availableAt,omitempty"`
}

type DatabaseSnapshot struct {
	Identifier string     `json:"identifier"`
	Type       string     `json:"type"` // automated, manual, awsbackup
	Created    *time.Time `json:"created,omitempty"`
	Status     string     `json:"status"`
	StorageGB  int        `json:"storageGB,omitempty"`
}

// Cache is an ElastiCache replication group.
type Cache struct {
	Identifier    string `json:"identifier"`
	Engine        string `json:"engine"`
	EngineVersion string `json:"engineVersion"`
	// NewerVersions are the engine versions ElastiCache offers above the current one, newest first.
	NewerVersions         []string `json:"newerVersions"`
	Status                string   `json:"status"`
	NodeType              string   `json:"nodeType,omitempty"`
	Members               int      `json:"members"`
	MultiAZ               bool     `json:"multiAZ"`
	AutomaticFailover     bool     `json:"automaticFailover"`
	SnapshotRetentionDays int      `json:"snapshotRetentionDays"`
	SnapshotWindow        string   `json:"snapshotWindow,omitempty"`
	MaintenanceWindow     string   `json:"maintenanceWindow,omitempty"`
	TransitEncryption     bool     `json:"transitEncryption"`
	// TransitEncryptionMode is preferred (plain connections still accepted) or required.
	TransitEncryptionMode   string            `json:"transitEncryptionMode,omitempty"`
	AtRestEncryption        bool              `json:"atRestEncryption"`
	AuthToken               bool              `json:"authToken"`
	AuthTokenLastModified   *time.Time        `json:"authTokenLastModified,omitempty"`
	AutoMinorVersionUpgrade bool              `json:"autoMinorVersionUpgrade"`
	PendingUpdates          []MaintenanceItem `json:"pendingUpdates"`
	// PendingModified names the configuration changes in progress, such as authTokenStatus
	// ROTATING; never the token.
	PendingModified map[string]string `json:"pendingModified,omitempty"`
}

// Certificate is an ACM certificate. Sonda reads only its description, never the certificate
// or its key.
type Certificate struct {
	ARN       string     `json:"arn"`
	Domain    string     `json:"domain"`
	Names     []string   `json:"names,omitempty"`
	Status    string     `json:"status"`
	Type      string     `json:"type"` // AMAZON_ISSUED, IMPORTED, PRIVATE
	NotBefore *time.Time `json:"notBefore,omitempty"`
	NotAfter  *time.Time `json:"notAfter,omitempty"`
	// DaysLeft counts whole days until NotAfter; negative once expired.
	DaysLeft           *int     `json:"daysLeft,omitempty"`
	RenewalEligibility string   `json:"renewalEligibility,omitempty"`
	RenewalStatus      string   `json:"renewalStatus,omitempty"`
	RenewalFailure     string   `json:"renewalFailure,omitempty"`
	InUseBy            []string `json:"inUseBy"`
	KeyAlgorithm       string   `json:"keyAlgorithm,omitempty"`
}

// Function is a Lambda function's configuration. Environment holds variable names only.
type Function struct {
	Name             string   `json:"name"`
	Runtime          string   `json:"runtime,omitempty"`
	Architectures    []string `json:"architectures,omitempty"`
	PackageType      string   `json:"packageType,omitempty"`
	Handler          string   `json:"handler,omitempty"`
	MemoryMB         int      `json:"memoryMB,omitempty"`
	TimeoutSeconds   int      `json:"timeoutSeconds,omitempty"`
	State            string   `json:"state,omitempty"`
	StateReason      string   `json:"stateReason,omitempty"`
	LastUpdateStatus string   `json:"lastUpdateStatus,omitempty"`
	LastModified     string   `json:"lastModified,omitempty"`
	CodeSizeBytes    int64    `json:"codeSizeBytes,omitempty"`
	Layers           []Layer  `json:"layers,omitempty"`
	Environment      []string `json:"environment"`
	// EnvironmentError is true when Lambda could not decrypt the variables.
	EnvironmentError bool `json:"environmentError,omitempty"`
}

type Layer struct {
	ARN           string `json:"arn"`
	CodeSizeBytes int64  `json:"codeSizeBytes,omitempty"`
}

// KubernetesCluster is an EKS cluster with its add-ons.
type KubernetesCluster struct {
	Name            string `json:"name"`
	Version         string `json:"version"`
	PlatformVersion string `json:"platformVersion,omitempty"`
	Status          string `json:"status"`
	// SupportType is STANDARD or EXTENDED: whether the cluster enters extended support.
	SupportType string `json:"supportType,omitempty"`
	// StandardSupportEnd and ExtendedSupportEnd are the end dates of the cluster's version.
	StandardSupportEnd *time.Time    `json:"standardSupportEnd,omitempty"`
	ExtendedSupportEnd *time.Time    `json:"extendedSupportEnd,omitempty"`
	Health             []HealthIssue `json:"health,omitempty"`
	PublicEndpoint     bool          `json:"publicEndpoint"`
	PrivateEndpoint    bool          `json:"privateEndpoint"`
	Addons             []Addon       `json:"addons"`
}

type HealthIssue struct {
	Code    string `json:"code"`
	Message string `json:"message,omitempty"`
}

type Addon struct {
	Name    string        `json:"name"`
	Version string        `json:"version"`
	Status  string        `json:"status"`
	Health  []HealthIssue `json:"health,omitempty"`
	// NewerVersions are the versions compatible with the cluster's version above the current
	// one, newest first; DefaultVersion is the one EKS installs by default.
	NewerVersions  []string `json:"newerVersions"`
	DefaultVersion string   `json:"defaultVersion,omitempty"`
}

// ResourceEvent is an RDS event of a bound cluster or instance.
type ResourceEvent struct {
	Time       time.Time `json:"time"`
	Source     string    `json:"source"` // e.g. db-cluster/shop-db
	Categories []string  `json:"categories,omitempty"`
	Message    string    `json:"message"`
}

// Alert is an active alert of the service's alerting rules.
type Alert struct {
	Name string `json:"name"` // the alertname label
	// State is firing, pending, recovering, nodata or error.
	State string `json:"state"`
	// StateReason is Grafana's reason for the state, e.g. MissingSeries.
	StateReason string            `json:"stateReason,omitempty"`
	ActiveAt    *time.Time        `json:"activeAt,omitempty"`
	Value       string            `json:"value,omitempty"`
	Labels      map[string]string `json:"labels"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

// RuleGroup is a group of the service's alerting and recording rules, from one ruler.
type RuleGroup struct {
	// Source is the type of the source whose ruler evaluates the group: prometheus, grafana or
	// loki.
	Source   string `json:"source"`
	Name     string `json:"name"`
	File     string `json:"file,omitempty"`
	Interval string `json:"interval,omitempty"` // e.g. 1m
	// EvaluationTime is how long the last evaluation of the group took.
	EvaluationTime string     `json:"evaluationTime,omitempty"`
	LastEvaluation *time.Time `json:"lastEvaluation,omitempty"`
	Rules          []Rule     `json:"rules"`
}

// Rule is an alerting or recording rule of the service.
type Rule struct {
	Type string `json:"type"` // alerting or recording
	Name string `json:"name"`
	// Query is the rule's expression: PromQL or LogQL, or Grafana's description of its queries.
	Query         string            `json:"query"`
	For           string            `json:"for,omitempty"`
	KeepFiringFor string            `json:"keepFiringFor,omitempty"`
	Labels        map[string]string `json:"labels,omitempty"`
	Annotations   map[string]string `json:"annotations,omitempty"`
	Health        string            `json:"health,omitempty"`
	LastError     string            `json:"lastError,omitempty"`
	// State of an alerting rule for this service: the most urgent state of its alert instances
	// that match the service (firing, error, nodata, pending, recovering), or inactive.
	State string `json:"state,omitempty"`
	// ActiveAlerts counts the active alert instances of an alerting rule that match the service.
	ActiveAlerts int `json:"activeAlerts,omitempty"`
}

// Workflow is a Cloudflare Workflow of the service's Worker script.
type Workflow struct {
	Name       string    `json:"name"`
	ClassName  string    `json:"className,omitempty"`
	CreatedOn  time.Time `json:"createdOn"`
	ModifiedOn time.Time `json:"modifiedOn"`
	// TriggeredOn is when an instance was last created; absent when none was.
	TriggeredOn *time.Time `json:"triggeredOn,omitempty"`
	// Instances counts the workflow's instances by status, as Cloudflare reports them.
	Instances map[string]int `json:"instances,omitempty"`
}

// WorkflowInstancesRequest selects instances of one workflow: created in the window, with
// Status when set, the newest Limit.
type WorkflowInstancesRequest struct {
	Window
	Status string
	Limit  int
}

// WorkflowInstance is one run of a workflow.
type WorkflowInstance struct {
	ID      string     `json:"id"`
	Status  string     `json:"status"`
	Created time.Time  `json:"created"`
	Started *time.Time `json:"started,omitempty"`
	Ended   *time.Time `json:"ended,omitempty"`
	// Trigger is api, binding, event, cron or unknown.
	Trigger string `json:"trigger,omitempty"`
	Version string `json:"version,omitempty"`
	// Error is the error of an errored instance, read for at most 20 of them.
	Error *WorkflowError `json:"error,omitempty"`
}

// WorkflowError is an error a workflow or one of its steps threw.
type WorkflowError struct {
	Name    string `json:"name"`
	Message string `json:"message"`
}

// WorkflowInstanceDetail is one instance with its steps. Params, Output and step outputs are
// the application's JSON as text, redacted and cut to a few KB; the *Cut flags mark a cut value,
// or with an empty value one left out to fit the response.
type WorkflowInstanceDetail struct {
	Workflow  string         `json:"workflow"`
	ID        string         `json:"id"`
	Status    string         `json:"status"`
	Trigger   string         `json:"trigger,omitempty"`
	Version   string         `json:"version,omitempty"`
	Queued    *time.Time     `json:"queued,omitempty"`
	Start     *time.Time     `json:"start,omitempty"`
	End       *time.Time     `json:"end,omitempty"`
	Success   *bool          `json:"success,omitempty"`
	Error     *WorkflowError `json:"error,omitempty"`
	Params    string         `json:"params,omitempty"`
	ParamsCut bool           `json:"paramsCut,omitempty"`
	Output    string         `json:"output,omitempty"`
	OutputCut bool           `json:"outputCut,omitempty"`
	StepCount int            `json:"stepCount"`
	Steps     []WorkflowStep `json:"steps"`
}

// WorkflowStep is one step of an instance. Type is step, rollback, sleep, waitForEvent or
// termination; Status is derived: success, failed, running, sleeping, waiting, complete or
// terminated.
type WorkflowStep struct {
	Name       string         `json:"name"`
	Type       string         `json:"type"`
	Status     string         `json:"status"`
	Start      *time.Time     `json:"start,omitempty"`
	End        *time.Time     `json:"end,omitempty"`
	DurationMs *int64         `json:"durationMs,omitempty"`
	Attempts   int            `json:"attempts,omitempty"`
	Error      *WorkflowError `json:"error,omitempty"`
	Output     string         `json:"output,omitempty"`
	OutputCut  bool           `json:"outputCut,omitempty"`
}

// DataQueryRequest runs a read-only GraphQL query. Variables is a JSON object; Sonda inlines
// the variables into the query before it runs.
type DataQueryRequest struct {
	Environment string          `json:"env,omitempty"`
	Query       string          `json:"query"`
	Variables   json.RawMessage `json:"variables,omitempty"`
}

// DataSQLRequest runs one read-only SQL statement (dialect postgres-sql): a SELECT, a WITH,
// or an EXPLAIN of one. Limit caps the rows (default 200).
type DataSQLRequest struct {
	Environment string `json:"env,omitempty"`
	SQL         string `json:"sql"`
	Limit       int    `json:"limit,omitempty"`
}

type DataSQLResult struct {
	// SQL is the statement that ran.
	SQL     string          `json:"sql"`
	Columns []DataSQLColumn `json:"columns"`
	// Rows holds one array per row, cells in column order: booleans, int2/int4, finite floats
	// and JSON as JSON values, everything else (int8, numeric, timestamps, bytea as \x hex,
	// arrays) as the text Postgres prints. Every string is redacted.
	Rows []json.RawMessage `json:"rows"`
	// Truncated is set when the query had more rows than the limit.
	Truncated bool `json:"truncated,omitempty"`
	// ExecutionMs is the time of the statement alone in the database, without connecting.
	ExecutionMs float64 `json:"executionMs"`
}

type DataSQLColumn struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

type DataQueryResult struct {
	// Query is the normalized query that ran: fragments and variables inlined.
	Query string `json:"query"`
	// Rows is the row budget the query uses: over every list and paginate field, the product
	// of the limits on its path. Single rows (get, has-one) are not counted.
	Rows int             `json:"rows"`
	Data json.RawMessage `json:"data"`
}

// DataSchema describes the entities an identity may read through the data endpoints. When
// the full schema would not fit the response limit, entities carry only their names and
// meta.truncated is set; ask again for chosen entities.
type DataSchema struct {
	Entities []DataEntity `json:"entities"`
	// Enums maps enum names used by the fields to their values.
	Enums map[string][]string `json:"enums,omitempty"`
}

type DataEntity struct {
	Name   string      `json:"name"`
	Fields []DataField `json:"fields"`
	// Unique lists the fields usable in get<Entity>(by: …).
	Unique []string `json:"unique,omitempty"`
}

// DataField is a column (Type set) or a relation (Target set).
type DataField struct {
	Name     string `json:"name"`
	Type     string `json:"type,omitempty"`
	Nullable bool   `json:"nullable,omitempty"`
	List     bool   `json:"list,omitempty"`
	Target   string `json:"target,omitempty"`
	Many     bool   `json:"many,omitempty"`
}

// TLSHandshake is what a TLS server presented in a handshake with Sonda.
type TLSHandshake struct {
	Host string `json:"host"`
	Port int    `json:"port"`
	// Address is the vetted address Sonda connected to.
	Address string `json:"address"`
	// Protocol is TLSv1.2 or TLSv1.3.
	Protocol string `json:"protocol"`
	// Group is the IANA name of the negotiated key exchange group, 0x<4 hex> for an unknown
	// one, or null for a key exchange without one (static RSA).
	Group       *string `json:"group"`
	CipherSuite string  `json:"cipherSuite"`
	// Verified reports whether the chain verifies against the system roots for Host.
	Verified    bool    `json:"verified"`
	VerifyError *string `json:"verifyError"`
	// Chain is the certificates as served, leaf first.
	Chain []ChainCertificate `json:"chain"`
}

// ChainCertificate is one certificate of a served TLS chain.
type ChainCertificate struct {
	Subject string `json:"subject"`
	Issuer  string `json:"issuer"`
	// KeyAlgorithm is RSA, EC, Ed25519, Ed448, DSA or other.
	KeyAlgorithm string `json:"keyAlgorithm"`
	// KeyBits is the RSA modulus or DSA prime length, or the EC curve size; null otherwise.
	KeyBits *int `json:"keyBits"`
	// Curve is P-256, P-384 or P-521 for an EC key, else null.
	Curve              *string   `json:"curve"`
	SignatureAlgorithm string    `json:"signatureAlgorithm"`
	NotBefore          time.Time `json:"notBefore"`
	NotAfter           time.Time `json:"notAfter"`
	// SHA256 is the lowercase hex SHA-256 of the certificate's DER.
	SHA256 string `json:"sha256"`
	// Names are the leaf's DNS names; empty on every other certificate.
	Names []string `json:"names"`
}

// SSHHandshake is what an SSH server offered before authentication.
type SSHHandshake struct {
	Host              string    `json:"host"`
	Port              int       `json:"port"`
	Address           string    `json:"address"`
	Banner            string    `json:"banner"`
	Kex               []string  `json:"kex"`
	HostKeyAlgorithms []string  `json:"hostKeyAlgorithms"`
	HostKeys          []HostKey `json:"hostKeys"`
}

type HostKey struct {
	// Algorithm is the host key algorithm the key was read with.
	Algorithm string `json:"algorithm"`
	// KeyAlgorithm is RSA, EC, Ed25519, DSA or other.
	KeyAlgorithm string `json:"keyAlgorithm"`
	KeyBits      *int   `json:"keyBits"`
	// SHA256 is the OpenSSH fingerprint, SHA256:<base64 without padding>.
	SHA256 string `json:"sha256"`
}

// JWKS is the parsed view of a public JSON Web Key Set. It carries no key material.
type JWKS struct {
	// URL is the fetched URL.
	URL string `json:"url"`
	// Address is the vetted address Sonda connected to.
	Address string `json:"address"`
	Keys    []JWK  `json:"keys"`
	// PrivateMembers reports that a key carries a private member (d, p, q, dp, dq, qi, oth, k)
	// or is symmetric (kty oct): a set that should not be public.
	PrivateMembers bool `json:"privateMembers"`
}

// JWK is one key of a set; a member the key does not carry is null.
type JWK struct {
	Kid *string `json:"kid"`
	Kty *string `json:"kty"`
	Alg *string `json:"alg"`
	Use *string `json:"use"`
	Crv *string `json:"crv"`
	// KeyBits is the RSA modulus length or the EC curve size; null otherwise.
	KeyBits *int `json:"keyBits"`
}

// Dashboard is the structure and query text of a Grafana dashboard, never its data. Titles,
// descriptions, names and queries are written by people.
type Dashboard struct {
	UID     string   `json:"uid"`
	Title   string   `json:"title"`
	Folder  string   `json:"folder,omitempty"`
	Version int      `json:"version"`
	Link    string   `json:"link"`
	Tags    []string `json:"tags,omitempty"`
	// Variables are the template variables, in dashboard order.
	Variables []DashboardVariable `json:"variables"`
	// Panels are flattened in dashboard order; rows are not panels, they name Row.
	Panels []DashboardPanel `json:"panels"`
}

type DashboardVariable struct {
	Name       string               `json:"name"`
	Type       string               `json:"type"`
	Label      string               `json:"label,omitempty"`
	Datasource *DashboardDatasource `json:"datasource,omitempty"`
	// Query is the variable's query, its options (custom, interval) or its value (constant,
	// textbox).
	Query string `json:"query,omitempty"`
	// Current is the saved value of a custom, constant, interval, textbox or datasource
	// variable. Other types read their values from a datasource, so theirs is left out.
	Current []string `json:"current,omitempty"`
}

type DashboardPanel struct {
	// Row is the title of the row the panel is in, empty above the first row.
	Row         string               `json:"row,omitempty"`
	ID          int                  `json:"id"`
	Title       string               `json:"title"`
	Type        string               `json:"type"`
	Description string               `json:"description,omitempty"`
	Datasource  *DashboardDatasource `json:"datasource,omitempty"`
	// LibraryPanel is set for a library panel; its model replaced the dashboard's copy.
	LibraryPanel *LibraryPanel     `json:"libraryPanel,omitempty"`
	Targets      []DashboardTarget `json:"targets"`
}

type LibraryPanel struct {
	UID  string `json:"uid"`
	Name string `json:"name,omitempty"`
	// Unresolved reports that the library panel was not resolved: Grafana answered 403 or 404,
	// the UID is invalid (then UID is empty) or the lookup cap was reached. The panel is then the
	// dashboard's copy, which may hold no queries.
	Unresolved bool `json:"unresolved,omitempty"`
}

// DashboardDatasource is a datasource reference as the dashboard writes it. Name is set when
// Grafana resolved the UID for the token; Variable is a ${var} or $var reference as written.
type DashboardDatasource struct {
	Type     string `json:"type,omitempty"`
	UID      string `json:"uid,omitempty"`
	Name     string `json:"name,omitempty"`
	Variable string `json:"variable,omitempty"`
}

type DashboardTarget struct {
	RefID      string               `json:"refId,omitempty"`
	Datasource *DashboardDatasource `json:"datasource,omitempty"`
	Hide       bool                 `json:"hide,omitempty"`
	// Field names the target field the query text came from: expr, query, rawSql, …
	Field string `json:"field,omitempty"`
	Query string `json:"query,omitempty"`
	// Fields are the sorted names of the target's fields when no known query field holds text,
	// without refId, datasource, hide and editor state. Their values are never returned: such a
	// target can hold data itself, e.g. a snapshot's frames.
	Fields []string `json:"fields,omitempty"`
	// QueryType is the target's queryType when it has no query field, e.g. snapshot.
	QueryType string `json:"queryType,omitempty"`
}

// FindingsRequest asks for the GuardDuty findings updated in the window.
type FindingsRequest struct {
	Window
	// MinSeverity keeps findings of at least this severity (GuardDuty: low 1, medium 4, high 7).
	MinSeverity int
	Limit       int
}

// Findings are the active (not archived) GuardDuty findings of the account updated in the
// range, grouped by finding type, the most severe group first.
type Findings struct {
	Detector string         `json:"detector,omitempty"`
	Groups   []FindingGroup `json:"groups"`
}

type FindingGroup struct {
	Type        string  `json:"type"`
	MaxSeverity float64 `json:"maxSeverity"`
	// Occurrences sums how often GuardDuty saw the activity of each finding.
	Occurrences int       `json:"occurrences"`
	Findings    []Finding `json:"findings"`
}

type Finding struct {
	ID       string  `json:"id"`
	Title    string  `json:"title"`
	Severity float64 `json:"severity"`
	// Resource names the affected resource, e.g. "AccessKey deploy-bot" or "Instance i-0abc".
	Resource    string `json:"resource,omitempty"`
	Count       int    `json:"count"`
	FirstSeen   string `json:"firstSeen,omitempty"`
	LastSeen    string `json:"lastSeen,omitempty"`
	Updated     string `json:"updated"`
	Description string `json:"description,omitempty"`
}

// AuditEventsRequest asks for CloudTrail management events in the window. User, Event and
// Resource match exactly; read-only events are left out unless ReadOnly is set.
type AuditEventsRequest struct {
	Window
	User     string
	Event    string
	Resource string
	ReadOnly bool
	Limit    int
}

// AuditEvents are the CloudTrail events of the account in the range, newest first, with
// counts per event name over every matching event read.
type AuditEvents struct {
	Summary []AuditEventCount `json:"summary"`
	Events  []AuditEvent      `json:"events"`
}

type AuditEventCount struct {
	Source string `json:"source"`
	Name   string `json:"name"`
	Count  int    `json:"count"`
	Errors int    `json:"errors,omitempty"`
}

// AuditEvent is one CloudTrail event without its request parameters and response elements.
type AuditEvent struct {
	Time          time.Time `json:"time"`
	ID            string    `json:"id"`
	Source        string    `json:"source"` // e.g. iam.amazonaws.com
	Name          string    `json:"name"`
	User          string    `json:"user,omitempty"`
	Principal     string    `json:"principal,omitempty"`
	PrincipalType string    `json:"principalType,omitempty"`
	SourceIP      string    `json:"sourceIP,omitempty"`
	UserAgent     string    `json:"userAgent,omitempty"`
	ReadOnly      bool      `json:"readOnly"`
	Error         string    `json:"error,omitempty"`
	ErrorMessage  string    `json:"errorMessage,omitempty"`
	Resources     []string  `json:"resources,omitempty"`
}

// Trails are the CloudTrail trails that apply to the source's region, with their logging state.
type Trails struct {
	Trails []Trail `json:"trails"`
}

type Trail struct {
	Name              string `json:"name"`
	ARN               string `json:"arn"`
	HomeRegion        string `json:"homeRegion"`
	MultiRegion       bool   `json:"multiRegion"`
	Organization      bool   `json:"organization"`
	GlobalEvents      bool   `json:"globalEvents"`
	LogFileValidation bool   `json:"logFileValidation"`
	Bucket            string `json:"bucket,omitempty"`
	LogGroup          string `json:"logGroup,omitempty"`
	// Logging and the delivery fields are read for trails of the account; a trail another
	// account owns (an organization trail) has none.
	Logging        *bool      `json:"logging,omitempty"`
	LatestDelivery *time.Time `json:"latestDelivery,omitempty"`
	DeliveryError  string     `json:"deliveryError,omitempty"`
}

// CostsRequest asks for the costs of the account from Start to End (dates, End exclusive),
// grouped by GroupBy (service, usage_type or both).
type CostsRequest struct {
	Environment string
	Start       string
	End         string
	Monthly     bool
	GroupBy     []string
}

// Costs are the unblended costs of the account in the range, per period and per group, with
// the account's budgets. Groups below the most costly of a period are summed as "other".
type Costs struct {
	Account     string       `json:"account"`
	Start       string       `json:"start"`
	End         string       `json:"end"`
	Granularity string       `json:"granularity"`
	GroupBy     []string     `json:"groupBy"`
	Currency    string       `json:"currency"`
	Total       float64      `json:"total"`
	Top         []CostGroup  `json:"top"`
	Periods     []CostPeriod `json:"periods"`
	Budgets     []Budget     `json:"budgets"`
	// BudgetsWithheld counts budgets left out because they may track other accounts' spend: in
	// an organization's management account, every budget not filtered to this account alone.
	BudgetsWithheld int `json:"budgetsWithheld,omitempty"`
	// Cached is true when the costs come from Sonda's cache instead of a new billed request.
	Cached bool `json:"cached,omitempty"`
}

type CostPeriod struct {
	Start string  `json:"start"`
	Total float64 `json:"total"`
	// Estimated is true while AWS has not finalized the period.
	Estimated bool        `json:"estimated,omitempty"`
	Groups    []CostGroup `json:"groups"`
}

type CostGroup struct {
	Keys   []string `json:"keys"`
	Amount float64  `json:"amount"`
}

// Budget is an AWS Budgets budget with its limit, actual and forecast spend in its period.
type Budget struct {
	Name     string   `json:"name"`
	Type     string   `json:"type"`     // COST, USAGE, ...
	TimeUnit string   `json:"timeUnit"` // MONTHLY, ...
	Limit    *float64 `json:"limit,omitempty"`
	Actual   *float64 `json:"actual,omitempty"`
	Forecast *float64 `json:"forecast,omitempty"`
	Unit     string   `json:"unit,omitempty"`
}
