package config

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"net"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/dustin/go-humanize"
	"github.com/prometheus/common/model"
	"github.com/prometheus/prometheus/model/labels"
	"github.com/prometheus/prometheus/promql/parser"
	"go.yaml.in/yaml/v3"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/logql"
	"github.com/contember/sonda/internal/telemetry"
)

type rawConfig struct {
	Server   rawServer             `yaml:"server"`
	Admin    *rawAdmin             `yaml:"admin"`
	Identity *rawIdentity          `yaml:"identity"`
	Grafana  *rawGrafana           `yaml:"grafana"`
	Sources  map[string]rawSource  `yaml:"sources"`
	Projects map[string]rawProject `yaml:"projects"`
	Limits   rawLimits             `yaml:"limits"`
	Redact   []string              `yaml:"redact"`
}

type rawServer struct {
	Listen   string `yaml:"listen"`
	Database string `yaml:"database"`
}

type rawAdmin struct {
	Token          string         `yaml:"token"`
	OAuth          *rawAdminOAuth `yaml:"oauth"`
	RequestWebhook string         `yaml:"request_webhook"`
}

type rawAdminOAuth struct {
	Issuer string `yaml:"issuer"`
	URL    string `yaml:"url"`
}

type rawIdentity struct {
	Issuer string `yaml:"issuer"`
}

type rawGrafana struct {
	URL string `yaml:"url"`
}

type rawSource struct {
	Type                 string            `yaml:"type"`
	URL                  string            `yaml:"url"`
	Org                  string            `yaml:"org"`
	Auth                 rawAuth           `yaml:"auth"`
	Headers              map[string]string `yaml:"headers"`
	GrafanaDatasourceUID string            `yaml:"grafana_datasource_uid"`
	AccountID            string            `yaml:"account_id"`
	TeamID               string            `yaml:"team_id"`
	TelemetryURL         string            `yaml:"telemetry_url"`
	Region               string            `yaml:"region"`
	Credentials          string            `yaml:"credentials"`
	RoleARN              string            `yaml:"role_arn"`
	ExternalID           string            `yaml:"external_id"`
	MaxScanBytes         string            `yaml:"max_scan_bytes"`
	CAFile               string            `yaml:"ca_file"`
	ArgoCDNamespace      string            `yaml:"argocd_namespace"`
	R2                   *rawR2            `yaml:"r2"`
}

// rawR2 holds the S3 credentials of an R2 API token.
type rawR2 struct {
	AccessKeyID     string `yaml:"access_key_id"`
	SecretAccessKey string `yaml:"secret_access_key"`
}

type rawAuth struct {
	Type      string `yaml:"type"`
	Token     string `yaml:"token"`
	Username  string `yaml:"username"`
	Password  string `yaml:"password"`
	Cluster   string `yaml:"cluster"`
	AWSSource string `yaml:"aws_source"`
}

type rawProject struct {
	Description string                `yaml:"description"`
	Services    map[string]rawService `yaml:"services"`
}

type rawService struct {
	Description  string                    `yaml:"description"`
	Repository   string                    `yaml:"repository"`
	Environments map[string]rawEnvironment `yaml:"environments"`
	// Signals are decoded as nodes, because a signal is either a PromQL string or a mapping.
	Signals map[string]yaml.Node `yaml:"signals"`
}

type rawEnvironment struct {
	Errors    *rawErrorBinding    `yaml:"errors"`
	Logs      *rawBinding         `yaml:"logs"`
	Metrics   *rawBinding         `yaml:"metrics"`
	Traces    *rawBinding         `yaml:"traces"`
	Workloads *rawWorkloadBinding `yaml:"workloads"`
	Images    *rawImageBinding    `yaml:"images"`
	Resources *rawResourceBinding `yaml:"resources"`
	Alerts    *rawBinding         `yaml:"alerts"`
	Workflows *rawBinding         `yaml:"workflows"`
	Data      *rawDataBinding     `yaml:"data"`
	Audit     *rawAccountBinding  `yaml:"audit"`
	Costs     *rawAccountBinding  `yaml:"costs"`
}

// rawAccountBinding binds a capability that reads a whole AWS account: only its source.
type rawAccountBinding struct {
	Source string `yaml:"source"`
}

type rawWorkloadBinding struct {
	Source    string            `yaml:"source"`
	Namespace string            `yaml:"namespace"`
	Labels    map[string]string `yaml:"labels"`
	Cluster   string            `yaml:"cluster"`
	Service   string            `yaml:"service"`
	Nodes     bool              `yaml:"nodes"`
	App       string            `yaml:"app"`
}

type rawImageBinding struct {
	Source       string   `yaml:"source"`
	Repositories []string `yaml:"repositories"`
}

type rawResourceBinding struct {
	Source       string   `yaml:"source"`
	RDSClusters  []string `yaml:"rds_clusters"`
	RDSInstances []string `yaml:"rds_instances"`
	ElastiCache  []string `yaml:"elasticache"`
	Certificates []string `yaml:"certificates"`
	Lambdas      []string `yaml:"lambdas"`
	EKSClusters  []string `yaml:"eks_clusters"`

	LoadBalancers             []string `yaml:"load_balancers"`
	RDSClusterParameterGroups []string `yaml:"rds_cluster_parameter_groups"`
	RDSParameterGroups        []string `yaml:"rds_parameter_groups"`
	EKSAccessEntries          []string `yaml:"eks_access_entries"`
	Secrets                   []string `yaml:"secrets"`
	SecurityGroups            []string `yaml:"security_groups"`
	VPCs                      []string `yaml:"vpcs"`
	ECRRepositories           []string `yaml:"ecr_repositories"`
	Alarms                    []string `yaml:"alarms"`
	AutoScalingGroups         []string `yaml:"autoscaling_groups"`
	LogGroups                 []string `yaml:"log_groups"`
	S3Buckets                 []string `yaml:"s3_buckets"`
	BackupVaults              []string `yaml:"backup_vaults"`
}

type rawDataBinding struct {
	Source      string    `yaml:"source"`
	Project     string    `yaml:"project"`
	Stage       string    `yaml:"stage"`
	Entities    []string  `yaml:"entities"`
	AllowFields yaml.Node `yaml:"allow_fields"`
	DenyFields  []string  `yaml:"deny_fields"`
	SQLFunction string    `yaml:"sql_function"`
	Database    string    `yaml:"database"`
}

type rawErrorBinding struct {
	Source      string `yaml:"source"`
	Project     string `yaml:"project"`
	Application string `yaml:"application"`
	Environment string `yaml:"environment"`
	Query       string `yaml:"query"`
}

// rawBinding holds the fields of every log, metric and trace binding variant; the source
// type decides which of them are allowed.
type rawBinding struct {
	Source     string   `yaml:"source"`
	Selector   string   `yaml:"selector"`
	MaxRange   string   `yaml:"max_range"`
	HeavyRange string   `yaml:"heavy_range"`
	Script     string   `yaml:"script"`
	LogGroups  []string `yaml:"log_groups"`
	// AggregateFields is a node, so a key set to null or nothing can be told from no key.
	AggregateFields yaml.Node                  `yaml:"aggregate_fields"`
	Bucket          string                     `yaml:"bucket"`
	Prefix          string                     `yaml:"prefix"`
	LoadBalancer    string                     `yaml:"load_balancer"`
	Namespace       string                     `yaml:"namespace"`
	Dimensions      map[string]dimensionValues `yaml:"dimensions"`
	Service         string                     `yaml:"service"`
	Project         string                     `yaml:"project"`
	Environment     string                     `yaml:"environment"`
	LokiSource      string                     `yaml:"loki_source"`

	DurableObjectNamespaces map[string]string `yaml:"durable_object_namespaces"`
	D1Databases             map[string]string `yaml:"d1_databases"`
	Queues                  map[string]string `yaml:"queues"`
	R2Buckets               map[string]string `yaml:"r2_buckets"`
}

func (raw rawBinding) cloudflareResources() map[telemetry.CloudflareResource]map[string]string {
	return map[telemetry.CloudflareResource]map[string]string{
		telemetry.CloudflareDurableObjectNamespaces: raw.DurableObjectNamespaces,
		telemetry.CloudflareD1Databases:             raw.D1Databases,
		telemetry.CloudflareQueues:                  raw.Queues,
		telemetry.CloudflareR2Buckets:               raw.R2Buckets,
	}
}

type rawLimits struct {
	MaxRange          string `yaml:"max_range"`
	MaxLogLines       *int   `yaml:"max_log_lines"`
	MaxResponseBytes  *int   `yaml:"max_response_bytes"`
	QueryTimeout      string `yaml:"query_timeout"`
	ConcurrentQueries *int   `yaml:"concurrent_queries"`
	RequestsPerMinute *int   `yaml:"requests_per_minute"`
	MaxMetricPoints   *int   `yaml:"max_metric_points"`
	LogMaxRange       string `yaml:"log_max_range"`
	LogHeavyRange     string `yaml:"log_heavy_range"`
	DataMaxRows       *int   `yaml:"data_max_rows"`
	DataMaxDepth      *int   `yaml:"data_max_depth"`
	DataMaxFields     *int   `yaml:"data_max_fields"`
	DataMaxQueryBytes *int   `yaml:"data_max_query_bytes"`
}

func LoadFile(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(data, os.LookupEnv)
}

// Parse validates the YAML configuration. lookupEnv resolves ${NAME} references, which are
// allowed only in source URLs, credentials, account IDs, role ARNs, headers, the admin token
// and the identity issuer.
func Parse(data []byte, lookupEnv func(string) (string, bool)) (*Config, error) {
	var raw rawConfig
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&raw); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	v := &validator{lookupEnv: lookupEnv, readFile: os.ReadFile}
	cfg := v.config(raw)
	if err := errors.Join(v.errs...); err != nil {
		return nil, err
	}
	// Sources and services are maps; sorting keeps the output stable between runs.
	slices.Sort(v.warnings)
	cfg.Warnings = v.warnings
	return cfg, nil
}

type validator struct {
	lookupEnv func(string) (string, bool)
	readFile  func(string) ([]byte, error)
	errs      []error
	warnings  []string
	// identity is set when the identity section is configured, which SQL data bindings need.
	hasIdentity bool
	// logRead is inherited by the loki log bindings.
	logRead LogReadLimits
}

func (v *validator) fail(format string, args ...any) {
	v.errs = append(v.errs, fmt.Errorf(format, args...))
}

func (v *validator) warn(format string, args ...any) {
	v.warnings = append(v.warnings, fmt.Sprintf(format, args...))
}

func (v *validator) config(raw rawConfig) *Config {
	cfg := &Config{
		Server: Server{
			Listen:   valueOr(raw.Server.Listen, ":8080"),
			Database: valueOr(raw.Server.Database, "sonda.db"),
		},
		Sources:  map[string]*Source{},
		Projects: map[string]*Project{},
		Services: map[string]*Service{},
		Redact:   raw.Redact,
	}
	if u, err := url.Parse(cfg.Server.Database); err == nil && (u.Scheme == "postgres" || u.Scheme == "postgresql") {
		password, _ := u.User.Password()
		if password != "" || u.Query().Has("password") {
			v.warn("server.database contains a password written in the config file; set it in PGPASSWORD instead")
		}
	}
	if raw.Admin != nil {
		cfg.Admin = v.admin(*raw.Admin)
	}
	if raw.Identity != nil {
		cfg.Identity = v.identity(*raw.Identity)
		v.hasIdentity = true
	}
	if raw.Grafana != nil {
		v.url("grafana.url", raw.Grafana.URL)
		// The URL is copied into Explore links returned to agents, so it must not carry
		// credentials.
		if u, err := url.Parse(raw.Grafana.URL); err == nil && (u.User != nil || u.RawQuery != "" || u.ForceQuery) {
			v.fail("grafana.url must be scheme://host[:port][/path] without credentials or a query: it is copied into links returned to agents")
		}
		cfg.Grafana = &Grafana{URL: raw.Grafana.URL}
	}
	for _, pattern := range raw.Redact {
		if _, err := regexp.Compile(pattern); err != nil {
			v.fail("redact: invalid pattern %q: %v", pattern, err)
		}
	}
	for name, rs := range raw.Sources {
		cfg.Sources[name] = v.source(name, rs)
	}
	for name, rs := range raw.Sources {
		v.sourceReferences(name, rs, cfg)
	}
	// Before the projects, whose log bindings inherit limits.
	cfg.Limits = v.limits("limits", raw.Limits, DefaultLimits)
	v.logRead = cfg.Limits.LogRead
	for _, name := range slices.Sorted(maps.Keys(raw.Projects)) {
		cfg.Projects[name] = v.project(name, raw.Projects[name], cfg)
	}
	return cfg
}

// minAdminTokenLength keeps the admin token out of reach of guessing.
const minAdminTokenLength = 32

func (v *validator) admin(raw rawAdmin) *Admin {
	admin := &Admin{}
	if raw.OAuth != nil {
		admin.OAuth = &AdminOAuth{
			Issuer: v.oauthURL("admin.oauth.issuer", raw.OAuth.Issuer),
			URL:    v.oauthURL("admin.oauth.url", raw.OAuth.URL),
		}
		// The admin UI's routes and cookies live at /admin of the origin, not under a prefix.
		if u, err := url.Parse(admin.OAuth.URL); err == nil && u.Path != "" {
			v.fail("admin.oauth.url must be an origin without a path, got %q", raw.OAuth.URL)
		}
	}
	if raw.RequestWebhook != "" {
		admin.RequestWebhook = v.webhook("admin.request_webhook", raw.RequestWebhook)
		if admin.OAuth == nil {
			v.fail("admin.request_webhook needs admin.oauth: the notice links to admin.oauth.url")
		}
	}
	if raw.Token == "" && admin.OAuth != nil {
		return admin
	}
	admin.Token = v.secret("admin.token", raw.Token)
	if len(admin.Token) < minAdminTokenLength {
		v.fail("admin.token must have at least %d characters (generate one with `openssl rand -hex 32`)", minAdminTokenLength)
	}
	return admin
}

// webhook reads a URL that is itself a secret, so no message contains it. Plain http is accepted
// only on loopback.
func (v *validator) webhook(path, raw string) string {
	value := v.secret(path, raw)
	u, err := url.Parse(value)
	if err != nil || u.Host == "" || !(u.Scheme == "https" || (u.Scheme == "http" && isLoopback(u.Hostname()))) {
		v.fail("%s must be an https URL", path)
	}
	return value
}

// oauthURL checks an https URL and drops a trailing slash. Plain http is
// accepted only on loopback, for local development.
func (v *validator) oauthURL(path, raw string) string {
	value := strings.TrimSuffix(v.expand(path, raw), "/")
	u, err := url.Parse(value)
	valid := err == nil && u.Host != "" && u.User == nil && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" &&
		(u.Scheme == "https" || (u.Scheme == "http" && isLoopback(u.Hostname())))
	if !valid {
		v.fail("%s must be an https URL (http only on localhost) without credentials, query or fragment, got %q", path, raw)
	}
	return value
}

func isLoopback(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (v *validator) identity(raw rawIdentity) *Identity {
	issuer := strings.TrimSuffix(v.expand("identity.issuer", raw.Issuer), "/")
	u, err := url.Parse(issuer)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		v.fail("identity.issuer must be an https URL without credentials, query or fragment, got %q", raw.Issuer)
	}
	return &Identity{Issuer: issuer}
}

// sourceReferences checks what a source needs from the rest of the configuration, once all
// sources exist.
func (v *validator) sourceReferences(name string, raw rawSource, cfg *Config) {
	path := "sources." + name
	src := cfg.Sources[name]
	if src.AWS != nil && src.AWS.Credentials == AWSIdentity && cfg.Identity == nil {
		v.fail("%s.credentials: identity requires the identity section", path)
	}
	if src.Auth.Type != AuthEKS {
		return
	}
	aws, ok := cfg.Sources[raw.Auth.AWSSource]
	if !ok || aws.Type != SourceAWS {
		v.fail("%s.auth.aws_source: %q is not an aws source", path, raw.Auth.AWSSource)
		return
	}
	src.Auth.EKS.AWS = aws
}

const (
	defaultCloudflareURL           = "https://api.cloudflare.com/client/v4"
	defaultVercelURL               = "https://api.vercel.com"
	defaultFlyURL                  = "https://api.machines.dev"
	defaultBetterStackURL          = "https://errors.betterstack.com"
	defaultBetterStackTelemetryURL = "https://telemetry.betterstack.com"
	defaultMaxScanBytes            = 10 * humanize.GByte
)

func (v *validator) source(name string, raw rawSource) *Source {
	path := "sources." + name
	src := &Source{
		Name:                 name,
		Type:                 SourceType(raw.Type),
		URL:                  v.expand(path+".url", raw.URL),
		Headers:              map[string]string{},
		SentryOrg:            raw.Org,
		GrafanaDatasourceUID: raw.GrafanaDatasourceUID,
		CloudflareAccountID:  v.expand(path+".account_id", raw.AccountID),
	}
	teamID := v.expand(path+".team_id", raw.TeamID)
	v.onlyFor(path+".org", raw.Org != "", src.Type, SourceSentry)
	v.onlyFor(path+".account_id", raw.AccountID != "", src.Type, SourceCloudflare)
	v.onlyFor(path+".team_id", raw.TeamID != "", src.Type, SourceVercel, SourceBetterStack)
	v.onlyFor(path+".telemetry_url", raw.TelemetryURL != "", src.Type, SourceBetterStack)
	v.onlyFor(path+".region", raw.Region != "", src.Type, SourceAWS)
	v.onlyFor(path+".credentials", raw.Credentials != "", src.Type, SourceAWS)
	v.onlyFor(path+".role_arn", raw.RoleARN != "", src.Type, SourceAWS)
	v.onlyFor(path+".external_id", raw.ExternalID != "", src.Type, SourceAWS)
	v.onlyFor(path+".max_scan_bytes", raw.MaxScanBytes != "", src.Type, SourceAWS)
	v.onlyFor(path+".argocd_namespace", raw.ArgoCDNamespace != "", src.Type, SourceKubernetes)
	v.onlyFor(path+".r2", raw.R2 != nil, src.Type, SourceCloudflare)
	switch src.Type {
	case SourceSentry:
		if src.URL == "" {
			src.URL = "https://sentry.io"
		}
		if raw.Org == "" {
			v.fail("%s.org is required for sentry sources", path)
		}
	case SourceLoki, SourcePrometheus, SourceTempo, SourceGrafana:
	case SourceContember:
		if raw.Auth.Type != string(AuthBearer) {
			v.fail("%s.auth must be bearer for contember sources (a Contember API key)", path)
		}
	case SourceCloudflare:
		if src.URL == "" {
			src.URL = defaultCloudflareURL
		}
		if raw.AccountID == "" {
			v.fail("%s.account_id is required for cloudflare sources", path)
		}
		if raw.Auth.Type != string(AuthBearer) {
			v.fail("%s.auth must be bearer for cloudflare sources", path)
		}
		if raw.R2 != nil {
			src.R2 = v.r2(path+".r2", *raw.R2, src.CloudflareAccountID)
		}
	case SourceVercel:
		src.VercelTeamID = teamID
		if src.URL == "" {
			src.URL = defaultVercelURL
		}
		if !vercelTeamID.MatchString(src.VercelTeamID) {
			v.fail("%s.team_id must be a Vercel team ID like team_abc123, not the team slug, got %q", path, src.VercelTeamID)
		}
		if raw.Auth.Type != string(AuthBearer) {
			v.fail("%s.auth must be bearer for vercel sources", path)
		}
	case SourceBetterStack:
		src.BetterStackTeamID = teamID
		src.BetterStackTelemetryURL = v.expand(path+".telemetry_url", raw.TelemetryURL)
		if src.URL == "" {
			src.URL = defaultBetterStackURL
		}
		if src.BetterStackTelemetryURL == "" {
			src.BetterStackTelemetryURL = defaultBetterStackTelemetryURL
		}
		if teamID != "" && !betterStackTeamID.MatchString(teamID) {
			v.fail("%s.team_id must be a Better Stack team ID like t123, got %q", path, teamID)
		}
		if raw.Auth.Type != string(AuthBearer) {
			v.fail("%s.auth must be bearer for betterstack sources (a read-only API token)", path)
		}
		v.url(path+".telemetry_url", src.BetterStackTelemetryURL)
		v.urlCredentials(path+".telemetry_url", raw.TelemetryURL)
	case SourceFly:
		if src.URL == "" {
			src.URL = defaultFlyURL
		}
		if raw.Auth.Type != string(AuthBearer) {
			v.fail("%s.auth must be bearer for fly sources (a read-only token)", path)
		}
		// The app's path is appended to the URL; a query would turn it into query text.
		if strings.Contains(src.URL, "?") {
			v.fail("%s.url must not have a query", path)
		}
	case SourceAWS:
		src.AWS = v.awsSource(path, raw)
		src.Auth = Auth{Type: AuthNone}
		return src
	case SourceKubernetes:
		if raw.ArgoCDNamespace != "" && !kubernetesNamespace.MatchString(raw.ArgoCDNamespace) {
			v.fail("%s.argocd_namespace %q must be a Kubernetes namespace name", path, raw.ArgoCDNamespace)
		}
		src.ArgoCDNamespace = raw.ArgoCDNamespace
		if src.URL == "" {
			return v.inClusterSource(path, src, raw)
		}
		if raw.Auth.Type != string(AuthBearer) && raw.Auth.Type != string(AuthEKS) {
			v.fail("%s.auth must be bearer or eks for kubernetes sources with a url", path)
		}
	default:
		v.fail("%s.type must be sentry, loki, prometheus, tempo, cloudflare, aws, kubernetes, grafana, vercel, betterstack, contember or fly, got %q", path, raw.Type)
	}
	v.url(path+".url", src.URL)
	if raw.CAFile != "" {
		src.RootCAs = v.caFile(path+".ca_file", raw.CAFile)
	}
	v.urlCredentials(path+".url", raw.URL)
	src.Auth = v.auth(path+".auth", raw.Auth)
	v.headers(path, src, raw.Headers)
	return src
}

func (v *validator) headers(path string, src *Source, raw map[string]string) {
	for header, value := range raw {
		if sensitiveHeader(header) {
			src.Headers[header] = v.secretHeader(path+".headers."+header, value)
		} else {
			src.Headers[header] = v.expand(path+".headers."+header, value)
		}
	}
}

// In-cluster Kubernetes paths, mounted into every pod with a service account.
const (
	inClusterTokenFile = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	inClusterCAFile    = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
)

// inClusterSource connects a Kubernetes source without a url to the API server of the cluster
// Sonda runs in, with the pod's service account.
func (v *validator) inClusterSource(path string, src *Source, raw rawSource) *Source {
	if raw.Auth != (rawAuth{}) || raw.CAFile != "" {
		v.fail("%s: auth and ca_file require a url; without one, the source uses the pod's service account", path)
	}
	host, hostOK := v.lookupEnv("KUBERNETES_SERVICE_HOST")
	port, portOK := v.lookupEnv("KUBERNETES_SERVICE_PORT")
	if !hostOK || !portOK {
		v.fail("%s.url is required outside a Kubernetes pod (KUBERNETES_SERVICE_HOST and KUBERNETES_SERVICE_PORT are not set)", path)
		return src
	}
	src.URL = "https://" + net.JoinHostPort(host, port)
	src.Auth = Auth{Type: AuthBearer, TokenFile: inClusterTokenFile}
	src.RootCAs = v.caFile(path, inClusterCAFile)
	v.headers(path, src, raw.Headers)
	return src
}

// caFile reads PEM certificates the source's server certificate must chain to.
func (v *validator) caFile(path, file string) *x509.CertPool {
	data, err := os.ReadFile(file)
	if err != nil {
		v.fail("%s: %v", path, err)
		return nil
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		v.fail("%s: %s contains no PEM certificate", path, file)
		return nil
	}
	return pool
}

// cloudflareAccountID is the form of a Cloudflare account ID, which names the R2 endpoint host.
var cloudflareAccountID = regexp.MustCompile(`^[0-9a-f]{32}$`)

// r2 validates the S3 credentials of an R2 API token. The secret follows the rules of other
// credentials; the endpoint is the account's, so the block cannot point Sonda elsewhere.
func (v *validator) r2(path string, raw rawR2, accountID string) *R2Credentials {
	creds := &R2Credentials{
		AccessKeyID:     v.expand(path+".access_key_id", raw.AccessKeyID),
		SecretAccessKey: v.secret(path+".secret_access_key", raw.SecretAccessKey),
	}
	if creds.AccessKeyID == "" || creds.SecretAccessKey == "" {
		v.fail("%s: access_key_id and secret_access_key are required", path)
	}
	if !cloudflareAccountID.MatchString(accountID) {
		v.fail("%s requires account_id to be a Cloudflare account ID of 32 hex characters", path)
		return creds
	}
	creds.Endpoint = "https://" + accountID + ".r2.cloudflarestorage.com"
	return creds
}

// awsSource validates an AWS source. It talks to AWS through the SDK, which resolves the
// endpoint and credentials, so url, auth and headers do not apply.
func (v *validator) awsSource(path string, raw rawSource) *AWSSource {
	if raw.URL != "" {
		v.fail("%s.url is not allowed for aws sources", path)
	}
	if raw.Auth != (rawAuth{}) {
		v.fail("%s.auth is not allowed for aws sources; credentials come from the AWS credential chain", path)
	}
	if len(raw.Headers) > 0 {
		v.fail("%s.headers is not allowed for aws sources", path)
	}
	if raw.CAFile != "" {
		v.fail("%s.ca_file is not allowed for aws sources", path)
	}
	if raw.Region == "" {
		v.fail("%s.region is required for aws sources", path)
	}
	aws := &AWSSource{
		Region:       raw.Region,
		Credentials:  AWSCredentials(valueOr(raw.Credentials, string(AWSDefaultChain))),
		RoleARN:      v.expand(path+".role_arn", raw.RoleARN),
		ExternalID:   v.expand(path+".external_id", raw.ExternalID),
		MaxScanBytes: defaultMaxScanBytes,
	}
	switch aws.Credentials {
	case AWSDefaultChain:
		if raw.ExternalID != "" && raw.RoleARN == "" {
			v.fail("%s.external_id is allowed only with role_arn", path)
		}
	case AWSIdentity:
		if raw.RoleARN == "" {
			v.fail("%s.role_arn is required with credentials: identity", path)
		}
		if raw.ExternalID != "" {
			v.fail("%s.external_id is not allowed with credentials: identity", path)
		}
	default:
		v.fail("%s.credentials must be default or identity, got %q", path, raw.Credentials)
	}
	if raw.MaxScanBytes != "" {
		aws.MaxScanBytes = v.byteSize(path+".max_scan_bytes", raw.MaxScanBytes)
	}
	return aws
}

// onlyFor reports a source field that is set on a source of another type.
func (v *validator) onlyFor(path string, set bool, sourceType SourceType, allowed ...SourceType) {
	if set && !slices.Contains(allowed, sourceType) {
		v.fail("%s is allowed only for %s sources", path, joinTypes(allowed))
	}
}

func (v *validator) auth(path string, raw rawAuth) Auth {
	auth := Auth{
		Type:     AuthType(valueOr(raw.Type, string(AuthNone))),
		Token:    v.secret(path+".token", raw.Token),
		Username: v.expand(path+".username", raw.Username),
		Password: v.secret(path+".password", raw.Password),
	}
	if auth.Type != AuthEKS && (raw.Cluster != "" || raw.AWSSource != "") {
		v.fail("%s: cluster and aws_source are allowed only for eks auth", path)
	}
	switch auth.Type {
	case AuthNone:
		if auth.Token != "" || auth.Username != "" || auth.Password != "" {
			v.fail("%s: credentials given but type is none", path)
		}
	case AuthBearer:
		if auth.Token == "" {
			v.fail("%s.token is required for bearer auth", path)
		}
	case AuthBasic:
		if auth.Username == "" || auth.Password == "" {
			v.fail("%s: username and password are required for basic auth", path)
		}
	case AuthEKS:
		if auth.Token != "" || auth.Username != "" || auth.Password != "" {
			v.fail("%s: eks auth takes no token, username or password", path)
		}
		if !eksClusterName.MatchString(raw.Cluster) {
			v.fail("%s.cluster must be an EKS cluster name, got %q", path, raw.Cluster)
		}
		// sourceReferences resolves the aws source once all sources exist.
		auth.EKS = &EKSAuth{Cluster: raw.Cluster}
	default:
		v.fail("%s.type must be none, bearer, basic or eks, got %q", path, raw.Type)
	}
	return auth
}

// grantWildcard matches every value of its position in a grant (identities.Wildcard), so it
// cannot name a project, service or environment.
const grantWildcard = "*"

// project adds the project's services to cfg.Services. Service names are global, because
// queries, audit records and result handles address a service by name alone.
func (v *validator) project(name string, raw rawProject, cfg *Config) *Project {
	path := "projects." + name
	project := &Project{Name: name, Description: raw.Description, Services: map[string]*Service{}}
	if name == grantWildcard {
		v.fail("%s: %q is reserved: it is the grant wildcard", path, name)
	}
	if len(raw.Services) == 0 {
		v.fail("%s.services: at least one service is required", path)
	}
	for _, svcName := range slices.Sorted(maps.Keys(raw.Services)) {
		svcPath := path + ".services." + svcName
		if svcName == grantWildcard {
			v.fail("%s: %q is reserved: it is the grant wildcard", svcPath, svcName)
		}
		if other, ok := cfg.Services[svcName]; ok {
			v.fail("%s: service name is already used in project %s", svcPath, other.Project.Name)
			continue
		}
		svc := v.service(svcPath, svcName, raw.Services[svcName], cfg.Sources)
		svc.Project = project
		project.Services[svcName] = svc
		cfg.Services[svcName] = svc
	}
	return project
}

func (v *validator) service(path, name string, raw rawService, sources map[string]*Source) *Service {
	svc := &Service{
		Name:         name,
		Description:  raw.Description,
		Repository:   raw.Repository,
		Environments: map[string]*Environment{},
	}
	// The repository is returned to agents and linked in the admin UI.
	if repositoryCredentials(raw.Repository) {
		v.fail("%s.repository must not contain a password, an http(s) username or a query: it is returned to agents", path)
	}
	if len(raw.Environments) == 0 {
		v.fail("%s.environments: at least one environment is required", path)
	}
	for envName, re := range raw.Environments {
		envPath := path + ".environments." + envName
		if envName == grantWildcard {
			v.fail("%s: %q is reserved: it is the grant wildcard", envPath, envName)
		}
		env := &Environment{Name: envName}
		if re.Errors != nil {
			env.Errors = v.errorBinding(envPath+".errors", *re.Errors, sources)
		}
		if re.Logs != nil {
			env.Logs = v.logBinding(envPath+".logs", *re.Logs, sources)
		}
		if re.Metrics != nil {
			env.Metrics = v.metricBinding(envPath+".metrics", *re.Metrics, sources)
		}
		if re.Traces != nil {
			env.Traces = v.traceBinding(envPath+".traces", *re.Traces, sources)
		}
		if re.Workloads != nil {
			env.Workloads = v.workloadBinding(envPath+".workloads", *re.Workloads, sources)
		}
		if re.Images != nil {
			env.Images = v.imageBinding(envPath+".images", *re.Images, sources)
		}
		if re.Resources != nil {
			env.Resources = v.resourceBinding(envPath+".resources", *re.Resources, sources)
		}
		if re.Alerts != nil {
			env.Alerts = v.alertBinding(envPath+".alerts", *re.Alerts, sources)
		}
		if re.Workflows != nil {
			env.Workflows = v.workflowBinding(envPath+".workflows", *re.Workflows, sources)
		}
		if re.Data != nil {
			env.Data = v.dataBinding(envPath+".data", *re.Data, sources)
		}
		if re.Audit != nil {
			env.Audit = &AccountBinding{Source: v.sourceRef(envPath+".audit.source", re.Audit.Source, sources, SourceAWS)}
		}
		if re.Costs != nil {
			env.Costs = &AccountBinding{Source: v.sourceRef(envPath+".costs.source", re.Costs.Source, sources, SourceAWS)}
		}
		if len(env.Capabilities()) == 0 {
			v.fail("%s: at least one of errors, logs, metrics, traces, workloads, images, resources, alerts, workflows, data, audit or costs is required", envPath)
		}
		svc.Environments[envName] = env
	}
	svc.Signals = v.signals(path+".signals", raw.Signals, svc.Environments)
	return svc
}

// signals validates the signals in the dialect of the service's metrics backend, which all
// metrics environments must share.
func (v *validator) signals(path string, raw map[string]yaml.Node, envs map[string]*Environment) map[string]Signal {
	signals := map[string]Signal{}
	if len(raw) == 0 {
		return signals
	}
	var metrics *MetricBinding
	var types []SourceType
	for _, env := range envs {
		if env.Metrics != nil && env.Metrics.Source != nil && !slices.Contains(types, env.Metrics.Source.Type) {
			metrics = env.Metrics
			types = append(types, env.Metrics.Source.Type)
		}
	}
	switch {
	case len(types) == 0:
		v.fail("%s: signals require an environment with metrics", path)
		return signals
	case len(types) > 1:
		names := make([]string, len(types))
		for i, t := range types {
			names[i] = string(t)
		}
		slices.Sort(names)
		v.fail("%s: signals require all metrics environments to use one source type, got %s", path, strings.Join(names, ", "))
		return signals
	}
	dialect := metrics.Dialect()
	for name, node := range raw {
		query, err := signalQuery(node, dialect)
		if err != nil {
			v.fail("%s.%s: %v", path, name, err)
			continue
		}
		switch dialect {
		case api.DialectCloudflareMetric:
			v.signalResources(path+"."+name, query, envs)
		case api.DialectCloudWatchMetric:
			v.signalPerformanceInsights(path+"."+name, query, envs)
		}
		signals[name] = Signal{Dialect: dialect, Query: query}
	}
	return signals
}

// signalResources requires the resource kind a Cloudflare signal reads in every metrics
// environment, so the signal does not fail in some of them only.
func (v *validator) signalResources(path, query string, envs map[string]*Environment) {
	q, err := telemetry.DecodeCloudflareMetricQuery(query)
	if err != nil {
		v.fail("%s: %v", path, err)
		return
	}
	kind := telemetry.CloudflareMetrics[q.Metric].Resource
	if kind == telemetry.CloudflareScript {
		return
	}
	for envName, env := range envs {
		if env.Metrics != nil && len(env.Metrics.CloudflareResources[kind]) == 0 {
			v.fail("%s: metric %s needs %s in the metrics binding of environment %s", path, q.Metric, kind, envName)
		}
	}
}

// signalPerformanceInsights requires a Performance Insights signal to fit the metrics binding
// of every environment, so the signal does not fail in some of them only. A db.* or os.* metric
// with a stat is refused on AWS/RDS, as at query time.
func (v *validator) signalPerformanceInsights(path, query string, envs map[string]*Environment) {
	q, err := telemetry.DecodeCloudWatchMetricQuery(query)
	if err != nil || !telemetry.IsPerformanceInsightsMetric(q.Metric) {
		return
	}
	if !q.PerformanceInsights() {
		for envName, env := range envs {
			if env.Metrics != nil && env.Metrics.Namespace == "AWS/RDS" {
				v.fail("%s: %s is a Performance Insights metric, which takes no stat; environment %s binds AWS/RDS", path, q.Metric, envName)
			}
		}
		return
	}
	instance := q.Dimensions["DBInstanceIdentifier"]
	for name := range q.Dimensions {
		if name != "DBInstanceIdentifier" {
			v.fail("%s: a Performance Insights signal takes only the dimension DBInstanceIdentifier", path)
		}
	}
	for envName, env := range envs {
		m := env.Metrics
		if m == nil {
			continue
		}
		instances := m.Dimensions["DBInstanceIdentifier"]
		switch {
		case m.Namespace != "AWS/RDS" || len(m.Dimensions) != 1 || instances == nil:
			v.fail("%s: Performance Insights metric %s needs a metrics binding of namespace AWS/RDS with only the DBInstanceIdentifier dimension in environment %s", path, q.Metric, envName)
		case instance != "" && !slices.Contains(instances, instance):
			v.fail("%s: DBInstanceIdentifier %q is not bound in environment %s", path, instance, envName)
		case q.By != "" && instance == "" && len(instances) > 1:
			v.fail("%s: a grouped Performance Insights signal must name one DBInstanceIdentifier, environment %s binds %d", path, envName, len(instances))
		}
	}
}

// signalQuery returns the signal as query text of the dialect: PromQL as written, or the
// canonical JSON of a structured metric query.
func signalQuery(node yaml.Node, dialect api.Dialect) (string, error) {
	switch node.Kind {
	case yaml.ScalarNode:
		if dialect != api.DialectPromQL {
			return "", fmt.Errorf("a string signal is PromQL, but the metrics dialect is %s; use a mapping", dialect)
		}
		if _, err := parser.NewParser(parser.Options{}).ParseExpr(node.Value); err != nil {
			return "", fmt.Errorf("invalid PromQL: %v", err)
		}
		return node.Value, nil
	case yaml.MappingNode:
		// The mapping goes through JSON, so it gets the same strict decoding as a native query.
		var fields map[string]any
		if err := node.Decode(&fields); err != nil {
			return "", err
		}
		text, err := json.Marshal(fields)
		if err != nil {
			return "", err
		}
		switch dialect {
		case api.DialectCloudflareMetric:
			return canonical(string(text), telemetry.DecodeCloudflareMetricQuery)
		case api.DialectCloudWatchMetric:
			return canonical(string(text), telemetry.DecodeCloudWatchMetricQuery)
		}
		return "", fmt.Errorf("a mapping signal needs cloudflare or aws metrics, but the metrics dialect is %s", dialect)
	}
	return "", errors.New("must be a PromQL string or a mapping")
}

// canonical decodes a structured query and encodes it again, so the stored text holds only
// known fields in a stable order.
func canonical[T any](text string, decode func(string) (T, error)) (string, error) {
	query, err := decode(text)
	if err != nil {
		return "", err
	}
	encoded, err := json.Marshal(query)
	return string(encoded), err
}

func (v *validator) errorBinding(path string, raw rawErrorBinding, sources map[string]*Source) *ErrorBinding {
	src := v.sourceRef(path+".source", raw.Source, sources, SourceSentry, SourceBetterStack)
	if raw.Environment == "" {
		v.fail("%s.environment is required", path)
	}
	binding := &ErrorBinding{Source: src, Environment: raw.Environment}
	if src == nil {
		return binding
	}
	switch src.Type {
	case SourceSentry:
		if raw.Application != "" {
			v.fail("%s.application is not allowed for sentry sources", path)
		}
		if raw.Project == "" {
			v.fail("%s.project is required", path)
		}
		binding.Project, binding.Query = raw.Project, strings.TrimSpace(raw.Query)
	case SourceBetterStack:
		if raw.Project != "" {
			v.fail("%s.project is not allowed for betterstack sources; use application", path)
		}
		// Better Stack's query matches a substring of the type or message, which cannot isolate a service.
		if raw.Query != "" {
			v.fail("%s.query is not allowed for betterstack sources: a substring filter is not a scope", path)
		}
		if !betterStackApplicationID.MatchString(raw.Application) {
			v.fail("%s.application must be a Better Stack application ID (digits), got %q", path, raw.Application)
		}
		binding.Application = raw.Application
	}
	return binding
}

func (v *validator) logBinding(path string, raw rawBinding, sources map[string]*Source) *LogBinding {
	src := v.sourceRef(path+".source", raw.Source, sources, SourceLoki, SourceCloudflare, SourceAWS, SourceVercel)
	binding := &LogBinding{Source: src}
	if src == nil {
		// The source type is unknown, but the fields can still be checked on their own.
		if raw.Selector != "" {
			v.selector(path, raw.Selector, parseLogSelector)
		}
		if raw.LogGroups != nil {
			v.logGroups(path, raw.LogGroups)
		}
		if hasKey(raw.AggregateFields) {
			v.aggregateFields(path, raw.AggregateFields)
		}
		return binding
	}
	switch src.Type {
	case SourceLoki:
		v.bindingFields(path, raw, src, "selector", "max_range", "heavy_range")
		binding.Selector = v.selector(path, raw.Selector, parseLogSelector)
		binding.Read = v.logReadLimits(path+".max_range", raw.MaxRange, path+".heavy_range", raw.HeavyRange, v.logRead)
	case SourceCloudflare:
		if raw.Bucket != "" || raw.Prefix != "" {
			if raw.Script != "" {
				v.fail("%s: set exactly one of script (Workers Observability) or bucket (R2 objects)", path)
			}
			v.bindingFields(path, raw, src, "script", "bucket", "prefix")
			binding.R2 = v.r2Logs(path, raw, src)
			break
		}
		v.bindingFields(path, raw, src, "script")
		binding.Script = v.script(path, raw.Script)
	case SourceAWS:
		if raw.Bucket != "" || raw.Prefix != "" || raw.LoadBalancer != "" {
			v.bindingFields(path, raw, src, "bucket", "prefix", "load_balancer")
			binding.ALB = v.albLogs(path, raw, src)
			break
		}
		v.bindingFields(path, raw, src, "log_groups", "aggregate_fields")
		binding.LogGroups = v.logGroups(path, raw.LogGroups)
		if hasKey(raw.AggregateFields) {
			binding.AggregateFields = v.aggregateFields(path, raw.AggregateFields)
		}
	case SourceVercel:
		v.bindingFields(path, raw, src, "project", "environment")
		binding.Project, binding.Environment = v.vercelProject(path, raw.Project, raw.Environment)
	}
	return binding
}

func (v *validator) metricBinding(path string, raw rawBinding, sources map[string]*Source) *MetricBinding {
	src := v.sourceRef(path+".source", raw.Source, sources, SourcePrometheus, SourceCloudflare, SourceAWS)
	binding := &MetricBinding{Source: src}
	if src == nil {
		// The source type is unknown, but the fields can still be checked on their own.
		if raw.Selector != "" {
			v.selector(path, raw.Selector, parseMetricSelector)
		}
		if raw.Dimensions != nil {
			v.dimensions(path, raw.Dimensions)
		}
		return binding
	}
	switch src.Type {
	case SourcePrometheus:
		v.bindingFields(path, raw, src, "selector")
		binding.Selector = v.selector(path, raw.Selector, parseMetricSelector)
	case SourceCloudflare:
		v.bindingFields(path, raw, src, "script", "durable_object_namespaces", "d1_databases", "queues", "r2_buckets")
		binding.Script = v.script(path, raw.Script)
		binding.CloudflareResources = v.cloudflareResources(path, raw)
	case SourceAWS:
		v.bindingFields(path, raw, src, "namespace", "dimensions")
		if raw.Namespace == "" {
			v.fail("%s.namespace is required for aws sources", path)
		}
		binding.Namespace = raw.Namespace
		binding.Dimensions = v.metricDimensions(path, raw.Namespace, raw.Dimensions)
	}
	return binding
}

// awsPublishedNamespaces are namespaces AWS features publish outside AWS/. Like an AWS/
// namespace, each holds the metrics of every resource of its feature in the account.
var awsPublishedNamespaces = []string{
	"ApplicationSignals", "CWAgent", "CloudWatchSynthetics", "ContainerInsights",
	"ECS/ContainerInsights", "Glue", "LambdaInsights",
}

// metricDimensions lets a custom namespace omit dimensions: the application publishes it, so
// the namespace alone is the scope, and its metrics may have no dimensions at all. A namespace
// AWS publishes holds every resource of its service in the account, so it needs dimensions.
func (v *validator) metricDimensions(path, namespace string, raw map[string]dimensionValues) map[string][]string {
	awsPublished := strings.HasPrefix(namespace, "AWS/") || slices.Contains(awsPublishedNamespaces, namespace)
	if raw == nil {
		if awsPublished {
			v.fail("%s.dimensions are required for namespace %s, which holds every resource of its AWS service; only a custom namespace may omit them", path, namespace)
		}
		return map[string][]string{}
	}
	if len(raw) == 0 && !awsPublished {
		v.fail("%s.dimensions must not be empty; leave it out to bind the whole namespace %s", path, namespace)
		return map[string][]string{}
	}
	return v.dimensions(path, raw)
}

// alertBinding takes a Prometheus selector; alerts carry the labels of the series their rule
// evaluated, plus the rule's own labels. loki_source adds the ruler of a loki source.
func (v *validator) alertBinding(path string, raw rawBinding, sources map[string]*Source) *AlertBinding {
	binding := &AlertBinding{
		Source:   v.sourceRef(path+".source", raw.Source, sources, SourcePrometheus, SourceGrafana),
		Selector: v.selector(path, raw.Selector, parseMetricSelector),
	}
	if binding.Source != nil {
		v.bindingFields(path, raw, binding.Source, "selector", "loki_source")
	}
	if raw.LokiSource != "" {
		binding.LokiRuler = v.sourceRef(path+".loki_source", raw.LokiSource, sources, SourceLoki)
	}
	return binding
}

// workflowBinding binds the Workflows of one Worker script; Sonda matches them by script name.
func (v *validator) workflowBinding(path string, raw rawBinding, sources map[string]*Source) *WorkflowBinding {
	src := v.sourceRef(path+".source", raw.Source, sources, SourceCloudflare)
	if src != nil {
		v.bindingFields(path, raw, src, "script")
	}
	return &WorkflowBinding{Source: src, Script: v.script(path, raw.Script)}
}

func (v *validator) traceBinding(path string, raw rawBinding, sources map[string]*Source) *TraceBinding {
	src := v.sourceRef(path+".source", raw.Source, sources, SourceTempo, SourceCloudflare, SourceSentry)
	binding := &TraceBinding{Source: src}
	if src == nil {
		return binding
	}
	switch src.Type {
	case SourceTempo:
		v.bindingFields(path, raw, src, "service")
		if raw.Service == "" {
			v.fail("%s.service is required for tempo sources", path)
		}
		binding.ServiceName = raw.Service
	case SourceCloudflare:
		v.bindingFields(path, raw, src, "script")
		binding.Script = v.script(path, raw.Script)
	case SourceSentry:
		v.bindingFields(path, raw, src, "project", "environment")
		if raw.Project == "" {
			v.fail("%s.project is required for sentry sources", path)
		}
		if raw.Environment == "" {
			v.fail("%s.environment is required for sentry sources", path)
		}
		binding.Project, binding.Environment = raw.Project, raw.Environment
	}
	return binding
}

var (
	// kubernetesNamespace is a DNS-1123 label.
	kubernetesNamespace = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
	// kubernetesLabelKey is an optional DNS subdomain prefix and a name of at most 63 characters.
	kubernetesLabelKey   = regexp.MustCompile(`^([a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?/)?[A-Za-z0-9]([-A-Za-z0-9_.]{0,61}[A-Za-z0-9])?$`)
	kubernetesLabelValue = regexp.MustCompile(`^[A-Za-z0-9]([-A-Za-z0-9_.]{0,61}[A-Za-z0-9])?$`)
)

// ecsName is the name of an ECS cluster or service: letters, digits, hyphens and underscores.
var ecsName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,255}$`)

// flyApp is a Fly.io app name: lowercase letters, digits and hyphens.
var flyApp = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// workloadBinding validates the variant of the source type. Kubernetes requires a namespace and
// at least one exact label; empty values are rejected, so the scope never selects every object
// without the label. Alone, nodes: true binds the cluster's nodes instead. ECS requires a cluster
// and a service, both exact names. Fly requires an exact app name.
func (v *validator) workloadBinding(path string, raw rawWorkloadBinding, sources map[string]*Source) *WorkloadBinding {
	src := v.sourceRef(path+".source", raw.Source, sources, SourceKubernetes, SourceAWS, SourceFly)
	binding := &WorkloadBinding{Source: src}
	if src == nil {
		return binding
	}
	kubernetesFields := raw.Namespace != "" || raw.Labels != nil
	ecsFields := raw.Cluster != "" || raw.Service != ""
	if raw.App != "" && src.Type != SourceFly {
		v.fail("%s: app is allowed for fly sources only", path)
	}
	switch src.Type {
	case SourceFly:
		if kubernetesFields || ecsFields || raw.Nodes {
			v.fail("%s: namespace, labels, nodes, cluster and service are not allowed for fly sources", path)
		}
		if !flyApp.MatchString(raw.App) {
			v.fail("%s.app %q must be a Fly.io app name", path, raw.App)
		}
		binding.FlyApp = raw.App
	case SourceKubernetes:
		if ecsFields {
			v.fail("%s: cluster and service are not allowed for kubernetes sources", path)
		}
		if raw.Nodes {
			if kubernetesFields {
				v.fail("%s: nodes binds the whole cluster's nodes; namespace and labels are not allowed with it", path)
			}
			binding.Nodes = true
			return binding
		}
		if !kubernetesNamespace.MatchString(raw.Namespace) {
			v.fail("%s.namespace %q must be a Kubernetes namespace name", path, raw.Namespace)
		}
		if len(raw.Labels) == 0 {
			v.fail("%s.labels must have at least one label, e.g. app.kubernetes.io/name: engine-api", path)
		}
		for key, value := range raw.Labels {
			if !kubernetesLabelKey.MatchString(key) {
				v.fail("%s.labels: %q is not a valid label key", path, key)
			}
			if !kubernetesLabelValue.MatchString(value) {
				v.fail("%s.labels.%s: %q must be a non-empty label value", path, key, value)
			}
		}
		binding.Namespace, binding.Labels = raw.Namespace, raw.Labels
	case SourceAWS:
		if kubernetesFields || raw.Nodes {
			v.fail("%s: namespace, labels and nodes are not allowed for aws sources", path)
		}
		if !ecsName.MatchString(raw.Cluster) {
			v.fail("%s.cluster %q must be an ECS cluster name (not an ARN)", path, raw.Cluster)
		}
		if !ecsName.MatchString(raw.Service) {
			v.fail("%s.service %q must be an ECS service name (not an ARN)", path, raw.Service)
		}
		binding.Cluster, binding.ECSService = raw.Cluster, raw.Service
	}
	return binding
}

const maxImageRepositories = 20

// ecrRepository is an ECR repository name: lowercase path segments separated by slashes.
var ecrRepository = regexp.MustCompile(`^(?:[a-z0-9]+(?:[._-][a-z0-9]+)*/)*[a-z0-9]+(?:[._-][a-z0-9]+)*$`)

// imageBinding requires 1 to 20 unique, exact ECR repository names: no ARNs, URIs or patterns.
func (v *validator) imageBinding(path string, raw rawImageBinding, sources map[string]*Source) *ImageBinding {
	src := v.sourceRef(path+".source", raw.Source, sources, SourceAWS)
	if len(raw.Repositories) == 0 || len(raw.Repositories) > maxImageRepositories {
		v.fail("%s.repositories must list 1 to %d repositories", path, maxImageRepositories)
	}
	seen := map[string]bool{}
	for _, repo := range raw.Repositories {
		// A registry URI is a valid repository name too, but never the intended one.
		if len(repo) > 256 || !ecrRepository.MatchString(repo) || strings.Contains(repo, ".dkr.ecr.") {
			v.fail("%s.repositories: %q must be an ECR repository name (not an ARN or URI)", path, repo)
		}
		if seen[repo] {
			v.fail("%s.repositories: %q is listed twice", path, repo)
		}
		seen[repo] = true
	}
	return &ImageBinding{Source: src, Repositories: raw.Repositories}
}

const (
	maxBoundResources = 20
	// maxBoundCertificates is higher: a service that serves customer domains has one each.
	maxBoundCertificates = 50
	// maxBoundAlarms is higher: a service often has an alarm per signal.
	maxBoundAlarms = 50
)

var (
	// rdsIdentifier is a DB cluster or instance identifier: a letter, then letters, numbers and
	// hyphens. RDS stores identifiers lowercase, so the binding must match what it returns.
	rdsIdentifier = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
	// rdsParameterGroup is a parameter group name, stored lowercase; default groups contain dots.
	rdsParameterGroup = regexp.MustCompile(`^[a-z][a-z0-9.-]{0,254}$`)
	// elastiCacheID is a replication group ID, stored lowercase like RDS identifiers.
	elastiCacheID = regexp.MustCompile(`^[a-z][a-z0-9-]{0,39}$`)
	// lambdaName is an unqualified function name, not an ARN or a name with a version or alias.
	lambdaName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	eksName    = regexp.MustCompile(`^[0-9A-Za-z][A-Za-z0-9_-]{0,99}$`)
	acmARN     = regexp.MustCompile(`^arn:aws[a-z-]*:acm:([a-z0-9-]+):[0-9]{12}:certificate/[A-Za-z0-9-]+$`)
	// loadBalancerARN is the ARN of an Application or Network Load Balancer.
	loadBalancerARN = regexp.MustCompile(`^arn:aws[a-z-]*:elasticloadbalancing:([a-z0-9-]+):[0-9]{12}:loadbalancer/(?:app|net)/[A-Za-z0-9-]{1,32}/[0-9a-f]{1,32}$`)
	// secretName is a Secrets Manager secret name; a colon, and so an ARN, is not allowed.
	secretName    = regexp.MustCompile(`^[A-Za-z0-9/_+=.@-]{1,512}$`)
	securityGroup = regexp.MustCompile(`^sg-[0-9a-f]{8,17}$`)
	vpcID         = regexp.MustCompile(`^vpc-[0-9a-f]{8,17}$`)
	// alarmName is a CloudWatch alarm name: any printable text, matched exactly.
	alarmName = regexp.MustCompile(`^[^\x00-\x1f\x7f]{1,255}$`)
	// autoScalingGroup is an Auto Scaling group name: any printable text, spaces included.
	autoScalingGroup = regexp.MustCompile(`^[^\x00-\x1f\x7f]{1,255}$`)
	// logGroupName is a CloudWatch Logs log group name; a colon, and so an ARN, is not allowed.
	logGroupName = regexp.MustCompile(`^[.\-_/#A-Za-z0-9]{1,512}$`)
)

// resourceBinding requires at least one resource, each list unique and at most 20 entries long
// (certificates and alarms 50), with exact identifiers (no patterns), and ARNs only where AWS
// addresses the resource by ARN (certificates, load balancers); their region must be the source's.
func (v *validator) resourceBinding(path string, raw rawResourceBinding, sources map[string]*Source) *ResourceBinding {
	src := v.sourceRef(path+".source", raw.Source, sources, SourceAWS)
	notARN := func(valid func(string) bool) func(string) bool {
		return func(s string) bool { return valid(s) && !strings.HasPrefix(s, "arn:") }
	}
	lists := []struct {
		field  string
		values []string
		valid  func(string) bool
		what   string
		max    int
	}{
		{"rds_clusters", raw.RDSClusters, rdsIdentifier.MatchString, "a lowercase DB cluster identifier (not an ARN)", maxBoundResources},
		{"rds_instances", raw.RDSInstances, rdsIdentifier.MatchString, "a lowercase DB instance identifier (not an ARN)", maxBoundResources},
		{"elasticache", raw.ElastiCache, elastiCacheID.MatchString, "a lowercase ElastiCache replication group ID (not an ARN)", maxBoundResources},
		{"certificates", raw.Certificates, acmARN.MatchString, "an ACM certificate ARN", maxBoundCertificates},
		{"lambdas", raw.Lambdas, lambdaName.MatchString, "a Lambda function name (not an ARN, version or alias)", maxBoundResources},
		{"eks_clusters", raw.EKSClusters, eksName.MatchString, "an EKS cluster name (not an ARN)", maxBoundResources},
		{"load_balancers", raw.LoadBalancers, loadBalancerARN.MatchString, "the ARN of an Application or Network Load Balancer", maxBoundResources},
		{"rds_cluster_parameter_groups", raw.RDSClusterParameterGroups, rdsParameterGroup.MatchString, "a lowercase DB cluster parameter group name (not an ARN)", maxBoundResources},
		{"rds_parameter_groups", raw.RDSParameterGroups, rdsParameterGroup.MatchString, "a lowercase DB parameter group name (not an ARN)", maxBoundResources},
		{"eks_access_entries", raw.EKSAccessEntries, eksName.MatchString, "an EKS cluster name (not an ARN)", maxBoundResources},
		{"secrets", raw.Secrets, secretName.MatchString, "a Secrets Manager secret name (not an ARN)", maxBoundResources},
		{"security_groups", raw.SecurityGroups, securityGroup.MatchString, "a security group ID (sg-...)", maxBoundResources},
		{"vpcs", raw.VPCs, vpcID.MatchString, "a VPC ID (vpc-...)", maxBoundResources},
		{"ecr_repositories", raw.ECRRepositories, func(s string) bool {
			return len(s) <= 256 && ecrRepository.MatchString(s) && !strings.Contains(s, ".dkr.ecr.")
		}, "an ECR repository name (not an ARN or URI)", maxBoundResources},
		{"alarms", raw.Alarms, notARN(alarmName.MatchString), "a CloudWatch alarm name (not an ARN or pattern)", maxBoundAlarms},
		{"autoscaling_groups", raw.AutoScalingGroups, notARN(autoScalingGroup.MatchString), "an Auto Scaling group name (not an ARN)", maxBoundResources},
		{"log_groups", raw.LogGroups, logGroupName.MatchString, "a CloudWatch Logs log group name (not an ARN or pattern)", maxBoundResources},
		{"s3_buckets", raw.S3Buckets, bucketName.MatchString, "an S3 bucket name (not an ARN)", maxBoundResources},
		{"backup_vaults", raw.BackupVaults, backupVaultName.MatchString, "an AWS Backup vault name (not an ARN)", maxBoundResources},
	}
	total := 0
	for _, list := range lists {
		total += len(list.values)
		if len(list.values) > list.max {
			v.fail("%s.%s must list at most %d entries", path, list.field, list.max)
		}
		seen := map[string]bool{}
		for _, value := range list.values {
			if !list.valid(value) {
				v.fail("%s.%s: %q must be %s", path, list.field, value, list.what)
			}
			if seen[value] {
				v.fail("%s.%s: %q is listed twice", path, list.field, value)
			}
			seen[value] = true
		}
	}
	if total == 0 {
		fields := make([]string, len(lists))
		for i, list := range lists {
			fields[i] = list.field
		}
		v.fail("%s: at least one of %s is required", path, strings.Join(fields, ", "))
	}
	if src != nil && src.AWS != nil {
		for _, region := range []struct {
			field  string
			values []string
			arn    *regexp.Regexp
		}{{"certificates", raw.Certificates, acmARN}, {"load_balancers", raw.LoadBalancers, loadBalancerARN}} {
			for _, arn := range region.values {
				if m := region.arn.FindStringSubmatch(arn); m != nil && m[1] != src.AWS.Region {
					v.fail("%s.%s: %q is not in the region of source %s (%s)", path, region.field, arn, src.Name, src.AWS.Region)
				}
			}
		}
	}
	return &ResourceBinding{
		Source:                    src,
		RDSClusters:               raw.RDSClusters,
		RDSInstances:              raw.RDSInstances,
		ElastiCache:               raw.ElastiCache,
		Certificates:              raw.Certificates,
		Lambdas:                   raw.Lambdas,
		EKSClusters:               raw.EKSClusters,
		LoadBalancers:             raw.LoadBalancers,
		RDSClusterParameterGroups: raw.RDSClusterParameterGroups,
		RDSParameterGroups:        raw.RDSParameterGroups,
		EKSAccessEntries:          raw.EKSAccessEntries,
		Secrets:                   raw.Secrets,
		SecurityGroups:            raw.SecurityGroups,
		VPCs:                      raw.VPCs,
		ECRRepositories:           raw.ECRRepositories,
		Alarms:                    raw.Alarms,
		AutoScalingGroups:         raw.AutoScalingGroups,
		LogGroups:                 raw.LogGroups,
		S3Buckets:                 raw.S3Buckets,
		BackupVaults:              raw.BackupVaults,
	}
}

var (
	contemberSlug   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)
	graphQLName     = regexp.MustCompile(`^[_A-Za-z][_0-9A-Za-z]*$`)
	denyFieldFormat = regexp.MustCompile(`^(\*|[_A-Za-z][_0-9A-Za-z]*)\.[_A-Za-z][_0-9A-Za-z]*$`)
)

func (v *validator) dataBinding(path string, raw rawDataBinding, sources map[string]*Source) *DataBinding {
	src := v.sourceRef(path+".source", raw.Source, sources, SourceContember, SourceAWS)
	if src != nil && src.Type == SourceAWS {
		return v.sqlDataBinding(path, raw, src)
	}
	if raw.SQLFunction != "" || raw.Database != "" {
		v.fail("%s: sql_function and database belong to an aws source", path)
	}
	binding := &DataBinding{Source: src, Project: raw.Project, Stage: valueOr(raw.Stage, "live")}
	if !contemberSlug.MatchString(binding.Project) {
		v.fail("%s.project must be a Contember project slug, got %q", path, raw.Project)
	}
	if !contemberSlug.MatchString(binding.Stage) {
		v.fail("%s.stage must be a Contember stage slug, got %q", path, raw.Stage)
	}
	seen := map[string]bool{}
	for _, name := range raw.Entities {
		if !graphQLName.MatchString(name) || seen[name] {
			v.fail("%s.entities: %q must be a unique entity name", path, name)
		}
		seen[name] = true
	}
	var allowed map[string][]string
	// A key that is present but null or empty fails, so a blank allowlist never opens every field.
	if hasKey(raw.AllowFields) && (raw.AllowFields.Decode(&allowed) != nil || len(allowed) == 0) {
		v.fail("%s.allow_fields must map at least one entity to a list of its fields", path)
	}
	for _, entity := range slices.Sorted(maps.Keys(allowed)) {
		// Without this rule, an allow_fields entry alone would leave every other entity open.
		if !seen[entity] {
			v.fail("%s.allow_fields: %q must be listed in entities", path, entity)
		}
		fields := allowed[entity]
		if len(fields) == 0 {
			v.fail("%s.allow_fields.%s must list at least one field", path, entity)
		}
		for i, field := range fields {
			if !graphQLName.MatchString(field) || slices.Contains(fields[:i], field) {
				v.fail("%s.allow_fields.%s: %q must be a unique field name", path, entity, field)
			}
		}
	}
	for _, field := range raw.DenyFields {
		if !denyFieldFormat.MatchString(field) {
			v.fail("%s.deny_fields: %q must be Entity.field or *.field", path, field)
		}
	}
	binding.Entities = raw.Entities
	binding.AllowFields = allowed
	binding.DenyFields = raw.DenyFields
	return binding
}

var (
	// lambdaFunctionName is a Lambda function name, not an ARN.
	lambdaFunctionName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	postgresDatabase   = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}$`)
)

// sqlDataBinding binds one database served by a sonda-sql-relay Lambda function in the aws
// source's account and region.
func (v *validator) sqlDataBinding(path string, raw rawDataBinding, src *Source) *DataBinding {
	if raw.Project != "" || raw.Stage != "" || raw.Entities != nil || hasKey(raw.AllowFields) || raw.DenyFields != nil {
		v.fail("%s: project, stage, entities, allow_fields and deny_fields belong to a contember source", path)
	}
	if !lambdaFunctionName.MatchString(raw.SQLFunction) {
		v.fail("%s.sql_function must be a Lambda function name (not an ARN), got %q", path, raw.SQLFunction)
	}
	if !postgresDatabase.MatchString(raw.Database) {
		v.fail("%s.database must be a database name, got %q", path, raw.Database)
	}
	if !v.hasIdentity {
		v.fail("%s: an SQL binding needs the identity section: the relay verifies the requests Sonda signs", path)
	}
	return &DataBinding{Source: src, SQLFunction: raw.SQLFunction, Database: raw.Database}
}

// bindingFields reports set fields that do not belong to the binding variant of the source.
func (v *validator) bindingFields(path string, raw rawBinding, src *Source, allowed ...string) {
	fields := []struct {
		name string
		set  bool
	}{
		{"selector", raw.Selector != ""},
		{"max_range", raw.MaxRange != ""},
		{"heavy_range", raw.HeavyRange != ""},
		{"script", raw.Script != ""},
		{"log_groups", raw.LogGroups != nil},
		{"aggregate_fields", hasKey(raw.AggregateFields)},
		{"bucket", raw.Bucket != ""},
		{"prefix", raw.Prefix != ""},
		{"load_balancer", raw.LoadBalancer != ""},
		{"namespace", raw.Namespace != ""},
		{"dimensions", raw.Dimensions != nil},
		{"service", raw.Service != ""},
		{"project", raw.Project != ""},
		{"environment", raw.Environment != ""},
		{"loki_source", raw.LokiSource != ""},
		{"durable_object_namespaces", raw.DurableObjectNamespaces != nil},
		{"d1_databases", raw.D1Databases != nil},
		{"queues", raw.Queues != nil},
		{"r2_buckets", raw.R2Buckets != nil},
	}
	for _, field := range fields {
		if field.set && !slices.Contains(allowed, field.name) {
			v.fail("%s.%s is not allowed for %s sources", path, field.name, src.Type)
		}
	}
}

func (v *validator) selector(path, raw string, parse func(string) ([]*labels.Matcher, error)) *Selector {
	matchers, err := parse(raw)
	if err != nil {
		v.fail("%s.selector: %v", path, err)
	} else if !restrictsScope(matchers) {
		v.fail("%s.selector %q must contain an = or =~ matcher that rejects the empty value, e.g. app=\"name\"", path, raw)
	}
	return &Selector{Text: raw, Matchers: matchers}
}

var (
	betterStackTeamID        = regexp.MustCompile(`^t[1-9][0-9]*$`)
	betterStackApplicationID = regexp.MustCompile(`^[0-9]+$`)
)

var (
	vercelTeamID      = regexp.MustCompile(`^team_[A-Za-z0-9]+$`)
	vercelProjectID   = regexp.MustCompile(`^prj_[A-Za-z0-9]+$`)
	vercelEnvironment = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
)

// vercelProject requires the project ID, because Vercel returns no logs, not an error, for a
// project name. The environment is a value of the logs' environment field.
func (v *validator) vercelProject(path, project, environment string) (string, string) {
	if !vercelProjectID.MatchString(project) {
		v.fail("%s.project must be a Vercel project ID like prj_abc123, not the project name, got %q", path, project)
	}
	if !vercelEnvironment.MatchString(environment) {
		v.fail("%s.environment must be a Vercel environment like production or preview, got %q", path, environment)
	}
	return project, environment
}

func (v *validator) script(path, raw string) string {
	if raw == "" {
		v.fail("%s.script is required for cloudflare sources", path)
	}
	return raw
}

var (
	cloudflareHexID   = regexp.MustCompile(`^[0-9a-f]{32}$`)
	cloudflareUUID    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	r2BucketName      = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$`)
	cloudflareIDForms = map[telemetry.CloudflareResource]struct {
		pattern     *regexp.Regexp
		description string
	}{
		telemetry.CloudflareDurableObjectNamespaces: {cloudflareHexID, "a namespace ID of 32 hex characters"},
		telemetry.CloudflareD1Databases:             {cloudflareUUID, "a database UUID"},
		telemetry.CloudflareQueues:                  {cloudflareHexID, "a queue ID of 32 hex characters, not the queue name"},
		telemetry.CloudflareR2Buckets:               {r2BucketName, "a bucket name"},
	}
)

// cloudflareResources validates the name-to-ID maps of a Cloudflare metrics binding. IDs must
// have the exact form Cloudflare uses, so a name given in place of an ID fails here instead of
// matching no data.
func (v *validator) cloudflareResources(path string, raw rawBinding) map[telemetry.CloudflareResource]map[string]string {
	resources := map[telemetry.CloudflareResource]map[string]string{}
	for kind, named := range raw.cloudflareResources() {
		if named == nil {
			continue
		}
		if len(named) == 0 {
			v.fail("%s.%s must not be empty", path, kind)
			continue
		}
		form := cloudflareIDForms[kind]
		seen := map[string]string{}
		for name, id := range named {
			switch {
			case name == "":
				v.fail("%s.%s: empty resource name", path, kind)
			case !form.pattern.MatchString(id):
				v.fail("%s.%s.%s: %q must be %s", path, kind, name, id, form.description)
			case seen[id] != "":
				v.fail("%s.%s: %s and %s have the same ID %q", path, kind, min(seen[id], name), max(seen[id], name), id)
			}
			seen[id] = name
		}
		resources[kind] = named
	}
	return resources
}

// maxLogGroups is the limit of log groups in one Logs Insights query.
const maxLogGroups = 50

// logGroups requires exact names, because a pattern would widen the scope as groups are added.
// An ARN is rejected too: the Logs Insights post-check compares names within the source's
// account and region.
func (v *validator) logGroups(path string, raw []string) []string {
	if len(raw) == 0 || len(raw) > maxLogGroups {
		v.fail("%s.log_groups must have 1 to %d entries", path, maxLogGroups)
	}
	seen := map[string]bool{}
	for _, group := range raw {
		switch {
		case group == "":
			v.fail("%s.log_groups: empty log group name", path)
		case strings.Contains(group, "*"):
			v.fail("%s.log_groups: %q must be an exact name, not a pattern", path, group)
		case strings.HasPrefix(group, "arn:"):
			v.fail("%s.log_groups: %q must be a log group name, not an ARN", path, group)
		case seen[group]:
			v.fail("%s.log_groups: duplicate log group %q", path, group)
		}
		seen[group] = true
	}
	return raw
}

// maxAggregateFields bounds the allowlist of an aggregate-only binding.
const maxAggregateFields = 100

var (
	aggregateField = regexp.MustCompile(`^@?[A-Za-z_][A-Za-z0-9_]*(\.([A-Za-z0-9_]+|\*))*$`)
	// rawEventFields hold or point to the whole event, so an aggregate-only binding never allows them.
	rawEventFields = []string{"@message", "@logstream", "@log", "@ptr"}
	// insightsKeywords cannot be field names, because the query lexer reads them as keywords.
	insightsKeywords = []string{"and", "or", "not", "like", "in", "by", "as", "asc", "desc"}
)

// hasKey reports whether a mapping key was present, even with a null or empty value.
func hasKey(node yaml.Node) bool { return node.Kind != 0 }

// aggregateFields checks the allowlist of an aggregate-only Logs Insights binding: plain field
// names, where a "*" segment stands for one array index. A key that is present but null or
// empty fails, so a blank allowlist never turns into a binding that returns events.
func (v *validator) aggregateFields(path string, node yaml.Node) []string {
	var raw []string
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		node = *node.Alias
	}
	if node.Kind != yaml.SequenceNode || node.Decode(&raw) != nil {
		v.fail("%s.aggregate_fields must be a list of 1 to %d field names", path, maxAggregateFields)
		return nil
	}
	if len(raw) == 0 || len(raw) > maxAggregateFields {
		v.fail("%s.aggregate_fields must have 1 to %d entries", path, maxAggregateFields)
	}
	seen := map[string]bool{}
	for _, field := range raw {
		lower := strings.ToLower(field)
		switch {
		case !aggregateField.MatchString(field):
			v.fail("%s.aggregate_fields: %q must be a field name like country or labels.*.name (* stands for an array index)", path, field)
		case slices.Contains(rawEventFields, lower):
			v.fail("%s.aggregate_fields: %q holds the raw event and is never allowed", path, field)
		case slices.Contains(insightsKeywords, lower):
			v.fail("%s.aggregate_fields: %q is a Logs Insights keyword", path, field)
		case seen[field]:
			v.fail("%s.aggregate_fields: duplicate field %q", path, field)
		}
		seen[field] = true
	}
	return raw
}

var (
	albARN     = regexp.MustCompile(`^arn:aws[a-z-]*:elasticloadbalancing:([a-z0-9-]+):([0-9]{12}):loadbalancer/app/([A-Za-z0-9-]{1,32})/([0-9a-f]{1,32})$`)
	bucketName = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	// backupVaultName is the documented form of an AWS Backup vault name.
	backupVaultName = regexp.MustCompile(`^[a-zA-Z0-9_-]{2,50}$`)
	s3Prefix        = regexp.MustCompile(`^[A-Za-z0-9!_.'()-]+(/[A-Za-z0-9!_.'()-]+)*$`)
)

// r2Prefix is a key prefix of letters, digits and !_.'()=- segments, each followed by a slash.
var r2Prefix = regexp.MustCompile(`^([A-Za-z0-9!_.'()=-]+/)+$`)

// r2Logs requires the source's R2 credentials and a prefix that ends with a slash, so the scope
// is a folder and never the start of a sibling name; ".", ".." and "*" are refused.
func (v *validator) r2Logs(path string, raw rawBinding, src *Source) *R2Logs {
	if src.R2 == nil {
		v.fail("%s.bucket requires the r2 block (access_key_id, secret_access_key) on source %s", path, src.Name)
	}
	if !r2BucketName.MatchString(raw.Bucket) {
		v.fail("%s.bucket: %q must be an R2 bucket name", path, raw.Bucket)
	}
	if !r2Prefix.MatchString(raw.Prefix) || strings.Contains(raw.Prefix, "..") || slices.Contains(strings.Split(raw.Prefix, "/"), ".") {
		v.fail("%s.prefix: %q must be a key prefix like runs/: not empty, no leading slash, ending with a slash, no . segments, no .. and no *", path, raw.Prefix)
	}
	return &R2Logs{Bucket: raw.Bucket, Prefix: raw.Prefix}
}

// albLogs requires the ARN of an Application Load Balancer in the source's region, because its
// region and account are part of every log key, and S3 is read in the source's region.
func (v *validator) albLogs(path string, raw rawBinding, src *Source) *ALBLogs {
	if !bucketName.MatchString(raw.Bucket) {
		v.fail("%s.bucket: %q must be an S3 bucket name", path, raw.Bucket)
	}
	if raw.Prefix != "" && !s3Prefix.MatchString(raw.Prefix) {
		v.fail("%s.prefix: %q must be a key prefix without a slash at either end", path, raw.Prefix)
	}
	m := albARN.FindStringSubmatch(raw.LoadBalancer)
	if m == nil {
		v.fail("%s.load_balancer: %q must be the ARN of an Application Load Balancer", path, raw.LoadBalancer)
		return &ALBLogs{Bucket: raw.Bucket, Prefix: raw.Prefix, LoadBalancer: raw.LoadBalancer}
	}
	if src.AWS != nil && m[1] != src.AWS.Region {
		v.fail("%s.load_balancer: %q is not in the region of source %s (%s)", path, raw.LoadBalancer, src.Name, src.AWS.Region)
	}
	return &ALBLogs{
		Bucket:       raw.Bucket,
		Prefix:       raw.Prefix,
		LoadBalancer: raw.LoadBalancer,
		Region:       m[1],
		Account:      m[2],
		FileID:       "app." + m[3] + "." + m[4],
	}
}

// dimensionValues is one value of a dimension, or a list of them.
type dimensionValues []string

func (d *dimensionValues) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.ScalarNode {
		*d = dimensionValues{node.Value}
		return nil
	}
	var values []string
	if err := node.Decode(&values); err != nil {
		return errors.New("a dimension value must be a string or a list of strings")
	}
	*d = values
	return nil
}

const (
	// maxDimensionFilters is the limit of dimension filters in one ListMetrics call.
	maxDimensionFilters = 10
	// maxDimensionSeries bounds the combinations of dimension values a metric is read for.
	maxDimensionSeries = 20
)

func (v *validator) dimensions(path string, raw map[string]dimensionValues) map[string][]string {
	if len(raw) == 0 || len(raw) > maxDimensionFilters {
		v.fail("%s.dimensions must have 1 to %d entries for aws sources", path, maxDimensionFilters)
	}
	out := make(map[string][]string, len(raw))
	combinations := 1
	for name, values := range raw {
		if name == "" || len(values) == 0 || slices.Contains(values, "") {
			v.fail("%s.dimensions: names and values must not be empty", path)
		}
		seen := map[string]bool{}
		for _, value := range values {
			if seen[value] {
				v.fail("%s.dimensions.%s: %q is listed twice", path, name, value)
			}
			seen[value] = true
		}
		combinations *= len(values)
		out[name] = slices.Clone(values)
	}
	if combinations > maxDimensionSeries {
		v.fail("%s.dimensions allow %d combinations of values, at most %d", path, combinations, maxDimensionSeries)
	}
	return out
}

func (v *validator) sourceRef(path, name string, sources map[string]*Source, want ...SourceType) *Source {
	src, ok := sources[name]
	if !ok {
		v.fail("%s: unknown source %q", path, name)
		return nil
	}
	if !slices.Contains(want, src.Type) {
		v.fail("%s: source %q has type %s, expected %s", path, name, src.Type, joinTypes(want))
	}
	return src
}

func joinTypes(types []SourceType) string {
	names := make([]string, len(types))
	for i, t := range types {
		names[i] = string(t)
	}
	if len(names) == 1 {
		return names[0]
	}
	return strings.Join(names[:len(names)-1], ", ") + " or " + names[len(names)-1]
}

func (v *validator) limits(path string, raw rawLimits, base Limits) Limits {
	limits := base
	if raw.MaxRange != "" {
		limits.MaxRange = v.duration(path+".max_range", raw.MaxRange)
	}
	if raw.QueryTimeout != "" {
		limits.QueryTimeout = v.duration(path+".query_timeout", raw.QueryTimeout)
	}
	v.positive(path+".max_log_lines", raw.MaxLogLines, &limits.MaxLogLines)
	v.positive(path+".max_response_bytes", raw.MaxResponseBytes, &limits.MaxResponseBytes)
	v.positive(path+".concurrent_queries", raw.ConcurrentQueries, &limits.ConcurrentQueries)
	v.positive(path+".requests_per_minute", raw.RequestsPerMinute, &limits.RequestsPerMinute)
	v.positive(path+".max_metric_points", raw.MaxMetricPoints, &limits.MaxMetricPoints)
	if limits.MaxMetricPoints > MetricPointsCeiling {
		v.fail("%s.max_metric_points must be at most %d, the most points per series Prometheus and Loki answer", path, MetricPointsCeiling)
	}
	limits.LogRead = v.logReadLimits(path+".log_max_range", raw.LogMaxRange, path+".log_heavy_range", raw.LogHeavyRange, base.LogRead)
	v.positive(path+".data_max_rows", raw.DataMaxRows, &limits.DataMaxRows)
	v.positive(path+".data_max_depth", raw.DataMaxDepth, &limits.DataMaxDepth)
	v.positive(path+".data_max_fields", raw.DataMaxFields, &limits.DataMaxFields)
	v.positive(path+".data_max_query_bytes", raw.DataMaxQueryBytes, &limits.DataMaxQueryBytes)
	return limits
}

// logReadLimits refuses limits under a second, the shortest window a log search counts over.
func (v *validator) logReadLimits(maxPath, rawMax, heavyPath, rawHeavy string, base LogReadLimits) LogReadLimits {
	limits := base
	if rawMax != "" {
		limits.MaxRange = v.duration(maxPath, rawMax)
	}
	if rawHeavy != "" {
		limits.HeavyRange = v.duration(heavyPath, rawHeavy)
		if limits.HeavyRange >= limits.MaxRange {
			v.warn("%s is not below %s, so no query is heavy and an identity can run several long ones at once", heavyPath, maxPath)
		}
	}
	if limits.MaxRange < time.Second || limits.HeavyRange < time.Second {
		v.fail("%s and %s must be at least 1s", maxPath, heavyPath)
	}
	return limits
}

func (v *validator) duration(path, raw string) time.Duration {
	d, err := model.ParseDuration(raw)
	if err != nil || d <= 0 {
		v.fail("%s: invalid duration %q", path, raw)
	}
	return time.Duration(d)
}

func (v *validator) byteSize(path, raw string) int64 {
	size, err := humanize.ParseBytes(raw)
	if err != nil || size == 0 || size > math.MaxInt64 {
		v.fail("%s: invalid size %q, expected a size like 10GB", path, raw)
		return 0
	}
	return int64(size)
}

func (v *validator) positive(path string, raw *int, target *int) {
	if raw == nil {
		return
	}
	if *raw <= 0 {
		v.fail("%s must be positive", path)
		return
	}
	*target = *raw
}

// url checks an expanded URL. The error does not repeat the value: it can hold credentials
// from the environment or a secret file. An unescaped '/', '?' or '#' in a userinfo password
// ends the authority early and turns part of the password into the host, so a URL with '@'
// after its authority, or with a fragment, is refused.
func (v *validator) url(path, raw string) {
	const encodeHint = "; percent-encode '@' (also in the path or query), '/', '?' and '#' in a username or password, and leave out the fragment"
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		hint := ""
		if strings.Contains(raw, "@") {
			hint = encodeHint
		}
		v.fail("%s: invalid URL, expected http(s)://host[:port][/path]%s", path, hint)
		return
	}
	_, afterAuthority := splitAuthority(raw)
	if strings.Contains(raw, "#") || strings.Contains(afterAuthority, "@") {
		v.fail("%s: invalid URL%s", path, encodeHint)
	}
}

// splitAuthority splits a URL after its scheme into the authority and the rest, the way
// net/url does: the authority ends at the first '/', '?' or '#'.
func splitAuthority(raw string) (authority, rest string) {
	_, afterScheme, ok := strings.Cut(raw, "://")
	if !ok {
		return "", ""
	}
	if i := strings.IndexAny(afterScheme, "/?#"); i >= 0 {
		return afterScheme[:i], afterScheme[i:]
	}
	return afterScheme, ""
}

// repositoryCredentials reports a repository that may carry a credential. It does not rely
// on url.Parse, which rejects a token-bearing URL with a non-numeric port, and it also reads
// forms without a scheme. A username on ssh, as in ssh://git@host/repo or git@host:repo, is
// not a credential; a password, an http(s) username, '@' after the authority (a password with
// '/'), a query and a fragment are refused.
func repositoryCredentials(raw string) bool {
	if strings.ContainsAny(raw, "?#") {
		return true
	}
	scheme, rest, hasScheme := strings.Cut(raw, "://")
	if !hasScheme {
		scheme, rest = "", raw
	}
	authority, path, _ := strings.Cut(rest, "/")
	if strings.Contains(path, "@") {
		return true
	}
	at := strings.LastIndex(authority, "@")
	if at < 0 {
		return false
	}
	return strings.Contains(authority[:at], ":") || strings.Contains(strings.ToLower(scheme), "http")
}

// urlCredentials warns about a password written into a URL in the file. A password that is
// exactly one environment reference is fine; the rest of the URL may use references too.
func (v *validator) urlCredentials(path, raw string) {
	authority, _ := splitAuthority(raw)
	at := strings.LastIndex(authority, "@")
	if at < 0 {
		return
	}
	_, password, hasPassword := strings.Cut(authority[:at], ":")
	if hasPassword && password != "" && !wholeReference.MatchString(password) {
		v.warn("%s contains a password written in the config file; use auth with an environment variable instead", path)
	}
}

var eksClusterName = regexp.MustCompile(`^[0-9A-Za-z][A-Za-z0-9_-]{0,99}$`)

var (
	envReference   = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)
	wholeReference = regexp.MustCompile(`^\$\{[A-Za-z_][A-Za-z0-9_]*\}$`)
)

// expand resolves ${NAME} references. When NAME is unset or empty and NAME_FILE is set, the
// value is read from that file, as with Docker and Kubernetes secrets; trailing newlines are
// dropped. An empty NAME counts as unset because compose files often pass NAME through empty.
func (v *validator) expand(path, raw string) string {
	return envReference.ReplaceAllStringFunc(raw, func(ref string) string {
		name := envReference.FindStringSubmatch(ref)[1]
		value, set := v.lookupEnv(name)
		if value != "" {
			return value
		}
		if file, ok := v.lookupEnv(name + "_FILE"); ok && file != "" {
			data, err := v.readFile(file)
			if err != nil {
				v.fail("%s: read %s_FILE: %v", path, name, err)
				return ""
			}
			return strings.TrimRight(string(data), "\r\n")
		}
		if set {
			return ""
		}
		v.fail("%s: environment variable %s is not set (nor %s_FILE)", path, name, name)
		return ""
	})
}

// secret expands a credential (a token, password or the admin token) and warns unless it is
// exactly one ${NAME} reference: config files end up in repositories, backups and support
// tickets. A scheme prefix in auth.token gets its own hint, because Sonda sends
// "Authorization: Bearer <token>" and the scheme would appear twice.
func (v *validator) secret(path, raw string) string {
	switch {
	case raw == "" || wholeReference.MatchString(raw):
	case strings.HasSuffix(path, ".auth.token") && authScheme.MatchString(raw):
		v.warn("%s starts with an authorization scheme; Sonda sends \"Authorization: Bearer <token>\", so give only the token, or use auth type none with headers.Authorization for another scheme", path)
	case envReference.MatchString(raw):
		v.warn("%s is partly written in the config file; make it a single \"${NAME}\" reference", path)
	default:
		v.warn("%s is written in the config file; reference an environment variable instead, e.g. \"${NAME}\" (or NAME_FILE)", path)
	}
	return v.expand(path, raw)
}

// secretHeader expands a credential header. Header values often wrap the credential, as in
// "Token token=${T}" or "session=${S}", so any reference is accepted; a value without one
// warns.
func (v *validator) secretHeader(path, raw string) string {
	if raw != "" && !envReference.MatchString(raw) {
		v.warn("%s is written in the config file; reference an environment variable instead, e.g. \"${NAME}\" (or NAME_FILE)", path)
	}
	return v.expand(path, raw)
}

var authScheme = regexp.MustCompile(`(?i)^(bearer|basic|token|bot)\s+\$\{`)

// sensitiveHeader reports headers that usually carry credentials, such as Authorization,
// Proxy-Authorization, Cookie, X-Api-Key, X-Auth-Token or X-Sentry-Auth. Words are matched
// as '-' or '_' separated segments, so X-Scope-OrgID or Monkey do not match.
func sensitiveHeader(name string) bool {
	lower := strings.ToLower(name)
	for _, word := range []string{"token", "secret", "password", "apikey", "credential"} {
		if strings.Contains(lower, word) {
			return true
		}
	}
	for _, segment := range strings.FieldsFunc(lower, func(r rune) bool { return r == '-' || r == '_' }) {
		switch segment {
		case "authorization", "auth", "cookie", "key", "signature":
			return true
		}
	}
	return false
}

func parseLogSelector(selector string) ([]*labels.Matcher, error) {
	return logql.ParseSelector(selector)
}

func parseMetricSelector(selector string) ([]*labels.Matcher, error) {
	matchers, err := parser.NewParser(parser.Options{}).ParseMetricSelector(selector)
	if err != nil {
		return nil, err
	}
	// The scope is appended to every selector of a query, and PromQL refuses a selector
	// that names its metric twice. Alerts carry no metric name, so there it matches nothing.
	if slices.ContainsFunc(matchers, func(m *labels.Matcher) bool { return m.Name == model.MetricNameLabel }) {
		return nil, errors.New("must not match the metric name (__name__ or a name before the braces); queries name their own metrics and alerts carry none. Match a label instead")
	}
	return matchers, nil
}

// restrictsScope requires a positive matcher, because a negative one like job!="" still
// selects nearly everything.
func restrictsScope(matchers []*labels.Matcher) bool {
	return slices.ContainsFunc(matchers, func(m *labels.Matcher) bool {
		positive := m.Type == labels.MatchEqual || m.Type == labels.MatchRegexp
		return positive && !m.Matches("")
	})
}

func valueOr(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}
