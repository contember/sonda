package query

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	acmtypes "github.com/aws/aws-sdk-go-v2/service/acm/types"
	ekstypes "github.com/aws/aws-sdk-go-v2/service/eks/types"
	ectypes "github.com/aws/aws-sdk-go-v2/service/elasticache/types"
	rdstypes "github.com/aws/aws-sdk-go-v2/service/rds/types"
	"golang.org/x/sync/errgroup"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/connector/aws"
	"github.com/contember/sonda/internal/policy"
	"github.com/contember/sonda/internal/shape"
)

const (
	defaultResourcesSince = 24 * time.Hour
	// resourceReads bounds the resources read at once in one request.
	resourceReads     = 8
	maxResourceEvents = 50
	newestSnapshots   = 5
	oneDay            = 24 * time.Hour
)

var resourcesUntrusted = []string{
	"data.databases[].pendingMaintenance[].description",
	"data.databases[].members[].pendingMaintenance[].description",
	"data.databases[].instance.pendingMaintenance[].description",
	// Snapshot names are chosen by whoever takes a manual snapshot.
	"data.databases[].snapshots[].identifier",
	"data.functions[].stateReason",
	"data.clusters[].health[].message",
	"data.clusters[].addons[].health[].message",
	"data.events[].message",
	"data.parameterGroups[].parameters[].value",
	"data.securityGroups[].description",
	"data.alarms[].stateReason",
	"data.alarms[].rule",
	"data.alarms[].dimensions",
	"data.alarms[].history[].summary",
	"data.autoScalingGroups[].activities[].description",
	"data.autoScalingGroups[].activities[].cause",
	"data.autoScalingGroups[].activities[].message",
	"data.networks[].natGateways[].failure",
	// Lifecycle rule IDs and filters are chosen by whoever configures the bucket.
	"data.buckets[].lifecycle[].id",
	"data.buckets[].lifecycle[].prefix",
	"data.buckets[].lifecycle[].tags",
	"data.backupVaults[].recoveryPoints[].statusMessage",
	"data.backupVaults[].backupJobs[].statusMessage",
	"data.backupVaults[].copyJobs[].statusMessage",
}

// resourceReader is the part of the AWS connector the resources use case reads through. Every
// method checks its arguments against the scope and its results against the arguments. The
// member methods (a non-empty cluster) only check that the cluster is bound: the caller must
// pass a member that RDSInstance returned for that cluster.
type resourceReader interface {
	RDSCluster(ctx context.Context, scope authz.ResourceScope, id string) (rdstypes.DBCluster, error)
	RDSInstance(ctx context.Context, scope authz.ResourceScope, id, cluster string) (rdstypes.DBInstance, error)
	RDSEngineVersion(ctx context.Context, engine, version string) (rdstypes.DBEngineVersion, bool, error)
	RDSMajorEngineVersion(ctx context.Context, engine, major string) ([]rdstypes.SupportedEngineLifecycle, error)
	RDSPendingMaintenance(ctx context.Context, scope authz.ResourceScope, arn, cluster string) ([]rdstypes.PendingMaintenanceAction, error)
	RDSClusterSnapshots(ctx context.Context, scope authz.ResourceScope, id string) ([]rdstypes.DBClusterSnapshot, bool, error)
	RDSInstanceSnapshots(ctx context.Context, scope authz.ResourceScope, id string) ([]rdstypes.DBSnapshot, bool, error)
	RDSEvents(ctx context.Context, scope authz.ResourceScope, sourceType rdstypes.SourceType, id, cluster string, from, to time.Time) ([]rdstypes.Event, bool, error)
	ReplicationGroup(ctx context.Context, scope authz.ResourceScope, id string) (ectypes.ReplicationGroup, error)
	CacheCluster(ctx context.Context, scope authz.ResourceScope, group, id string) (ectypes.CacheCluster, error)
	CacheEngineVersions(ctx context.Context, engine string) ([]string, error)
	CacheUpdateActions(ctx context.Context, scope authz.ResourceScope, group string) ([]ectypes.UpdateAction, bool, error)
	Certificate(ctx context.Context, scope authz.ResourceScope, arn string) (acmtypes.CertificateDetail, error)
	Function(ctx context.Context, scope authz.ResourceScope, name string) (aws.FunctionConfig, error)
	EKSCluster(ctx context.Context, scope authz.ResourceScope, name string) (ekstypes.Cluster, error)
	EKSAddons(ctx context.Context, scope authz.ResourceScope, cluster string) ([]ekstypes.Addon, bool, error)
	EKSAddonVersions(ctx context.Context, addon, kubernetesVersion string) ([]ekstypes.AddonVersionInfo, error)
	EKSClusterVersion(ctx context.Context, version string) (ekstypes.ClusterVersionInformation, bool, error)
	LoadBalancer(ctx context.Context, scope authz.ResourceScope, arn string) (api.LoadBalancer, bool, error)
	RDSParameters(ctx context.Context, scope authz.ResourceScope, group string, cluster bool) ([]api.Parameter, bool, error)
	EKSAccessEntries(ctx context.Context, scope authz.ResourceScope, cluster string) ([]api.AccessEntry, bool, error)
	Secret(ctx context.Context, scope authz.ResourceScope, name string) (api.Secret, error)
	SecurityGroup(ctx context.Context, scope authz.ResourceScope, id string) (api.SecurityGroup, error)
	Network(ctx context.Context, scope authz.ResourceScope, vpc string) (api.Network, error)
	Repository(ctx context.Context, scope authz.ResourceScope, name string) (api.Repository, error)
	Alarm(ctx context.Context, scope authz.ResourceScope, name string, from, to time.Time) (api.Alarm, bool, error)
	AutoScalingGroup(ctx context.Context, scope authz.ResourceScope, name string, from, to time.Time) (api.AutoScalingGroup, bool, error)
	LogGroups(ctx context.Context, scope authz.ResourceScope, names []string) ([]api.CloudWatchLogGroup, error)
	Bucket(ctx context.Context, scope authz.ResourceScope, name string) (api.Bucket, error)
	BackupVaults(ctx context.Context, scope authz.ResourceScope, names []string, from, to time.Time) ([]api.BackupVault, bool, error)
}

// Resources returns the configuration state of the service's managed resources, and the
// database events, alarm state changes, scaling activities, and backup and copy jobs in the
// range. kinds selects binding lists (api.ResourceKinds); empty reads every bound resource.
func (s *Service) Resources(ctx context.Context, identity *authz.Identity, service string, w api.Window, kinds []string) (api.Response[api.Resources], error) {
	for _, kind := range kinds {
		if !slices.Contains(api.ResourceKinds, kind) {
			return api.Response[api.Resources]{}, apierr.InvalidRequest("unknown resource kind %q; kinds are %s", kind, strings.Join(api.ResourceKinds, ", "))
		}
	}
	scope, err := s.authz.ResourceScope(identity, service, w.Environment)
	if err != nil {
		return api.Response[api.Resources]{}, err
	}
	r, err := policy.Range(w, s.now(), identity.Limits.MaxRange, defaultResourcesSince)
	if err != nil {
		return api.Response[api.Resources]{}, err
	}
	client, ok := s.connectors.AWS[scope.Source().Name]
	if !ok {
		return api.Response[api.Resources]{}, unsupported("resources", scope.Source())
	}
	query := resourcesQuery(scope, kinds)
	recordQuery(ctx, scope.Target, query)
	reader := resourceRead{reader: client, scope: scope, kinds: kinds, redactor: s.redactor, r: r, now: s.now(), budget: identity.Limits.MaxResponseBytes * 3 / 4}
	data, truncated, err := reader.read(ctx)
	if err != nil {
		return api.Response[api.Resources]{}, err
	}
	meta := metaFor(scope.Target, r)
	meta.Sources = []api.SourceRef{resourcesSourceRef(scope, kinds, query)}
	meta.Untrusted = resourcesUntrusted
	meta.Truncated = truncated
	return api.Response[api.Resources]{Data: data, Meta: meta}, nil
}

// resourceRead reads every bound resource of one scope, at most resourceReads at once.
type resourceRead struct {
	reader   resourceReader
	scope    authz.ResourceScope
	kinds    []string
	redactor *shape.Redactor
	r        api.TimeRange
	now      time.Time
	budget   int // bytes of JSON the backup vault lists are shortened to

	mu        sync.Mutex
	truncated bool
	events    []api.ResourceEvent
}

// selected returns the bound identifiers of a kind, or none when the request selects other kinds.
func (b *resourceRead) selected(kind string, bound []string) []string {
	if len(b.kinds) > 0 && !slices.Contains(b.kinds, kind) {
		return nil
	}
	return bound
}

func (b *resourceRead) read(ctx context.Context) (api.Resources, bool, error) {
	clusters, instances := b.selected("rds_clusters", b.scope.RDSClusters()), b.selected("rds_instances", b.scope.RDSInstances())
	caches, certificates := b.selected("elasticache", b.scope.ElastiCache()), b.selected("certificates", b.scope.Certificates())
	functions, eksClusters := b.selected("lambdas", b.scope.Lambdas()), b.selected("eks_clusters", b.scope.EKSClusters())
	loadBalancers := b.selected("load_balancers", b.scope.LoadBalancers())
	clusterParameters := b.selected("rds_cluster_parameter_groups", b.scope.RDSClusterParameterGroups())
	instanceParameters := b.selected("rds_parameter_groups", b.scope.RDSParameterGroups())
	accessClusters, secrets := b.selected("eks_access_entries", b.scope.EKSAccessEntries()), b.selected("secrets", b.scope.Secrets())
	securityGroups, vpcs := b.selected("security_groups", b.scope.SecurityGroups()), b.selected("vpcs", b.scope.VPCs())
	repositories, alarms := b.selected("ecr_repositories", b.scope.ECRRepositories()), b.selected("alarms", b.scope.Alarms())
	groups, logGroups := b.selected("autoscaling_groups", b.scope.AutoScalingGroups()), b.selected("log_groups", b.scope.LogGroups())
	buckets, vaults := b.selected("s3_buckets", b.scope.S3Buckets()), b.selected("backup_vaults", b.scope.BackupVaults())
	data := api.Resources{
		Databases:         make([]api.Database, len(clusters)+len(instances)),
		Caches:            make([]api.Cache, len(caches)),
		Certificates:      make([]api.Certificate, len(certificates)),
		Functions:         make([]api.Function, len(functions)),
		Clusters:          make([]api.KubernetesCluster, len(eksClusters)),
		LoadBalancers:     make([]api.LoadBalancer, len(loadBalancers)),
		ParameterGroups:   make([]api.ParameterGroup, len(clusterParameters)+len(instanceParameters)),
		ClusterAccess:     make([]api.ClusterAccess, len(accessClusters)),
		Secrets:           make([]api.Secret, len(secrets)),
		SecurityGroups:    make([]api.SecurityGroup, len(securityGroups)),
		Networks:          make([]api.Network, len(vpcs)),
		Repositories:      make([]api.Repository, len(repositories)),
		Alarms:            make([]api.Alarm, len(alarms)),
		AutoScalingGroups: make([]api.AutoScalingGroup, len(groups)),
		Buckets:           make([]api.Bucket, len(buckets)),
	}
	g, ctx := errgroup.WithContext(ctx)
	g.SetLimit(resourceReads)
	for i, id := range clusters {
		g.Go(func() (err error) { data.Databases[i], err = b.cluster(ctx, id); return err })
	}
	for i, id := range instances {
		g.Go(func() (err error) { data.Databases[len(clusters)+i], err = b.instance(ctx, id); return err })
	}
	for i, id := range caches {
		g.Go(func() (err error) { data.Caches[i], err = b.cache(ctx, id); return err })
	}
	for i, arn := range certificates {
		g.Go(func() (err error) { data.Certificates[i], err = b.certificate(ctx, arn); return err })
	}
	for i, name := range functions {
		g.Go(func() (err error) { data.Functions[i], err = b.function(ctx, name); return err })
	}
	for i, name := range eksClusters {
		g.Go(func() (err error) { data.Clusters[i], err = b.kubernetes(ctx, name); return err })
	}
	for i, arn := range loadBalancers {
		g.Go(func() error {
			lb, cut, err := b.reader.LoadBalancer(ctx, b.scope, arn)
			data.LoadBalancers[i] = lb
			b.markTruncated(cut)
			return err
		})
	}
	for i, name := range clusterParameters {
		g.Go(func() (err error) { data.ParameterGroups[i], err = b.parameterGroup(ctx, name, true); return err })
	}
	for i, name := range instanceParameters {
		g.Go(func() (err error) {
			data.ParameterGroups[len(clusterParameters)+i], err = b.parameterGroup(ctx, name, false)
			return err
		})
	}
	for i, cluster := range accessClusters {
		g.Go(func() error {
			entries, cut, err := b.reader.EKSAccessEntries(ctx, b.scope, cluster)
			data.ClusterAccess[i] = api.ClusterAccess{Cluster: cluster, Entries: entries}
			b.markTruncated(cut)
			return err
		})
	}
	for i, name := range secrets {
		g.Go(func() (err error) { data.Secrets[i], err = b.reader.Secret(ctx, b.scope, name); return err })
	}
	for i, id := range securityGroups {
		g.Go(func() (err error) {
			data.SecurityGroups[i], err = b.reader.SecurityGroup(ctx, b.scope, id)
			data.SecurityGroups[i].Description = b.redactor.Redact(data.SecurityGroups[i].Description)
			return err
		})
	}
	for i, vpc := range vpcs {
		g.Go(func() (err error) {
			data.Networks[i], err = b.reader.Network(ctx, b.scope, vpc)
			b.markTruncated(data.Networks[i].TruncatedLists)
			for j := range data.Networks[i].NATGateways {
				gateway := &data.Networks[i].NATGateways[j]
				gateway.Failure = b.redactor.Redact(gateway.Failure)
			}
			return err
		})
	}
	for i, name := range repositories {
		g.Go(func() (err error) { data.Repositories[i], err = b.reader.Repository(ctx, b.scope, name); return err })
	}
	for i, name := range alarms {
		g.Go(func() error {
			alarm, cut, err := b.reader.Alarm(ctx, b.scope, name, b.r.From, b.r.To)
			alarm.StateReason = b.redactor.Redact(alarm.StateReason)
			alarm.Rule = b.redactor.Redact(alarm.Rule)
			for key, value := range alarm.Dimensions {
				alarm.Dimensions[key] = b.redactor.RedactValue(key, value)
			}
			for j := range alarm.History {
				alarm.History[j].Summary = b.redactor.Redact(alarm.History[j].Summary)
			}
			data.Alarms[i] = alarm
			b.markTruncated(cut)
			return err
		})
	}
	for i, name := range groups {
		g.Go(func() error {
			group, cut, err := b.reader.AutoScalingGroup(ctx, b.scope, name, b.r.From, b.r.To)
			for j := range group.Activities {
				a := &group.Activities[j]
				a.Description, a.Cause, a.Message = b.redactor.Redact(a.Description), b.redactor.Redact(a.Cause), b.redactor.Redact(a.Message)
			}
			data.AutoScalingGroups[i] = group
			b.markTruncated(cut)
			return err
		})
	}
	if len(logGroups) > 0 {
		// One call describes every bound log group.
		g.Go(func() (err error) { data.LogGroups, err = b.reader.LogGroups(ctx, b.scope, logGroups); return err })
	}
	for i, name := range buckets {
		g.Go(func() error {
			bucket, err := b.reader.Bucket(ctx, b.scope, name)
			for j := range bucket.Lifecycle {
				r := &bucket.Lifecycle[j]
				r.ID, r.Prefix = b.redactor.Redact(r.ID), b.redactor.Redact(r.Prefix)
				for key, value := range r.Tags {
					r.Tags[key] = b.redactor.RedactValue(key, value)
				}
			}
			data.Buckets[i] = bucket
			return err
		})
	}
	if len(vaults) > 0 {
		g.Go(func() error {
			read, cut, err := b.reader.BackupVaults(ctx, b.scope, vaults, b.r.From, b.r.To)
			for _, vault := range read {
				for j := range vault.RecoveryPoints {
					vault.RecoveryPoints[j].StatusMessage = b.redactor.Redact(vault.RecoveryPoints[j].StatusMessage)
				}
				for j := range vault.BackupJobs {
					vault.BackupJobs[j].StatusMessage = b.redactor.Redact(vault.BackupJobs[j].StatusMessage)
				}
				for j := range vault.CopyJobs {
					vault.CopyJobs[j].StatusMessage = b.redactor.Redact(vault.CopyJobs[j].StatusMessage)
				}
			}
			data.BackupVaults = read
			b.markTruncated(cut)
			return err
		})
	}
	if err := g.Wait(); err != nil {
		return api.Resources{}, false, err
	}
	sort.SliceStable(b.events, func(i, j int) bool { return b.events[i].Time.After(b.events[j].Time) })
	data.Events = b.events[:min(len(b.events), maxResourceEvents)]
	if data.Events == nil {
		data.Events = []api.ResourceEvent{}
	}
	fitted := fitBackupVaults(&data, b.budget)
	return data, b.truncated || fitted || len(b.events) > maxResourceEvents, nil
}

func (b *resourceRead) parameterGroup(ctx context.Context, name string, cluster bool) (api.ParameterGroup, error) {
	parameters, cut, err := b.reader.RDSParameters(ctx, b.scope, name, cluster)
	if err != nil {
		return api.ParameterGroup{}, err
	}
	b.markTruncated(cut)
	group := api.ParameterGroup{Name: name, Kind: "instance", Parameters: make([]api.Parameter, 0, len(parameters))}
	if cluster {
		group.Kind = "cluster"
	}
	for _, p := range parameters {
		p.Value = b.redactor.RedactValue(p.Name, p.Value)
		group.Parameters = append(group.Parameters, p)
	}
	return group, nil
}

// fitBackupVaults halves the recovery points and jobs listed per vault, down to the newest one of
// each, until the resources fit into budget bytes of JSON. It reports whether it cut any.
func fitBackupVaults(data *api.Resources, budget int) bool {
	longest := 0
	for _, v := range data.BackupVaults {
		longest = max(longest, len(v.RecoveryPoints), len(v.BackupJobs), len(v.CopyJobs))
	}
	cut := false
	for keep := longest / 2; keep > 0; keep /= 2 {
		if encoded, err := json.Marshal(data); err != nil || len(encoded) <= budget {
			return cut
		}
		for i := range data.BackupVaults {
			v := &data.BackupVaults[i]
			v.RecoveryPoints = v.RecoveryPoints[:min(len(v.RecoveryPoints), keep)]
			v.BackupJobs = v.BackupJobs[:min(len(v.BackupJobs), keep)]
			v.CopyJobs = v.CopyJobs[:min(len(v.CopyJobs), keep)]
		}
		cut = true
	}
	return cut
}

func (b *resourceRead) markTruncated(cut bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.truncated = b.truncated || cut
}

// addEvents reads the events of one database in the range.
func (b *resourceRead) addEvents(ctx context.Context, sourceType rdstypes.SourceType, id, cluster string) error {
	events, cut, err := b.reader.RDSEvents(ctx, b.scope, sourceType, id, cluster, b.r.From, b.r.To)
	if err != nil {
		return err
	}
	shaped := make([]api.ResourceEvent, 0, len(events))
	for _, e := range events {
		shaped = append(shaped, api.ResourceEvent{
			Time:       sdkaws.ToTime(e.Date),
			Source:     string(sourceType) + "/" + sdkaws.ToString(e.SourceIdentifier),
			Categories: e.EventCategories,
			Message:    b.redactor.Redact(sdkaws.ToString(e.Message)),
		})
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.events = append(b.events, shaped...)
	b.truncated = b.truncated || cut
	return nil
}

func (b *resourceRead) cluster(ctx context.Context, id string) (api.Database, error) {
	cluster, err := b.reader.RDSCluster(ctx, b.scope, id)
	if err != nil {
		return api.Database{}, err
	}
	db := api.Database{
		Identifier:              sdkaws.ToString(cluster.DBClusterIdentifier),
		Kind:                    "cluster",
		Engine:                  sdkaws.ToString(cluster.Engine),
		EngineVersion:           sdkaws.ToString(cluster.EngineVersion),
		Lifecycle:               sdkaws.ToString(cluster.EngineLifecycleSupport),
		Status:                  sdkaws.ToString(cluster.Status),
		BackupRetentionDays:     int(sdkaws.ToInt32(cluster.BackupRetentionPeriod)),
		BackupWindow:            sdkaws.ToString(cluster.PreferredBackupWindow),
		MaintenanceWindow:       sdkaws.ToString(cluster.PreferredMaintenanceWindow),
		LatestRestorableTime:    cluster.LatestRestorableTime,
		EarliestRestorableTime:  cluster.EarliestRestorableTime,
		DeletionProtection:      sdkaws.ToBool(cluster.DeletionProtection),
		AutoMinorVersionUpgrade: sdkaws.ToBool(cluster.AutoMinorVersionUpgrade),
		StorageEncrypted:        sdkaws.ToBool(cluster.StorageEncrypted),
		ParameterGroup:          sdkaws.ToString(cluster.DBClusterParameterGroup),
		PendingModified:         clusterPendingModified(cluster.PendingModifiedValues),
	}
	if err := b.engine(ctx, &db); err != nil {
		return api.Database{}, err
	}
	actions, err := b.reader.RDSPendingMaintenance(ctx, b.scope, sdkaws.ToString(cluster.DBClusterArn), "")
	if err != nil {
		return api.Database{}, err
	}
	db.PendingMaintenance = b.maintenance(actions)
	snapshots, cut, err := b.reader.RDSClusterSnapshots(ctx, b.scope, id)
	if err != nil {
		return api.Database{}, err
	}
	b.markTruncated(cut)
	db.Snapshots = clusterSnapshots(snapshots)
	if err := b.addEvents(ctx, rdstypes.SourceTypeDbCluster, id, ""); err != nil {
		return api.Database{}, err
	}
	for _, member := range cluster.DBClusterMembers {
		memberID := sdkaws.ToString(member.DBInstanceIdentifier)
		instance, err := b.reader.RDSInstance(ctx, b.scope, memberID, id)
		if err != nil {
			return api.Database{}, err
		}
		shaped, err := b.databaseInstance(ctx, instance, id)
		if err != nil {
			return api.Database{}, err
		}
		shaped.Writer = sdkaws.ToBool(member.IsClusterWriter)
		db.Members = append(db.Members, shaped)
		if err := b.addEvents(ctx, rdstypes.SourceTypeDbInstance, memberID, id); err != nil {
			return api.Database{}, err
		}
	}
	sort.SliceStable(db.Members, func(i, j int) bool {
		if db.Members[i].Writer != db.Members[j].Writer {
			return db.Members[i].Writer
		}
		return db.Members[i].Identifier < db.Members[j].Identifier
	})
	return db, nil
}

func (b *resourceRead) instance(ctx context.Context, id string) (api.Database, error) {
	instance, err := b.reader.RDSInstance(ctx, b.scope, id, "")
	if err != nil {
		return api.Database{}, err
	}
	shaped, err := b.databaseInstance(ctx, instance, "")
	if err != nil {
		return api.Database{}, err
	}
	db := api.Database{
		Identifier:              shaped.Identifier,
		Kind:                    "instance",
		Engine:                  sdkaws.ToString(instance.Engine),
		EngineVersion:           sdkaws.ToString(instance.EngineVersion),
		Lifecycle:               sdkaws.ToString(instance.EngineLifecycleSupport),
		Status:                  shaped.Status,
		BackupRetentionDays:     int(sdkaws.ToInt32(instance.BackupRetentionPeriod)),
		BackupWindow:            sdkaws.ToString(instance.PreferredBackupWindow),
		MaintenanceWindow:       sdkaws.ToString(instance.PreferredMaintenanceWindow),
		LatestRestorableTime:    instance.LatestRestorableTime,
		DeletionProtection:      sdkaws.ToBool(instance.DeletionProtection),
		AutoMinorVersionUpgrade: sdkaws.ToBool(instance.AutoMinorVersionUpgrade),
		StorageEncrypted:        sdkaws.ToBool(instance.StorageEncrypted),
		PendingModified:         instancePendingModified(instance.PendingModifiedValues),
		// The actions live on the instance; the database lists them once.
		PendingMaintenance: shaped.PendingMaintenance,
	}
	if len(instance.DBParameterGroups) > 0 {
		db.ParameterGroup = sdkaws.ToString(instance.DBParameterGroups[0].DBParameterGroupName)
	}
	shaped.PendingMaintenance = nil
	db.Instance = &shaped
	if err := b.engine(ctx, &db); err != nil {
		return api.Database{}, err
	}
	snapshots, cut, err := b.reader.RDSInstanceSnapshots(ctx, b.scope, id)
	if err != nil {
		return api.Database{}, err
	}
	b.markTruncated(cut)
	db.Snapshots = instanceSnapshots(snapshots)
	if err := b.addEvents(ctx, rdstypes.SourceTypeDbInstance, id, ""); err != nil {
		return api.Database{}, err
	}
	return db, nil
}

// databaseInstance shapes an instance with its own pending maintenance. cluster is the bound
// cluster of a member, empty for a standalone instance.
func (b *resourceRead) databaseInstance(ctx context.Context, instance rdstypes.DBInstance, cluster string) (api.DatabaseInstance, error) {
	shaped := api.DatabaseInstance{
		Identifier:       sdkaws.ToString(instance.DBInstanceIdentifier),
		Class:            sdkaws.ToString(instance.DBInstanceClass),
		Status:           sdkaws.ToString(instance.DBInstanceStatus),
		AvailabilityZone: sdkaws.ToString(instance.AvailabilityZone),
		MultiAZ:          sdkaws.ToBool(instance.MultiAZ),
		EngineVersion:    sdkaws.ToString(instance.EngineVersion),
		StorageGB:        int(sdkaws.ToInt32(instance.AllocatedStorage)),
		StorageType:      sdkaws.ToString(instance.StorageType),
		CA:               sdkaws.ToString(instance.CACertificateIdentifier),
	}
	if len(instance.DBParameterGroups) > 0 {
		shaped.ParameterApply = sdkaws.ToString(instance.DBParameterGroups[0].ParameterApplyStatus)
	}
	if details := instance.CertificateDetails; details != nil {
		shaped.CAValidTill = details.ValidTill
		if shaped.CA == "" {
			shaped.CA = sdkaws.ToString(details.CAIdentifier)
		}
	}
	actions, err := b.reader.RDSPendingMaintenance(ctx, b.scope, sdkaws.ToString(instance.DBInstanceArn), cluster)
	if err != nil {
		return api.DatabaseInstance{}, err
	}
	shaped.PendingMaintenance = b.maintenance(actions)
	return shaped, nil
}

// engine adds the status of the database's engine version, its upgrade targets and the support
// periods of its major version.
func (b *resourceRead) engine(ctx context.Context, db *api.Database) error {
	db.Upgrades = api.Upgrades{Minor: []string{}, Major: []string{}}
	version, found, err := b.reader.RDSEngineVersion(ctx, db.Engine, db.EngineVersion)
	if err != nil || !found {
		return err
	}
	db.VersionStatus = sdkaws.ToString(version.Status)
	for _, target := range version.ValidUpgradeTarget {
		if sdkaws.ToBool(target.IsMajorVersionUpgrade) {
			db.Upgrades.Major = append(db.Upgrades.Major, sdkaws.ToString(target.EngineVersion))
		} else {
			db.Upgrades.Minor = append(db.Upgrades.Minor, sdkaws.ToString(target.EngineVersion))
		}
	}
	newestFirst(db.Upgrades.Minor)
	newestFirst(db.Upgrades.Major)
	major := sdkaws.ToString(version.MajorEngineVersion)
	if major == "" {
		return nil
	}
	lifecycles, err := b.reader.RDSMajorEngineVersion(ctx, db.Engine, major)
	if err != nil {
		return err
	}
	for _, l := range lifecycles {
		db.Support = append(db.Support, api.SupportPeriod{Name: string(l.LifecycleSupportName), Start: l.LifecycleSupportStartDate, End: l.LifecycleSupportEndDate})
	}
	return nil
}

func (b *resourceRead) maintenance(actions []rdstypes.PendingMaintenanceAction) []api.MaintenanceItem {
	items := make([]api.MaintenanceItem, 0, len(actions))
	for _, a := range actions {
		items = append(items, api.MaintenanceItem{
			Action:           sdkaws.ToString(a.Action),
			Description:      b.redactor.Redact(sdkaws.ToString(a.Description)),
			Status:           sdkaws.ToString(a.OptInStatus),
			AutoAppliedAfter: a.AutoAppliedAfterDate,
			ForcedApplyDate:  a.ForcedApplyDate,
			CurrentApplyDate: a.CurrentApplyDate,
		})
	}
	return items
}

// clusterPendingModified names the changes waiting for the next maintenance window. The master
// password and other credentials are never included.
func clusterPendingModified(p *rdstypes.ClusterPendingModifiedValues) map[string]string {
	if p == nil {
		return nil
	}
	m := map[string]string{}
	setString(m, "engineVersion", p.EngineVersion)
	setString(m, "storageType", p.StorageType)
	setInt(m, "allocatedStorage", p.AllocatedStorage)
	setInt(m, "backupRetentionPeriod", p.BackupRetentionPeriod)
	setInt(m, "iops", p.Iops)
	if p.CertificateDetails != nil {
		setString(m, "caCertificate", p.CertificateDetails.CAIdentifier)
	}
	if len(m) == 0 {
		return nil
	}
	return m
}

func instancePendingModified(p *rdstypes.PendingModifiedValues) map[string]string {
	if p == nil {
		return nil
	}
	m := map[string]string{}
	setString(m, "engineVersion", p.EngineVersion)
	setString(m, "instanceClass", p.DBInstanceClass)
	setString(m, "storageType", p.StorageType)
	setString(m, "caCertificate", p.CACertificateIdentifier)
	setInt(m, "allocatedStorage", p.AllocatedStorage)
	setInt(m, "backupRetentionPeriod", p.BackupRetentionPeriod)
	setInt(m, "iops", p.Iops)
	if p.MultiAZ != nil {
		m["multiAZ"] = strconv.FormatBool(*p.MultiAZ)
	}
	if len(m) == 0 {
		return nil
	}
	return m
}

// cachePendingModified names the configuration changes of a replication group in progress.
// The API reports the auth token's status only, never the token.
func cachePendingModified(p *ectypes.ReplicationGroupPendingModifiedValues) map[string]string {
	if p == nil {
		return nil
	}
	m := map[string]string{}
	setEnum(m, "authTokenStatus", p.AuthTokenStatus)
	setEnum(m, "automaticFailover", p.AutomaticFailoverStatus)
	setEnum(m, "clusterMode", p.ClusterMode)
	setString(m, "primaryClusterId", p.PrimaryClusterId)
	if p.TransitEncryptionEnabled != nil {
		m["transitEncryption"] = strconv.FormatBool(*p.TransitEncryptionEnabled)
	}
	setEnum(m, "transitEncryptionMode", p.TransitEncryptionMode)
	if p.Resharding != nil && p.Resharding.SlotMigration != nil && p.Resharding.SlotMigration.ProgressPercentage != nil {
		m["reshardingProgressPercent"] = strconv.FormatFloat(*p.Resharding.SlotMigration.ProgressPercentage, 'f', -1, 64)
	}
	if p.UserGroups != nil {
		setList(m, "userGroupsToAdd", p.UserGroups.UserGroupIdsToAdd)
		setList(m, "userGroupsToRemove", p.UserGroups.UserGroupIdsToRemove)
	}
	if len(p.LogDeliveryConfigurations) > 0 {
		logs := make([]string, 0, len(p.LogDeliveryConfigurations))
		for _, c := range p.LogDeliveryConfigurations {
			entry := string(c.LogType) + " -> " + logDestination(c)
			if c.LogFormat != "" {
				entry += " (" + string(c.LogFormat) + ")"
			}
			logs = append(logs, entry)
		}
		m["logDelivery"] = strings.Join(logs, ", ")
	}
	if len(m) == 0 {
		return nil
	}
	return m
}

// logDestination is the destination type with the log group or delivery stream it names.
func logDestination(c ectypes.PendingLogDeliveryConfiguration) string {
	destination := string(c.DestinationType)
	if d := c.DestinationDetails; d != nil {
		switch {
		case d.CloudWatchLogsDetails != nil && d.CloudWatchLogsDetails.LogGroup != nil:
			destination += ":" + *d.CloudWatchLogsDetails.LogGroup
		case d.KinesisFirehoseDetails != nil && d.KinesisFirehoseDetails.DeliveryStream != nil:
			destination += ":" + *d.KinesisFirehoseDetails.DeliveryStream
		}
	}
	return destination
}

func setEnum[T ~string](m map[string]string, key string, value T) {
	if value != "" {
		m[key] = string(value)
	}
}

func setList(m map[string]string, key string, values []string) {
	if len(values) > 0 {
		m[key] = strings.Join(values, ",")
	}
}

func setString(m map[string]string, key string, value *string) {
	if v := sdkaws.ToString(value); v != "" {
		m[key] = v
	}
}

func setInt(m map[string]string, key string, value *int32) {
	if value != nil {
		m[key] = strconv.Itoa(int(*value))
	}
}

func clusterSnapshots(snapshots []rdstypes.DBClusterSnapshot) []api.DatabaseSnapshot {
	shaped := make([]api.DatabaseSnapshot, 0, len(snapshots))
	for _, s := range snapshots {
		shaped = append(shaped, api.DatabaseSnapshot{
			Identifier: sdkaws.ToString(s.DBClusterSnapshotIdentifier),
			Type:       sdkaws.ToString(s.SnapshotType),
			Created:    s.SnapshotCreateTime,
			Status:     sdkaws.ToString(s.Status),
			StorageGB:  int(sdkaws.ToInt32(s.AllocatedStorage)),
		})
	}
	return newestSnapshotsOf(shaped)
}

func instanceSnapshots(snapshots []rdstypes.DBSnapshot) []api.DatabaseSnapshot {
	shaped := make([]api.DatabaseSnapshot, 0, len(snapshots))
	for _, s := range snapshots {
		shaped = append(shaped, api.DatabaseSnapshot{
			Identifier: sdkaws.ToString(s.DBSnapshotIdentifier),
			Type:       sdkaws.ToString(s.SnapshotType),
			Created:    s.SnapshotCreateTime,
			Status:     sdkaws.ToString(s.Status),
			StorageGB:  int(sdkaws.ToInt32(s.AllocatedStorage)),
		})
	}
	return newestSnapshotsOf(shaped)
}

// newestSnapshotsOf keeps the newest snapshots; one still being created has no time and comes first.
func newestSnapshotsOf(snapshots []api.DatabaseSnapshot) []api.DatabaseSnapshot {
	sort.SliceStable(snapshots, func(i, j int) bool {
		a, b := snapshots[i].Created, snapshots[j].Created
		if a == nil || b == nil {
			return a == nil && b != nil
		}
		return a.After(*b)
	})
	return snapshots[:min(len(snapshots), newestSnapshots)]
}

func (b *resourceRead) cache(ctx context.Context, id string) (api.Cache, error) {
	group, err := b.reader.ReplicationGroup(ctx, b.scope, id)
	if err != nil {
		return api.Cache{}, err
	}
	cache := api.Cache{
		Identifier:              sdkaws.ToString(group.ReplicationGroupId),
		Engine:                  sdkaws.ToString(group.Engine),
		NewerVersions:           []string{},
		Status:                  sdkaws.ToString(group.Status),
		NodeType:                sdkaws.ToString(group.CacheNodeType),
		Members:                 len(group.MemberClusters),
		MultiAZ:                 group.MultiAZ == ectypes.MultiAZStatusEnabled,
		AutomaticFailover:       group.AutomaticFailover == ectypes.AutomaticFailoverStatusEnabled,
		SnapshotRetentionDays:   int(sdkaws.ToInt32(group.SnapshotRetentionLimit)),
		SnapshotWindow:          sdkaws.ToString(group.SnapshotWindow),
		TransitEncryption:       sdkaws.ToBool(group.TransitEncryptionEnabled),
		TransitEncryptionMode:   string(group.TransitEncryptionMode),
		AtRestEncryption:        sdkaws.ToBool(group.AtRestEncryptionEnabled),
		AuthToken:               sdkaws.ToBool(group.AuthTokenEnabled),
		AuthTokenLastModified:   group.AuthTokenLastModifiedDate,
		AutoMinorVersionUpgrade: sdkaws.ToBool(group.AutoMinorVersionUpgrade),
		PendingUpdates:          []api.MaintenanceItem{},
		PendingModified:         cachePendingModified(group.PendingModifiedValues),
	}
	if len(group.MemberClusters) > 0 {
		member, err := b.reader.CacheCluster(ctx, b.scope, id, group.MemberClusters[0])
		if err != nil {
			return api.Cache{}, err
		}
		cache.EngineVersion = sdkaws.ToString(member.EngineVersion)
		cache.MaintenanceWindow = sdkaws.ToString(member.PreferredMaintenanceWindow)
		if cache.Engine == "" {
			cache.Engine = sdkaws.ToString(member.Engine)
		}
	}
	if cache.Engine != "" && cache.EngineVersion != "" {
		versions, err := b.reader.CacheEngineVersions(ctx, cache.Engine)
		if err != nil {
			return api.Cache{}, err
		}
		for _, v := range versions {
			// The catalog also lists placeholders such as 6.x; only exact versions compare.
			if numericVersion.MatchString(v) && compareVersions(v, cache.EngineVersion) > 0 {
				cache.NewerVersions = append(cache.NewerVersions, v)
			}
		}
		cache.NewerVersions = slices.Compact(newestFirst(cache.NewerVersions))
	}
	actions, cut, err := b.reader.CacheUpdateActions(ctx, b.scope, id)
	if err != nil {
		return api.Cache{}, err
	}
	b.markTruncated(cut)
	for _, a := range actions {
		cache.PendingUpdates = append(cache.PendingUpdates, api.MaintenanceItem{
			Action:      sdkaws.ToString(a.ServiceUpdateName),
			Description: string(a.ServiceUpdateType),
			Status:      string(a.UpdateActionStatus),
			Severity:    string(a.ServiceUpdateSeverity),
			ApplyBy:     a.ServiceUpdateRecommendedApplyByDate,
			AvailableAt: a.UpdateActionAvailableDate,
		})
	}
	return cache, nil
}

func (b *resourceRead) certificate(ctx context.Context, arn string) (api.Certificate, error) {
	cert, err := b.reader.Certificate(ctx, b.scope, arn)
	if err != nil {
		return api.Certificate{}, err
	}
	shaped := api.Certificate{
		ARN:                arn,
		Domain:             sdkaws.ToString(cert.DomainName),
		Names:              cert.SubjectAlternativeNames,
		Status:             string(cert.Status),
		Type:               string(cert.Type),
		NotBefore:          cert.NotBefore,
		NotAfter:           cert.NotAfter,
		RenewalEligibility: string(cert.RenewalEligibility),
		InUseBy:            slices.Sorted(slices.Values(cert.InUseBy)),
		KeyAlgorithm:       string(cert.KeyAlgorithm),
	}
	if shaped.InUseBy == nil {
		shaped.InUseBy = []string{}
	}
	if cert.NotAfter != nil {
		days := int(math.Floor(float64(cert.NotAfter.Sub(b.now)) / float64(oneDay)))
		shaped.DaysLeft = &days
	}
	if renewal := cert.RenewalSummary; renewal != nil {
		shaped.RenewalStatus = string(renewal.RenewalStatus)
		shaped.RenewalFailure = string(renewal.RenewalStatusReason)
	}
	return shaped, nil
}

func (b *resourceRead) function(ctx context.Context, name string) (api.Function, error) {
	config, err := b.reader.Function(ctx, b.scope, name)
	if err != nil {
		return api.Function{}, err
	}
	fn := api.Function{
		Name:             config.Name,
		Runtime:          config.Runtime,
		Architectures:    config.Architectures,
		PackageType:      config.PackageType,
		Handler:          config.Handler,
		MemoryMB:         config.MemoryMB,
		TimeoutSeconds:   config.TimeoutSeconds,
		State:            config.State,
		StateReason:      b.redactor.Redact(config.StateReason),
		LastUpdateStatus: config.LastUpdateStatus,
		LastModified:     config.LastModified,
		CodeSizeBytes:    config.CodeSize,
		Environment:      config.EnvironmentNames,
		EnvironmentError: config.EnvironmentError,
	}
	for _, layer := range config.Layers {
		fn.Layers = append(fn.Layers, api.Layer{ARN: sdkaws.ToString(layer.Arn), CodeSizeBytes: layer.CodeSize})
	}
	return fn, nil
}

func (b *resourceRead) kubernetes(ctx context.Context, name string) (api.KubernetesCluster, error) {
	cluster, err := b.reader.EKSCluster(ctx, b.scope, name)
	if err != nil {
		return api.KubernetesCluster{}, err
	}
	shaped := api.KubernetesCluster{
		Name:            name,
		Version:         sdkaws.ToString(cluster.Version),
		PlatformVersion: sdkaws.ToString(cluster.PlatformVersion),
		Status:          string(cluster.Status),
		Addons:          []api.Addon{},
	}
	if cluster.UpgradePolicy != nil {
		shaped.SupportType = string(cluster.UpgradePolicy.SupportType)
	}
	if vpc := cluster.ResourcesVpcConfig; vpc != nil {
		shaped.PublicEndpoint, shaped.PrivateEndpoint = vpc.EndpointPublicAccess, vpc.EndpointPrivateAccess
	}
	if cluster.Health != nil {
		for _, issue := range cluster.Health.Issues {
			shaped.Health = append(shaped.Health, api.HealthIssue{Code: string(issue.Code), Message: b.redactor.Redact(sdkaws.ToString(issue.Message))})
		}
	}
	if shaped.Version != "" {
		info, found, err := b.reader.EKSClusterVersion(ctx, shaped.Version)
		if err != nil {
			return api.KubernetesCluster{}, err
		}
		if found {
			shaped.StandardSupportEnd, shaped.ExtendedSupportEnd = info.EndOfStandardSupportDate, info.EndOfExtendedSupportDate
		}
	}
	addons, cut, err := b.reader.EKSAddons(ctx, b.scope, name)
	if err != nil {
		return api.KubernetesCluster{}, err
	}
	b.markTruncated(cut)
	for _, addon := range addons {
		shaped.Addons = append(shaped.Addons, api.Addon{
			Name:          sdkaws.ToString(addon.AddonName),
			Version:       sdkaws.ToString(addon.AddonVersion),
			Status:        string(addon.Status),
			NewerVersions: []string{},
		})
		a := &shaped.Addons[len(shaped.Addons)-1]
		if addon.Health != nil {
			for _, issue := range addon.Health.Issues {
				a.Health = append(a.Health, api.HealthIssue{Code: string(issue.Code), Message: b.redactor.Redact(sdkaws.ToString(issue.Message))})
			}
		}
		if shaped.Version == "" {
			continue
		}
		versions, err := b.reader.EKSAddonVersions(ctx, a.Name, shaped.Version)
		if err != nil {
			return api.KubernetesCluster{}, err
		}
		for _, v := range versions {
			version := sdkaws.ToString(v.AddonVersion)
			if compareVersions(version, a.Version) > 0 {
				a.NewerVersions = append(a.NewerVersions, version)
			}
			for _, c := range v.Compatibilities {
				if sdkaws.ToString(c.ClusterVersion) == shaped.Version && c.DefaultVersion {
					a.DefaultVersion = version
				}
			}
		}
		a.NewerVersions = slices.Compact(newestFirst(a.NewerVersions))
	}
	sort.SliceStable(shaped.Addons, func(i, j int) bool { return shaped.Addons[i].Name < shaped.Addons[j].Name })
	return shaped, nil
}

var (
	numericVersion = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*$`)
	versionToken   = regexp.MustCompile(`[0-9]+|[A-Za-z]+`)
)

// compareVersions orders versions such as 16.4, 7.1.0 or v1.19.0-eksbuild.2 by their number and
// word parts: numbers numerically, words as text, and a version that is a prefix of another first.
func compareVersions(a, b string) int {
	ta, tb := versionToken.FindAllString(a, -1), versionToken.FindAllString(b, -1)
	for i := range min(len(ta), len(tb)) {
		if c := compareToken(ta[i], tb[i]); c != 0 {
			return c
		}
	}
	return len(ta) - len(tb)
}

func compareToken(a, b string) int {
	na, errA := strconv.ParseUint(a, 10, 64)
	nb, errB := strconv.ParseUint(b, 10, 64)
	switch {
	case errA == nil && errB == nil:
		if na == nb {
			return 0
		}
		if na < nb {
			return -1
		}
		return 1
	case errA == nil:
		return -1
	case errB == nil:
		return 1
	}
	return strings.Compare(a, b)
}

// newestFirst sorts versions in place, highest first, and returns them.
func newestFirst(versions []string) []string {
	slices.SortStableFunc(versions, func(a, b string) int { return compareVersions(b, a) })
	return versions
}

// resourcesQuery records the selected bound resources, e.g. "rds_clusters=shop-db lambdas=resize".
func resourcesQuery(scope authz.ResourceScope, kinds []string) string {
	var parts []string
	for _, kind := range []struct {
		name  string
		items []string
	}{
		{"rds_clusters", scope.RDSClusters()}, {"rds_instances", scope.RDSInstances()}, {"elasticache", scope.ElastiCache()},
		{"certificates", scope.Certificates()}, {"lambdas", scope.Lambdas()}, {"eks_clusters", scope.EKSClusters()},
		{"load_balancers", scope.LoadBalancers()}, {"rds_cluster_parameter_groups", scope.RDSClusterParameterGroups()},
		{"rds_parameter_groups", scope.RDSParameterGroups()}, {"eks_access_entries", scope.EKSAccessEntries()},
		{"secrets", scope.Secrets()}, {"security_groups", scope.SecurityGroups()}, {"vpcs", scope.VPCs()},
		{"ecr_repositories", scope.ECRRepositories()}, {"alarms", scope.Alarms()}, {"autoscaling_groups", scope.AutoScalingGroups()},
		{"log_groups", scope.LogGroups()}, {"s3_buckets", scope.S3Buckets()}, {"backup_vaults", scope.BackupVaults()},
	} {
		if len(kind.items) > 0 && (len(kinds) == 0 || slices.Contains(kinds, kind.name)) {
			parts = append(parts, kind.name+"="+strings.Join(kind.items, ","))
		}
	}
	return strings.Join(parts, " ")
}

// consoleLogGroup escapes a log group name for the console fragment, which encodes it twice
// with '$' standing for '%', e.g. "/aws/eks" becomes "$252Faws$252Feks".
func consoleLogGroup(name string) string {
	return strings.ReplaceAll(url.QueryEscape(url.QueryEscape(name)), "%", "$")
}

// resourcesSourceRef links to the console page of the first database, or else of the first
// bound resource, among the selected kinds.
func resourcesSourceRef(scope authz.ResourceScope, kinds []string, query string) api.SourceRef {
	region := scope.Source().AWS.Region
	console := fmt.Sprintf("https://%s.console.aws.amazon.com", region)
	q := "?region=" + url.QueryEscape(region)
	ref := api.SourceRef{Kind: "aws", Query: query}
	on := func(kind string, items []string) bool {
		return len(items) > 0 && (len(kinds) == 0 || slices.Contains(kinds, kind))
	}
	switch {
	case on("rds_clusters", scope.RDSClusters()):
		ref.URL = console + "/rds/home" + q + "#database:id=" + url.QueryEscape(scope.RDSClusters()[0]) + ";is-cluster=true"
	case on("rds_instances", scope.RDSInstances()):
		ref.URL = console + "/rds/home" + q + "#database:id=" + url.QueryEscape(scope.RDSInstances()[0]) + ";is-cluster=false"
	case on("elasticache", scope.ElastiCache()):
		ref.URL = console + "/elasticache/home" + q + "#/redis/" + url.PathEscape(scope.ElastiCache()[0])
	case on("certificates", scope.Certificates()):
		arn := scope.Certificates()[0]
		ref.URL = console + "/acm/home" + q + "#/certificates/" + url.PathEscape(arn[strings.LastIndex(arn, "/")+1:])
	case on("lambdas", scope.Lambdas()):
		ref.URL = console + "/lambda/home" + q + "#/functions/" + url.PathEscape(scope.Lambdas()[0])
	case on("eks_clusters", scope.EKSClusters()):
		ref.URL = console + "/eks/home" + q + "#/clusters/" + url.PathEscape(scope.EKSClusters()[0])
	case on("eks_access_entries", scope.EKSAccessEntries()):
		ref.URL = console + "/eks/home" + q + "#/clusters/" + url.PathEscape(scope.EKSAccessEntries()[0]) + "?selectedTab=cluster-access-tab"
	case on("load_balancers", scope.LoadBalancers()):
		ref.URL = console + "/ec2/home" + q + "#LoadBalancer:loadBalancerArn=" + url.QueryEscape(scope.LoadBalancers()[0])
	case on("rds_cluster_parameter_groups", scope.RDSClusterParameterGroups()):
		ref.URL = console + "/rds/home" + q + "#parameter-groups-detail:ids=" + url.QueryEscape(scope.RDSClusterParameterGroups()[0]) + ";type=DbClusterParameterGroup"
	case on("rds_parameter_groups", scope.RDSParameterGroups()):
		ref.URL = console + "/rds/home" + q + "#parameter-groups-detail:ids=" + url.QueryEscape(scope.RDSParameterGroups()[0]) + ";type=DbParameterGroup"
	case on("secrets", scope.Secrets()):
		ref.URL = console + "/secretsmanager/secret" + q + "&name=" + url.QueryEscape(scope.Secrets()[0])
	case on("security_groups", scope.SecurityGroups()):
		ref.URL = console + "/ec2/home" + q + "#SecurityGroup:groupId=" + url.QueryEscape(scope.SecurityGroups()[0])
	case on("vpcs", scope.VPCs()):
		ref.URL = console + "/vpcconsole/home" + q + "#VpcDetails:VpcId=" + url.QueryEscape(scope.VPCs()[0])
	case on("ecr_repositories", scope.ECRRepositories()):
		ref.URL = console + "/ecr/repositories/private/" + q + "&name=" + url.QueryEscape(scope.ECRRepositories()[0])
	case on("alarms", scope.Alarms()):
		ref.URL = console + "/cloudwatch/home" + q + "#alarmsV2:alarm/" + url.PathEscape(scope.Alarms()[0])
	case on("autoscaling_groups", scope.AutoScalingGroups()):
		ref.URL = console + "/ec2/home" + q + "#AutoScalingGroupDetails:id=" + url.QueryEscape(scope.AutoScalingGroups()[0])
	case on("log_groups", scope.LogGroups()):
		ref.URL = console + "/cloudwatch/home" + q + "#logsV2:log-groups/log-group/" + consoleLogGroup(scope.LogGroups()[0])
	case on("s3_buckets", scope.S3Buckets()):
		ref.URL = "https://console.aws.amazon.com/s3/buckets/" + url.PathEscape(scope.S3Buckets()[0]) + q + "&tab=management"
	case on("backup_vaults", scope.BackupVaults()):
		ref.URL = console + "/backup/home" + q + "#/backupvaults/details/" + url.PathEscape(scope.BackupVaults()[0])
	}
	return ref
}
