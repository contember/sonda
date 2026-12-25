package query

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	acmtypes "github.com/aws/aws-sdk-go-v2/service/acm/types"
	ekstypes "github.com/aws/aws-sdk-go-v2/service/eks/types"
	ectypes "github.com/aws/aws-sdk-go-v2/service/elasticache/types"
	rdstypes "github.com/aws/aws-sdk-go-v2/service/rds/types"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/config"
	"github.com/contember/sonda/internal/connector/aws"
	"github.com/contember/sonda/internal/identities"
	"github.com/contember/sonda/internal/shape"
)

const testCertificateARN = "arn:aws:acm:eu-central-1:123456789012:certificate/0f6a2b1c-3d4e-4f50-8a6b-7c8d9e0f1a2b"

func testResourceScope(t *testing.T, binding string) authz.ResourceScope {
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
            resources: `+binding+`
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
	return scope
}

var resourcesNow = time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)

func at(hours int) *time.Time {
	t := resourcesNow.Add(time.Duration(hours) * time.Hour)
	return &t
}

// fakeResourceReader serves one Aurora cluster with two members, a Valkey replication group,
// a certificate, a function and an EKS cluster.
type fakeResourceReader struct {
	events int // events per database source
	// failCertificates makes every certificate read fail.
	failCertificates bool
	// notAfter replaces the certificate expiry.
	notAfter *time.Time
}

func (f fakeResourceReader) RDSCluster(_ context.Context, _ authz.ResourceScope, id string) (rdstypes.DBCluster, error) {
	return rdstypes.DBCluster{
		DBClusterIdentifier: sdkaws.String(id), DBClusterArn: sdkaws.String("arn:aws:rds:eu-central-1:123456789012:cluster:" + id),
		Engine: sdkaws.String("aurora-postgresql"), EngineVersion: sdkaws.String("16.4"), Status: sdkaws.String("available"),
		BackupRetentionPeriod: sdkaws.Int32(7), LatestRestorableTime: at(-1), EngineLifecycleSupport: sdkaws.String("open-source-rds-extended-support"),
		DBClusterMembers: []rdstypes.DBClusterMember{
			{DBInstanceIdentifier: sdkaws.String(id + "-2"), IsClusterWriter: sdkaws.Bool(false)},
			{DBInstanceIdentifier: sdkaws.String(id + "-1"), IsClusterWriter: sdkaws.Bool(true)},
		},
		PendingModifiedValues: &rdstypes.ClusterPendingModifiedValues{EngineVersion: sdkaws.String("16.6"), MasterUserPassword: sdkaws.String("****")},
	}, nil
}

func (f fakeResourceReader) RDSInstance(_ context.Context, _ authz.ResourceScope, id, cluster string) (rdstypes.DBInstance, error) {
	return rdstypes.DBInstance{
		DBInstanceIdentifier: sdkaws.String(id), DBInstanceArn: sdkaws.String("arn:aws:rds:eu-central-1:123456789012:db:" + id),
		DBClusterIdentifier: sdkaws.String(cluster), DBInstanceClass: sdkaws.String("db.r6g.large"), DBInstanceStatus: sdkaws.String("available"),
		CACertificateIdentifier: sdkaws.String("rds-ca-rsa2048-g1"), CertificateDetails: &rdstypes.CertificateDetails{ValidTill: at(24 * 300)},
	}, nil
}

func (f fakeResourceReader) RDSEngineVersion(_ context.Context, engine, version string) (rdstypes.DBEngineVersion, bool, error) {
	return rdstypes.DBEngineVersion{
		Engine: sdkaws.String(engine), EngineVersion: sdkaws.String(version), Status: sdkaws.String("available"), MajorEngineVersion: sdkaws.String("16"),
		ValidUpgradeTarget: []rdstypes.UpgradeTarget{
			{EngineVersion: sdkaws.String("16.6"), IsMajorVersionUpgrade: sdkaws.Bool(false)},
			{EngineVersion: sdkaws.String("17.4"), IsMajorVersionUpgrade: sdkaws.Bool(true)},
			{EngineVersion: sdkaws.String("16.10"), IsMajorVersionUpgrade: sdkaws.Bool(false)},
		},
	}, true, nil
}

func (f fakeResourceReader) RDSMajorEngineVersion(context.Context, string, string) ([]rdstypes.SupportedEngineLifecycle, error) {
	return []rdstypes.SupportedEngineLifecycle{{LifecycleSupportName: "open-source-rds-standard-support", LifecycleSupportEndDate: at(24 * 700)}}, nil
}

func (f fakeResourceReader) RDSPendingMaintenance(_ context.Context, _ authz.ResourceScope, arn, _ string) ([]rdstypes.PendingMaintenanceAction, error) {
	if !strings.HasSuffix(arn, ":cluster:shop-db") {
		return nil, nil
	}
	return []rdstypes.PendingMaintenanceAction{{Action: sdkaws.String("system-update"), Description: sdkaws.String("Upgrade, password=hunter2"), AutoAppliedAfterDate: at(48)}}, nil
}

func (f fakeResourceReader) RDSClusterSnapshots(_ context.Context, _ authz.ResourceScope, id string) ([]rdstypes.DBClusterSnapshot, bool, error) {
	var snapshots []rdstypes.DBClusterSnapshot
	for i := range 7 {
		snapshots = append(snapshots, rdstypes.DBClusterSnapshot{DBClusterSnapshotIdentifier: sdkaws.String(fmt.Sprintf("rds:%s-%d", id, i)), SnapshotType: sdkaws.String("automated"), SnapshotCreateTime: at(-24 * i), Status: sdkaws.String("available")})
	}
	return snapshots, false, nil
}

func (f fakeResourceReader) RDSInstanceSnapshots(context.Context, authz.ResourceScope, string) ([]rdstypes.DBSnapshot, bool, error) {
	return nil, false, nil
}

func (f fakeResourceReader) RDSEvents(_ context.Context, _ authz.ResourceScope, sourceType rdstypes.SourceType, id, _ string, _, _ time.Time) ([]rdstypes.Event, bool, error) {
	var events []rdstypes.Event
	for i := range f.events {
		events = append(events, rdstypes.Event{Date: at(-i), SourceType: sourceType, SourceIdentifier: sdkaws.String(id), Message: sdkaws.String("event " + id)})
	}
	return events, false, nil
}

func (f fakeResourceReader) ReplicationGroup(_ context.Context, _ authz.ResourceScope, id string) (ectypes.ReplicationGroup, error) {
	return ectypes.ReplicationGroup{ReplicationGroupId: sdkaws.String(id), Engine: sdkaws.String("valkey"), MemberClusters: []string{id + "-001", id + "-002"},
		MultiAZ: ectypes.MultiAZStatusEnabled, SnapshotRetentionLimit: sdkaws.Int32(1), AuthTokenLastModifiedDate: at(-24),
		PendingModifiedValues: &ectypes.ReplicationGroupPendingModifiedValues{AuthTokenStatus: ectypes.AuthTokenUpdateStatusRotating,
			TransitEncryptionMode: ectypes.TransitEncryptionModeRequired, UserGroups: &ectypes.UserGroupsUpdateStatus{UserGroupIdsToAdd: []string{"g1", "g2"}},
			LogDeliveryConfigurations: []ectypes.PendingLogDeliveryConfiguration{
				{LogType: ectypes.LogTypeSlowLog, DestinationType: ectypes.DestinationTypeCloudWatchLogs, LogFormat: ectypes.LogFormatJson,
					DestinationDetails: &ectypes.DestinationDetails{CloudWatchLogsDetails: &ectypes.CloudWatchLogsDestinationDetails{LogGroup: sdkaws.String("/cache/slow")}}},
				{LogType: ectypes.LogTypeEngineLog, DestinationType: ectypes.DestinationTypeKinesisFirehose, LogFormat: ectypes.LogFormatText,
					DestinationDetails: &ectypes.DestinationDetails{KinesisFirehoseDetails: &ectypes.KinesisFirehoseDestinationDetails{DeliveryStream: sdkaws.String("cache-engine")}}},
			}}}, nil
}

func (f fakeResourceReader) CacheCluster(_ context.Context, _ authz.ResourceScope, group, id string) (ectypes.CacheCluster, error) {
	return ectypes.CacheCluster{CacheClusterId: sdkaws.String(id), ReplicationGroupId: sdkaws.String(group), EngineVersion: sdkaws.String("7.2.4")}, nil
}

func (f fakeResourceReader) CacheEngineVersions(context.Context, string) ([]string, error) {
	return []string{"7.2", "7.2.4", "8.0", "7.x", "8.1", "6.2"}, nil
}

func (f fakeResourceReader) CacheUpdateActions(context.Context, authz.ResourceScope, string) ([]ectypes.UpdateAction, bool, error) {
	return []ectypes.UpdateAction{{ServiceUpdateName: sdkaws.String("elc-2026-001"), ServiceUpdateSeverity: ectypes.ServiceUpdateSeverityImportant, UpdateActionStatus: ectypes.UpdateActionStatusNotApplied, UpdateActionAvailableDate: at(-24 * 30)}}, false, nil
}

func (f fakeResourceReader) Certificate(_ context.Context, _ authz.ResourceScope, arn string) (acmtypes.CertificateDetail, error) {
	if f.failCertificates {
		return acmtypes.CertificateDetail{}, apierr.Upstream("certificate %s not found", arn)
	}
	notAfter := at(24*20 + 5)
	if f.notAfter != nil {
		notAfter = f.notAfter
	}
	return acmtypes.CertificateDetail{CertificateArn: sdkaws.String(arn), DomainName: sdkaws.String("shop.example.com"), Status: acmtypes.CertificateStatusIssued,
		NotAfter: notAfter, RenewalEligibility: acmtypes.RenewalEligibilityEligible, InUseBy: []string{"arn:b", "arn:a"}}, nil
}

func (f fakeResourceReader) Function(_ context.Context, _ authz.ResourceScope, name string) (aws.FunctionConfig, error) {
	return aws.FunctionConfig{Name: name, Runtime: "nodejs18.x", EnvironmentNames: []string{"API_KEY"}}, nil
}

func (f fakeResourceReader) EKSCluster(_ context.Context, _ authz.ResourceScope, name string) (ekstypes.Cluster, error) {
	return ekstypes.Cluster{Name: sdkaws.String(name), Version: sdkaws.String("1.31"), Status: ekstypes.ClusterStatusActive,
		UpgradePolicy: &ekstypes.UpgradePolicyResponse{SupportType: ekstypes.SupportTypeExtended}}, nil
}

func (f fakeResourceReader) EKSAddons(_ context.Context, _ authz.ResourceScope, cluster string) ([]ekstypes.Addon, bool, error) {
	return []ekstypes.Addon{{AddonName: sdkaws.String("vpc-cni"), ClusterName: sdkaws.String(cluster), AddonVersion: sdkaws.String("v1.19.0-eksbuild.2"), Status: ekstypes.AddonStatusActive}}, false, nil
}

func (f fakeResourceReader) EKSAddonVersions(context.Context, string, string) ([]ekstypes.AddonVersionInfo, error) {
	compatible := func(def bool) []ekstypes.Compatibility {
		return []ekstypes.Compatibility{{ClusterVersion: sdkaws.String("1.31"), DefaultVersion: def}}
	}
	return []ekstypes.AddonVersionInfo{
		{AddonVersion: sdkaws.String("v1.19.0-eksbuild.10"), Compatibilities: compatible(false)},
		{AddonVersion: sdkaws.String("v1.19.0-eksbuild.1"), Compatibilities: compatible(false)},
		{AddonVersion: sdkaws.String("v1.20.1-eksbuild.1"), Compatibilities: compatible(true)},
	}, nil
}

func (f fakeResourceReader) EKSClusterVersion(context.Context, string) (ekstypes.ClusterVersionInformation, bool, error) {
	return ekstypes.ClusterVersionInformation{EndOfStandardSupportDate: at(24 * 10)}, true, nil
}

const leak = "password=hunter2"

func (f fakeResourceReader) LoadBalancer(_ context.Context, _ authz.ResourceScope, arn string) (api.LoadBalancer, bool, error) {
	return api.LoadBalancer{ARN: arn, Listeners: []api.Listener{{Port: 443, Protocol: "HTTPS", SSLPolicy: "ELBSecurityPolicy-TLS13-1-2-2021-06"}}}, true, nil
}

func (f fakeResourceReader) RDSParameters(_ context.Context, _ authz.ResourceScope, group string, cluster bool) ([]api.Parameter, bool, error) {
	return []api.Parameter{{Name: "rds.custom", Value: leak, Source: "user"}}, false, nil
}

func (f fakeResourceReader) EKSAccessEntries(context.Context, authz.ResourceScope, string) ([]api.AccessEntry, bool, error) {
	return []api.AccessEntry{{Principal: "arn:aws:iam::123456789012:role/deploy"}}, false, nil
}

func (f fakeResourceReader) Secret(_ context.Context, _ authz.ResourceScope, name string) (api.Secret, error) {
	return api.Secret{Name: name, Stages: []string{"AWSCURRENT"}}, nil
}

func (f fakeResourceReader) SecurityGroup(_ context.Context, _ authz.ResourceScope, id string) (api.SecurityGroup, error) {
	return api.SecurityGroup{ID: id, Description: "web, " + leak}, nil
}

func (f fakeResourceReader) Network(_ context.Context, _ authz.ResourceScope, vpc string) (api.Network, error) {
	return api.Network{VPC: vpc, NATGateways: []api.NATGateway{{ID: "nat-1", Failure: leak}}}, nil
}

func (f fakeResourceReader) Repository(_ context.Context, _ authz.ResourceScope, name string) (api.Repository, error) {
	return api.Repository{Name: name, TagMutability: "MUTABLE"}, nil
}

func (f fakeResourceReader) Alarm(_ context.Context, _ authz.ResourceScope, name string, _, _ time.Time) (api.Alarm, bool, error) {
	return api.Alarm{Name: name, State: "ALARM", StateReason: leak, History: []api.AlarmHistoryItem{{Time: *at(-1), Summary: leak}}}, false, nil
}

func (f fakeResourceReader) AutoScalingGroup(_ context.Context, _ authz.ResourceScope, name string, _, _ time.Time) (api.AutoScalingGroup, bool, error) {
	return api.AutoScalingGroup{Name: name, Activities: []api.ScalingActivity{{Description: leak, Cause: leak, Message: leak}}}, false, nil
}

// LogGroups keeps the first log group's retention unset: its events never expire.
func (f fakeResourceReader) LogGroups(_ context.Context, _ authz.ResourceScope, names []string) ([]api.CloudWatchLogGroup, error) {
	groups := make([]api.CloudWatchLogGroup, len(names))
	for i, name := range names {
		groups[i] = api.CloudWatchLogGroup{Name: name}
		if i > 0 {
			days := 30
			groups[i].RetentionDays = &days
		}
	}
	return groups, nil
}

// BackupVaults returns vaults with a point and jobs whose messages carry leak, and says a list was cut.
func (f fakeResourceReader) BackupVaults(_ context.Context, _ authz.ResourceScope, names []string, _, _ time.Time) ([]api.BackupVault, bool, error) {
	vaults := make([]api.BackupVault, len(names))
	for i, name := range names {
		vaults[i] = api.BackupVault{Name: name, RecoveryPoints: []api.RecoveryPoint{{StatusMessage: leak}}, BackupJobs: []api.BackupJob{{StatusMessage: leak}}, CopyJobs: []api.CopyJob{{StatusMessage: leak}}}
	}
	return vaults, true, nil
}

// Bucket returns a lifecycle rule whose ID, prefix and tag values carry the secret of leak.
func (f fakeResourceReader) Bucket(_ context.Context, _ authz.ResourceScope, name string) (api.Bucket, error) {
	return api.Bucket{Name: name, Lifecycle: []api.LifecycleRule{{ID: leak, Prefix: leak, Tags: map[string]string{"k": leak, "db_password": "hunter2"}}}}, nil
}

func readResources(t *testing.T, reader resourceReader, binding string, kinds ...string) (api.Resources, bool) {
	t.Helper()
	redactor, err := shape.NewRedactor(nil)
	if err != nil {
		t.Fatal(err)
	}
	read := &resourceRead{reader: reader, scope: testResourceScope(t, binding), kinds: kinds, redactor: redactor,
		r: api.TimeRange{From: resourcesNow.Add(-24 * time.Hour), To: resourcesNow}, now: resourcesNow, budget: 48 * 1024}
	data, truncated, err := read.read(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return data, truncated
}

func TestResourcesDatabase(t *testing.T) {
	data, truncated := readResources(t, fakeResourceReader{events: 1}, `{ source: aws, rds_clusters: [shop-db] }`)
	if truncated || len(data.Databases) != 1 {
		t.Fatalf("databases = %+v, truncated = %v", data.Databases, truncated)
	}
	db := data.Databases[0]
	if db.Kind != "cluster" || db.EngineVersion != "16.4" || db.VersionStatus != "available" || db.BackupRetentionDays != 7 {
		t.Errorf("database = %+v", db)
	}
	if !slices.Equal(db.Upgrades.Minor, []string{"16.10", "16.6"}) || !slices.Equal(db.Upgrades.Major, []string{"17.4"}) {
		t.Errorf("upgrades = %+v", db.Upgrades)
	}
	if len(db.Support) != 1 || db.Support[0].Name != "open-source-rds-standard-support" {
		t.Errorf("support = %+v", db.Support)
	}
	if len(db.Members) != 2 || db.Members[0].Identifier != "shop-db-1" || !db.Members[0].Writer || db.Members[1].Writer || db.Members[0].CAValidTill == nil {
		t.Errorf("members = %+v", db.Members)
	}
	if len(db.PendingMaintenance) != 1 || strings.Contains(db.PendingMaintenance[0].Description, "hunter2") {
		t.Errorf("pending maintenance = %+v", db.PendingMaintenance)
	}
	if db.PendingModified["engineVersion"] != "16.6" || len(db.PendingModified) != 1 {
		t.Errorf("pending modified = %v (the master password must never appear)", db.PendingModified)
	}
	if len(db.Snapshots) != newestSnapshots || db.Snapshots[0].Identifier != "rds:shop-db-0" {
		t.Errorf("snapshots = %+v", db.Snapshots)
	}
	if len(data.Events) != 3 || data.Events[0].Source != "db-cluster/shop-db" && data.Events[0].Source != "db-instance/shop-db-1" {
		t.Errorf("events = %+v", data.Events)
	}
	if data.Caches == nil || data.Functions == nil || data.Certificates == nil || data.Clusters == nil {
		t.Errorf("unbound kinds must be empty lists: %+v", data)
	}
}

func TestResourcesEventsCut(t *testing.T) {
	data, truncated := readResources(t, fakeResourceReader{events: 30}, `{ source: aws, rds_clusters: [shop-db] }`)
	if len(data.Events) != maxResourceEvents || !truncated {
		t.Errorf("events = %d, truncated = %v", len(data.Events), truncated)
	}
	for i := 1; i < len(data.Events); i++ {
		if data.Events[i].Time.After(data.Events[i-1].Time) {
			t.Fatalf("events are not newest first at %d", i)
		}
	}
}

func TestResourcesOtherKinds(t *testing.T) {
	data, _ := readResources(t, fakeResourceReader{}, `{ source: aws, elasticache: [shop-cache], certificates: [`+testCertificateARN+`], lambdas: [shop-resize], eks_clusters: [shop-prod] }`)
	cache := data.Caches[0]
	if cache.EngineVersion != "7.2.4" || !slices.Equal(cache.NewerVersions, []string{"8.1", "8.0"}) || cache.Members != 2 || !cache.MultiAZ {
		t.Errorf("cache = %+v", cache)
	}
	if len(cache.PendingUpdates) != 1 || cache.PendingUpdates[0].Severity != "important" || !cache.PendingUpdates[0].AvailableAt.Equal(*at(-24 * 30)) {
		t.Errorf("pending updates = %+v", cache.PendingUpdates)
	}
	wantModified := map[string]string{"authTokenStatus": "ROTATING", "transitEncryptionMode": "required", "userGroupsToAdd": "g1,g2",
		"logDelivery": "slow-log -> cloudwatch-logs:/cache/slow (json), engine-log -> kinesis-firehose:cache-engine (text)"}
	if !maps.Equal(cache.PendingModified, wantModified) || cache.AuthTokenLastModified == nil {
		t.Errorf("pending modified = %v, auth token modified = %v", cache.PendingModified, cache.AuthTokenLastModified)
	}
	cert := data.Certificates[0]
	if cert.DaysLeft == nil || *cert.DaysLeft != 20 || !slices.Equal(cert.InUseBy, []string{"arn:a", "arn:b"}) {
		t.Errorf("certificate = %+v", cert)
	}
	if fn := data.Functions[0]; fn.Runtime != "nodejs18.x" || !slices.Equal(fn.Environment, []string{"API_KEY"}) {
		t.Errorf("function = %+v", fn)
	}
	cluster := data.Clusters[0]
	if cluster.SupportType != "EXTENDED" || cluster.StandardSupportEnd == nil || len(cluster.Addons) != 1 {
		t.Fatalf("cluster = %+v", cluster)
	}
	addon := cluster.Addons[0]
	if !slices.Equal(addon.NewerVersions, []string{"v1.20.1-eksbuild.1", "v1.19.0-eksbuild.10"}) || addon.DefaultVersion != "v1.20.1-eksbuild.1" {
		t.Errorf("addon = %+v", addon)
	}
}

func TestCompareVersions(t *testing.T) {
	for _, tt := range []struct {
		a, b string
		want int
	}{
		{"16.10", "16.6", 1},
		{"7.2", "7.2.4", -1},
		{"8.0", "7.2.4", 1},
		{"v1.19.0-eksbuild.10", "v1.19.0-eksbuild.2", 1},
		{"v1.20.0-eksbuild.1", "v1.19.0-eksbuild.10", 1},
		{"5.7.mysql_aurora.2.12.1", "5.7.mysql_aurora.2.11.4", 1},
		{"16.4", "16.4", 0},
	} {
		got := compareVersions(tt.a, tt.b)
		if (got > 0) != (tt.want > 0) || (got < 0) != (tt.want < 0) {
			t.Errorf("compareVersions(%q, %q) = %d, want sign of %d", tt.a, tt.b, got, tt.want)
		}
	}
}

func TestResourcesSourceRef(t *testing.T) {
	scope := testResourceScope(t, `{ source: aws, lambdas: [shop-resize], rds_instances: [shop-legacy] }`)
	ref := resourcesSourceRef(scope, nil, "q")
	if ref.URL != "https://eu-central-1.console.aws.amazon.com/rds/home?region=eu-central-1#database:id=shop-legacy;is-cluster=false" {
		t.Errorf("url = %s", ref.URL)
	}
	if ref := resourcesSourceRef(scope, []string{"lambdas"}, "q"); ref.URL != "https://eu-central-1.console.aws.amazon.com/lambda/home?region=eu-central-1#/functions/shop-resize" {
		t.Errorf("selected kind: url = %s", ref.URL)
	}
}

func TestResourcesFailWhenOneResourceFails(t *testing.T) {
	redactor, err := shape.NewRedactor(nil)
	if err != nil {
		t.Fatal(err)
	}
	read := &resourceRead{reader: fakeResourceReader{failCertificates: true}, redactor: redactor, now: resourcesNow,
		scope: testResourceScope(t, `{ source: aws, rds_clusters: [shop-db], certificates: [`+testCertificateARN+`] }`),
		r:     api.TimeRange{From: resourcesNow.Add(-24 * time.Hour), To: resourcesNow}}
	if _, _, err := read.read(context.Background()); err == nil {
		t.Fatal("a failing certificate must fail the request")
	}
}

func TestCertificateExpiredHoursAgoHasNegativeDays(t *testing.T) {
	data, _ := readResources(t, fakeResourceReader{notAfter: at(-1)}, `{ source: aws, certificates: [`+testCertificateARN+`] }`)
	if len(data.Certificates) != 1 || data.Certificates[0].DaysLeft == nil || *data.Certificates[0].DaysLeft != -1 {
		t.Errorf("certificates = %+v, want daysLeft -1", data.Certificates)
	}
}

const configurationBinding = `{ source: aws, rds_clusters: [shop-db],
  load_balancers: [arn:aws:elasticloadbalancing:eu-central-1:123456789012:loadbalancer/app/shop/50dc6c495c0c9188],
  rds_cluster_parameter_groups: [shop-db-params], rds_parameter_groups: [shop-params], eks_access_entries: [shop-prod],
  secrets: [shop/db], security_groups: [sg-0123456789abcdef0], vpcs: [vpc-0123456789abcdef0], ecr_repositories: [shop/api],
  alarms: [shop-lag], autoscaling_groups: [shop-runners], log_groups: [/aws/eks/prod/cluster, /aws/lambda/shop-resize],
  s3_buckets: [shop-logs], backup_vaults: [shop-daily] }`

func TestResourcesConfigurationKinds(t *testing.T) {
	data, truncated := readResources(t, fakeResourceReader{}, configurationBinding)
	if !truncated {
		t.Error("a cut listener list must mark the response truncated")
	}
	if len(data.LoadBalancers) != 1 || len(data.ParameterGroups) != 2 || data.ParameterGroups[0].Kind != "cluster" || data.ParameterGroups[1].Kind != "instance" ||
		len(data.ClusterAccess) != 1 || data.ClusterAccess[0].Cluster != "shop-prod" || len(data.Secrets) != 1 || len(data.SecurityGroups) != 1 ||
		len(data.Networks) != 1 || len(data.Repositories) != 1 || len(data.Alarms) != 1 || len(data.AutoScalingGroups) != 1 || len(data.LogGroups) != 2 || len(data.Buckets) != 1 || len(data.BackupVaults) != 1 {
		t.Fatalf("resources = %+v", data)
	}
	encoded, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "hunter2") {
		t.Errorf("untrusted text is not redacted: %s", encoded)
	}
}

func TestResourcesKindsSelectBindingLists(t *testing.T) {
	data, _ := readResources(t, fakeResourceReader{}, configurationBinding, "alarms", "secrets")
	if len(data.Alarms) != 1 || len(data.Secrets) != 1 || len(data.Databases) != 0 || len(data.LoadBalancers) != 0 || len(data.AutoScalingGroups) != 0 {
		t.Errorf("resources = %+v", data)
	}
	encoded, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "loadBalancers") || strings.Contains(string(encoded), "networks") {
		t.Errorf("unselected kinds are listed: %s", encoded)
	}
	scope := testResourceScope(t, configurationBinding)
	if got := resourcesQuery(scope, []string{"alarms"}); got != "alarms=shop-lag" {
		t.Errorf("query = %q", got)
	}
}

func TestResourcesKindLogGroups(t *testing.T) {
	data, _ := readResources(t, fakeResourceReader{}, configurationBinding, "log_groups")
	if len(data.LogGroups) != 2 || data.LogGroups[0].Name != "/aws/eks/prod/cluster" || len(data.Databases) != 0 || len(data.Secrets) != 0 || len(data.Alarms) != 0 {
		t.Fatalf("resources = %+v", data)
	}
	encoded, err := json.Marshal(data.LogGroups)
	if err != nil {
		t.Fatal(err)
	}
	// A log group whose events never expire says so with an explicit null.
	if !strings.Contains(string(encoded), `"name":"/aws/eks/prod/cluster","retentionDays":null`) || !strings.Contains(string(encoded), `"retentionDays":30`) {
		t.Errorf("log groups = %s", encoded)
	}
	if data, _ := readResources(t, fakeResourceReader{}, configurationBinding, "secrets"); data.LogGroups != nil {
		t.Errorf("unselected log groups are read: %+v", data.LogGroups)
	}
	scope := testResourceScope(t, configurationBinding)
	if got := resourcesQuery(scope, []string{"log_groups"}); got != "log_groups=/aws/eks/prod/cluster,/aws/lambda/shop-resize" {
		t.Errorf("query = %q", got)
	}
	ref := resourcesSourceRef(scope, []string{"log_groups"}, "q")
	if ref.URL != "https://eu-central-1.console.aws.amazon.com/cloudwatch/home?region=eu-central-1#logsV2:log-groups/log-group/$252Faws$252Feks$252Fprod$252Fcluster" {
		t.Errorf("url = %s", ref.URL)
	}
}

func TestResourcesKindS3Buckets(t *testing.T) {
	data, _ := readResources(t, fakeResourceReader{}, configurationBinding, "s3_buckets")
	if len(data.Buckets) != 1 || data.Buckets[0].Name != "shop-logs" || len(data.LogGroups) != 0 || len(data.Databases) != 0 {
		t.Fatalf("resources = %+v", data)
	}
	if data, _ := readResources(t, fakeResourceReader{}, configurationBinding, "log_groups"); len(data.Buckets) != 0 {
		t.Errorf("unselected buckets are read: %+v", data.Buckets)
	}
	scope := testResourceScope(t, configurationBinding)
	if got := resourcesQuery(scope, []string{"s3_buckets"}); got != "s3_buckets=shop-logs" {
		t.Errorf("query = %q", got)
	}
	ref := resourcesSourceRef(scope, []string{"s3_buckets"}, "q")
	if ref.URL != "https://console.aws.amazon.com/s3/buckets/shop-logs?region=eu-central-1&tab=management" {
		t.Errorf("url = %s", ref.URL)
	}
}

func TestResourcesKindBackupVaults(t *testing.T) {
	data, truncated := readResources(t, fakeResourceReader{}, configurationBinding, "backup_vaults")
	if len(data.BackupVaults) != 1 || data.BackupVaults[0].Name != "shop-daily" || len(data.Buckets) != 0 || !truncated {
		t.Fatalf("resources = %+v, truncated = %t", data, truncated)
	}
	v := data.BackupVaults[0]
	for _, message := range []string{v.RecoveryPoints[0].StatusMessage, v.BackupJobs[0].StatusMessage, v.CopyJobs[0].StatusMessage} {
		if !strings.Contains(message, "[REDACTED]") || strings.Contains(message, "hunter2") {
			t.Errorf("message = %q", message)
		}
	}
	scope := testResourceScope(t, configurationBinding)
	if got := resourcesQuery(scope, []string{"backup_vaults"}); got != "backup_vaults=shop-daily" {
		t.Errorf("query = %q", got)
	}
	ref := resourcesSourceRef(scope, []string{"backup_vaults"}, "q")
	if ref.URL != "https://eu-central-1.console.aws.amazon.com/backup/home?region=eu-central-1#/backupvaults/details/shop-daily" {
		t.Errorf("url = %s", ref.URL)
	}
}

// The most vaults a binding accepts, each with full lists, must stay readable under the default limit.
func TestResourcesFitBackupVaults(t *testing.T) {
	const budget = 48 * 1024
	full := func(vaults, points, jobs int) *api.Resources {
		data := &api.Resources{Secrets: []api.Secret{{Name: "shop/db"}}}
		for i := range vaults {
			v := api.BackupVault{Name: fmt.Sprintf("shop-%02d", i), RecoveryPointCount: 400}
			for j := range points {
				v.RecoveryPoints = append(v.RecoveryPoints, api.RecoveryPoint{ARN: fmt.Sprintf("arn:aws:rds:eu-central-1:123456789012:cluster-snapshot:awsbackup:job-%040d", j), Resource: "arn:aws:rds:eu-central-1:123456789012:cluster:shop-db", Created: at(-j)})
			}
			for j := range jobs {
				v.BackupJobs = append(v.BackupJobs, api.BackupJob{ID: fmt.Sprintf("backup-%040d", j), Resource: "arn:aws:rds:eu-central-1:123456789012:cluster:shop-db", Created: at(-j)})
				v.CopyJobs = append(v.CopyJobs, api.CopyJob{ID: fmt.Sprintf("copy-%040d", j), Resource: "arn:aws:rds:eu-central-1:123456789012:cluster:shop-db", Created: at(-j)})
			}
			data.BackupVaults = append(data.BackupVaults, v)
		}
		return data
	}
	for name, data := range map[string]*api.Resources{"20 vaults with points only": full(20, 10, 0), "20 full vaults": full(20, 10, 50), "3 full vaults": full(3, 10, 50)} {
		cut := fitBackupVaults(data, budget)
		encoded, err := json.Marshal(data)
		if err != nil || len(encoded) > budget || !cut || len(data.Secrets) != 1 {
			t.Errorf("%s: %d bytes, cut = %t, err = %v", name, len(encoded), cut, err)
		}
		for _, v := range data.BackupVaults {
			if len(v.RecoveryPoints) == 0 || !v.RecoveryPoints[0].Created.Equal(*at(0)) || v.RecoveryPointCount != 400 {
				t.Fatalf("%s: vault %s lost its newest point: %+v", name, v.Name, v)
			}
		}
	}
	small := full(1, 10, 5)
	if fitBackupVaults(small, budget) || len(small.BackupVaults[0].RecoveryPoints) != 10 || len(small.BackupVaults[0].CopyJobs) != 5 {
		t.Errorf("a response that fits was cut: %+v", small.BackupVaults[0])
	}
}

type fullVaultReader struct{ fakeResourceReader }

func (fullVaultReader) BackupVaults(_ context.Context, _ authz.ResourceScope, names []string, _, _ time.Time) ([]api.BackupVault, bool, error) {
	vaults := make([]api.BackupVault, len(names))
	for i, name := range names {
		vaults[i] = api.BackupVault{Name: name, CopyJobs: slices.Repeat([]api.CopyJob{{Resource: strings.Repeat("r", 2000)}}, 50)}
	}
	return vaults, false, nil
}

func TestResourcesShortenBackupVaultsToTheResponseLimit(t *testing.T) {
	data, truncated := readResources(t, fullVaultReader{}, configurationBinding, "backup_vaults")
	encoded, err := json.Marshal(data)
	if err != nil || len(encoded) > 48*1024 || !truncated || len(data.BackupVaults[0].CopyJobs) == 0 {
		t.Errorf("%d bytes, truncated = %t, err = %v", len(encoded), truncated, err)
	}
}

func TestResourcesRejectsUnknownKind(t *testing.T) {
	_, err := (&Service{}).Resources(context.Background(), nil, "db", api.Window{}, []string{"buckets"})
	if apiErr, ok := apierr.As(err); !ok || apiErr.Code != api.CodeInvalidRequest {
		t.Errorf("error = %v", err)
	}
}
