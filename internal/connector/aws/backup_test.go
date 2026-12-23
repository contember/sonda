package aws

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/backup"
	backuptypes "github.com/aws/aws-sdk-go-v2/service/backup/types"
	"github.com/aws/smithy-go"

	"github.com/contember/sonda/api"
)

const (
	vaultARN        = "arn:aws:backup:eu-central-1:123456789012:backup-vault:shop-daily"
	unboundVaultARN = "arn:aws:backup:eu-central-1:123456789012:backup-vault:billing"
	airGappedARN    = "arn:aws:backup:eu-central-1:210987654321:backup-vault:shop-airgapped"
	shopDB          = "arn:aws:rds:eu-central-1:123456789012:cluster:shop-db"
)

var (
	backupFrom = time.Date(2026, 10, 25, 10, 0, 0, 0, time.UTC)
	backupTo   = backupFrom.Add(24 * time.Hour)
)

// fakeBackup is one account. Its job lists apply only the filters AWS documents, so a list without
// a vault filter returns the jobs of every vault. ignoreFilters returns them always.
type fakeBackup struct {
	vault         backup.DescribeBackupVaultOutput
	vaultErr      error
	points        []backuptypes.RecoveryPointByBackupVault
	jobs          []backuptypes.BackupJob
	copies        []backuptypes.CopyJob
	ignoreFilters bool
	endless       bool
	// requested records each call with its vault filter.
	requested []string
}

func (f *fakeBackup) DescribeBackupVault(_ context.Context, in *backup.DescribeBackupVaultInput, _ ...func(*backup.Options)) (*backup.DescribeBackupVaultOutput, error) {
	f.requested = append(f.requested, "vault "+*in.BackupVaultName)
	if f.vaultErr != nil {
		return nil, f.vaultErr
	}
	return &f.vault, nil
}

// ListRecoveryPointsByBackupVault returns one point per page.
func (f *fakeBackup) ListRecoveryPointsByBackupVault(_ context.Context, in *backup.ListRecoveryPointsByBackupVaultInput, _ ...func(*backup.Options)) (*backup.ListRecoveryPointsByBackupVaultOutput, error) {
	f.requested = append(f.requested, "points "+*in.BackupVaultName)
	page := 0
	if in.NextToken != nil {
		_, _ = fmt.Sscan(*in.NextToken, &page)
	}
	out := &backup.ListRecoveryPointsByBackupVaultOutput{}
	if len(f.points) > 0 {
		out.RecoveryPoints = f.points[page%len(f.points) : page%len(f.points)+1]
	}
	if f.endless || page+1 < len(f.points) {
		out.NextToken = sdkaws.String(fmt.Sprint(page + 1))
	}
	return out, nil
}

func (f *fakeBackup) ListBackupJobs(_ context.Context, in *backup.ListBackupJobsInput, _ ...func(*backup.Options)) (*backup.ListBackupJobsOutput, error) {
	f.requested = append(f.requested, "backups "+sdkaws.ToString(in.ByBackupVaultName))
	if !in.ByCreatedAfter.Equal(backupFrom) || !in.ByCreatedBefore.Equal(backupTo) {
		return nil, fmt.Errorf("range %s to %s", in.ByCreatedAfter, in.ByCreatedBefore)
	}
	out := &backup.ListBackupJobsOutput{}
	for _, j := range f.jobs {
		if f.ignoreFilters || sdkaws.ToString(j.BackupVaultName) == *in.ByBackupVaultName {
			out.BackupJobs = append(out.BackupJobs, j)
		}
	}
	return out, nil
}

func (f *fakeBackup) ListCopyJobs(_ context.Context, in *backup.ListCopyJobsInput, _ ...func(*backup.Options)) (*backup.ListCopyJobsOutput, error) {
	f.requested = append(f.requested, "copies "+sdkaws.ToString(in.ByDestinationVaultArn))
	if !in.ByCreatedAfter.Equal(backupFrom) || !in.ByCreatedBefore.Equal(backupTo) {
		return nil, fmt.Errorf("range %s to %s", in.ByCreatedAfter, in.ByCreatedBefore)
	}
	out := &backup.ListCopyJobsOutput{}
	for _, j := range f.copies {
		if f.ignoreFilters || in.ByDestinationVaultArn == nil || sdkaws.ToString(j.DestinationBackupVaultArn) == *in.ByDestinationVaultArn {
			out.CopyJobs = append(out.CopyJobs, j)
		}
	}
	return out, nil
}

func backupClient(t *testing.T, fake *fakeBackup) *Client {
	t.Helper()
	cfg, _ := configurationScope(t)
	c := newClient(cfg.Sources["aws"], &fakeLogs{}, nil, &fakeIdentity{})
	c.backup = fake
	return c
}

func createdAt(hour int) *time.Time {
	at := backupFrom.Add(time.Duration(hour) * time.Hour)
	return &at
}

func vaultPoint(vault string, hour int) backuptypes.RecoveryPointByBackupVault {
	return backuptypes.RecoveryPointByBackupVault{
		BackupVaultArn: sdkaws.String(vault), RecoveryPointArn: sdkaws.String(fmt.Sprintf("point-%d", hour)),
		ResourceArn: sdkaws.String(shopDB), Status: backuptypes.RecoveryPointStatusCompleted, CreationDate: createdAt(hour),
	}
}

func backupJobOf(vault, id string, hour int) backuptypes.BackupJob {
	return backuptypes.BackupJob{
		BackupJobId: sdkaws.String(id), BackupVaultArn: sdkaws.String(vault), BackupVaultName: sdkaws.String(vault[strings.LastIndex(vault, ":")+1:]),
		ResourceArn: sdkaws.String(shopDB), State: backuptypes.BackupJobStateCompleted, CreationDate: createdAt(hour),
	}
}

func copyJobOf(source, destination, id string, hour int) backuptypes.CopyJob {
	return backuptypes.CopyJob{
		CopyJobId: sdkaws.String(id), SourceBackupVaultArn: sdkaws.String(source), DestinationBackupVaultArn: sdkaws.String(destination),
		ResourceArn: sdkaws.String(shopDB), State: backuptypes.CopyJobStateCompleted, CreationDate: createdAt(hour),
	}
}

func shopVault() backup.DescribeBackupVaultOutput {
	return backup.DescribeBackupVaultOutput{
		BackupVaultName: sdkaws.String("shop-daily"), BackupVaultArn: sdkaws.String(vaultARN),
		VaultType: backuptypes.VaultTypeLogicallyAirGappedBackupVault, VaultState: backuptypes.VaultStateAvailable,
		Locked: sdkaws.Bool(true), LockDate: createdAt(0), MinRetentionDays: sdkaws.Int64(7), MaxRetentionDays: sdkaws.Int64(90), NumberOfRecoveryPoints: 12,
	}
}

func TestBackupVault(t *testing.T) {
	_, scope := configurationScope(t)
	fake := &fakeBackup{vault: shopVault()}
	// AWS documents no order of the recovery points: the oldest come first here.
	for hour := range 9 {
		fake.points = append(fake.points, vaultPoint(vaultARN, hour))
	}
	fake.points[8].SourceBackupVaultArn = sdkaws.String(airGappedARN)
	fake.points[8].Lifecycle = &backuptypes.Lifecycle{DeleteAfterDays: sdkaws.Int64(35)}
	fake.points[8].CalculatedLifecycle = &backuptypes.CalculatedLifecycle{DeleteAt: createdAt(35 * 24)}
	failed := backupJobOf(vaultARN, "failed", 3)
	failed.State, failed.StatusMessage = backuptypes.BackupJobStateFailed, sdkaws.String("no permission")
	fake.jobs = []backuptypes.BackupJob{backupJobOf(vaultARN, "done", 2), failed}
	fake.copies = []backuptypes.CopyJob{copyJobOf(airGappedARN, vaultARN, "in", 4), copyJobOf(vaultARN, airGappedARN, "out", 5)}

	vault, cut, err := backupClient(t, fake).BackupVault(context.Background(), scope, "shop-daily", backupFrom, backupTo)
	if err != nil || cut {
		t.Fatalf("cut = %t, err = %v", cut, err)
	}
	if vault.ARN != vaultARN || vault.Type != "LOGICALLY_AIR_GAPPED_BACKUP_VAULT" || vault.State != "AVAILABLE" || !vault.Locked ||
		!vault.LockDate.Equal(*createdAt(0)) || *vault.MinRetentionDays != 7 || *vault.MaxRetentionDays != 90 || vault.RecoveryPointCount != 12 {
		t.Errorf("vault = %+v", vault)
	}
	if len(vault.RecoveryPoints) != 9 || vault.RecoveryPoints[0].ARN != "point-8" || vault.RecoveryPoints[8].ARN != "point-0" {
		t.Fatalf("recovery points = %+v", vault.RecoveryPoints)
	}
	if p := vault.RecoveryPoints[0]; p.SourceVault != airGappedARN || p.Resource != shopDB || p.Status != "COMPLETED" || *p.DeleteAfterDays != 35 || !p.DeleteAt.Equal(*createdAt(35 * 24)) {
		t.Errorf("recovery point = %+v", p)
	}
	if len(vault.BackupJobs) != 2 || vault.BackupJobs[0].ID != "failed" || vault.BackupJobs[0].State != "FAILED" || vault.BackupJobs[0].StatusMessage != "no permission" {
		t.Errorf("backup jobs = %+v", vault.BackupJobs)
	}
	if len(vault.CopyJobs) != 2 || vault.CopyJobs[0].ID != "out" || vault.CopyJobs[0].DestinationVault != airGappedARN || vault.CopyJobs[1].ID != "in" || vault.CopyJobs[1].SourceVault != airGappedARN {
		t.Errorf("copy jobs = %+v", vault.CopyJobs)
	}
}

func TestBackupVaultNeverReturnsJobsOfOtherVaults(t *testing.T) {
	_, scope := configurationScope(t)
	fake := &fakeBackup{
		vault: shopVault(),
		jobs:  []backuptypes.BackupJob{backupJobOf(unboundVaultARN, "other backup", 1), backupJobOf(vaultARN, "backup", 2)},
		copies: []backuptypes.CopyJob{
			copyJobOf(unboundVaultARN, airGappedARN, "other copy", 1),
			copyJobOf(vaultARN, airGappedARN, "out", 2),
			copyJobOf(vaultARN, vaultARN, "within", 3),
		},
	}
	vault, _, err := backupClient(t, fake).BackupVault(context.Background(), scope, "shop-daily", backupFrom, backupTo)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, j := range vault.BackupJobs {
		ids = append(ids, j.ID)
	}
	for _, j := range vault.CopyJobs {
		ids = append(ids, j.ID)
	}
	if want := []string{"backup", "within", "out"}; !slices.Equal(ids, want) {
		t.Errorf("jobs = %q, want %q", ids, want)
	}
	if want := []string{"vault shop-daily", "points shop-daily", "backups shop-daily", "copies " + vaultARN, "copies "}; !slices.Equal(fake.requested, want) {
		t.Errorf("requested = %q, want %q", fake.requested, want)
	}

	// A filter AWS does not apply must not open another vault either.
	for name, broken := range map[string]*fakeBackup{
		"backup job":     {vault: shopVault(), ignoreFilters: true, jobs: fake.jobs},
		"copy job":       {vault: shopVault(), ignoreFilters: true, copies: fake.copies},
		"recovery point": {vault: shopVault(), points: []backuptypes.RecoveryPointByBackupVault{vaultPoint(unboundVaultARN, 1)}},
	} {
		vault, _, err := backupClient(t, broken).BackupVault(context.Background(), scope, "shop-daily", backupFrom, backupTo)
		wantCode(t, name+" of another vault", err, api.CodeInternal)
		if len(vault.BackupJobs)+len(vault.CopyJobs)+len(vault.RecoveryPoints) != 0 {
			t.Errorf("%s of another vault is returned: %+v", name, vault)
		}
	}
}

func TestBackupVaultCutsLongLists(t *testing.T) {
	_, scope := configurationScope(t)
	many := &fakeBackup{vault: shopVault()}
	for hour := range maxBackupJobs + 1 {
		many.copies = append(many.copies, copyJobOf(vaultARN, airGappedARN, fmt.Sprint(hour), hour))
	}
	vault, cut, err := backupClient(t, many).BackupVault(context.Background(), scope, "shop-daily", backupFrom, backupTo)
	if err != nil || !cut || len(vault.CopyJobs) != maxBackupJobs || vault.CopyJobs[0].ID != fmt.Sprint(maxBackupJobs) {
		t.Errorf("cut = %t, %d copy jobs, err = %v", cut, len(vault.CopyJobs), err)
	}
	endless := &fakeBackup{vault: shopVault(), endless: true, points: []backuptypes.RecoveryPointByBackupVault{vaultPoint(vaultARN, 1)}}
	vault, cut, err = backupClient(t, endless).BackupVault(context.Background(), scope, "shop-daily", backupFrom, backupTo)
	if err != nil || !cut || len(vault.RecoveryPoints) != newestRecoveryPoints {
		t.Errorf("endless pages: cut = %t, %d points, err = %v", cut, len(vault.RecoveryPoints), err)
	}
}

func TestBackupVaultFailures(t *testing.T) {
	_, scope := configurationScope(t)
	fake := &fakeBackup{vault: shopVault()}
	_, _, err := backupClient(t, fake).BackupVault(context.Background(), scope, "billing", backupFrom, backupTo)
	wantCode(t, "unbound vault", err, api.CodeInternal)
	if len(fake.requested) != 0 {
		t.Errorf("an unbound vault reached AWS: %v", fake.requested)
	}
	other := shopVault()
	other.BackupVaultName = sdkaws.String("billing")
	_, _, err = backupClient(t, &fakeBackup{vault: other}).BackupVault(context.Background(), scope, "shop-daily", backupFrom, backupTo)
	wantCode(t, "another vault described", err, api.CodeInternal)
	for code, want := range map[string]string{
		"ResourceNotFoundException": "backup vault shop-daily not found",
		"AccessDeniedException":     "AWS denied DescribeBackupVault",
	} {
		_, _, err := backupClient(t, &fakeBackup{vaultErr: &smithy.GenericAPIError{Code: code}}).BackupVault(context.Background(), scope, "shop-daily", backupFrom, backupTo)
		wantCode(t, code, err, api.CodeUpstreamError)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error = %v, want %q", code, err, want)
		}
	}
}
