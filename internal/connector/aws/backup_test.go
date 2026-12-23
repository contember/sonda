package aws

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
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
	weeklyARN       = "arn:aws:backup:eu-central-1:123456789012:backup-vault:shop-weekly"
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
	endless       bool // recovery points
	endlessJobs   bool
	endlessCopies bool

	mu sync.Mutex
	// requested records each call with its vault filter.
	requested []string
}

func (f *fakeBackup) record(call string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requested = append(f.requested, call)
}

func (f *fakeBackup) DescribeBackupVault(_ context.Context, in *backup.DescribeBackupVaultInput, _ ...func(*backup.Options)) (*backup.DescribeBackupVaultOutput, error) {
	f.record("vault " + *in.BackupVaultName)
	if f.vaultErr != nil {
		return nil, f.vaultErr
	}
	return &f.vault, nil
}

// ListRecoveryPointsByBackupVault returns two points per page.
func (f *fakeBackup) ListRecoveryPointsByBackupVault(_ context.Context, in *backup.ListRecoveryPointsByBackupVaultInput, _ ...func(*backup.Options)) (*backup.ListRecoveryPointsByBackupVaultOutput, error) {
	f.record("points " + *in.BackupVaultName)
	page := 0
	if in.NextToken != nil {
		_, _ = fmt.Sscan(*in.NextToken, &page)
	}
	out := &backup.ListRecoveryPointsByBackupVaultOutput{}
	if f.endless {
		out.RecoveryPoints = f.points
	} else {
		out.RecoveryPoints = f.points[min(2*page, len(f.points)):min(2*page+2, len(f.points))]
	}
	if f.endless || 2*page+2 < len(f.points) {
		out.NextToken = sdkaws.String(fmt.Sprint(page + 1))
	}
	return out, nil
}

func (f *fakeBackup) ListBackupJobs(_ context.Context, in *backup.ListBackupJobsInput, _ ...func(*backup.Options)) (*backup.ListBackupJobsOutput, error) {
	f.record("backups " + sdkaws.ToString(in.ByBackupVaultName))
	if !in.ByCreatedAfter.Equal(backupFrom) || !in.ByCreatedBefore.Equal(backupTo) {
		return nil, fmt.Errorf("range %s to %s", in.ByCreatedAfter, in.ByCreatedBefore)
	}
	out := &backup.ListBackupJobsOutput{}
	for _, j := range f.jobs {
		if f.ignoreFilters || sdkaws.ToString(j.BackupVaultName) == *in.ByBackupVaultName {
			out.BackupJobs = append(out.BackupJobs, j)
		}
	}
	if f.endlessJobs {
		out.NextToken = sdkaws.String("more")
	}
	return out, nil
}

func (f *fakeBackup) ListCopyJobs(_ context.Context, in *backup.ListCopyJobsInput, _ ...func(*backup.Options)) (*backup.ListCopyJobsOutput, error) {
	f.record("copies " + sdkaws.ToString(in.ByDestinationVaultArn))
	if !in.ByCreatedAfter.Equal(backupFrom) || !in.ByCreatedBefore.Equal(backupTo) {
		return nil, fmt.Errorf("range %s to %s", in.ByCreatedAfter, in.ByCreatedBefore)
	}
	out := &backup.ListCopyJobsOutput{}
	for _, j := range f.copies {
		if f.ignoreFilters || in.ByDestinationVaultArn == nil || sdkaws.ToString(j.DestinationBackupVaultArn) == *in.ByDestinationVaultArn {
			out.CopyJobs = append(out.CopyJobs, j)
		}
	}
	if f.endlessCopies {
		out.NextToken = sdkaws.String("more")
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

// readVault reads one vault.
func readVault(t *testing.T, fake *fakeBackup, name string) (api.BackupVault, bool, error) {
	t.Helper()
	_, scope := configurationScope(t)
	vaults, cut, err := backupClient(t, fake).BackupVaults(context.Background(), scope, []string{name}, backupFrom, backupTo)
	if err != nil {
		if len(vaults) != 0 {
			t.Errorf("a failed read returned vaults: %+v", vaults)
		}
		return api.BackupVault{}, cut, err
	}
	return vaults[0], cut, nil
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

	vault, cut, err := readVault(t, fake, "shop-daily")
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
	fake := &fakeBackup{
		vault: shopVault(),
		jobs:  []backuptypes.BackupJob{backupJobOf(unboundVaultARN, "other backup", 1), backupJobOf(vaultARN, "backup", 2)},
		copies: []backuptypes.CopyJob{
			copyJobOf(unboundVaultARN, airGappedARN, "other copy", 1),
			copyJobOf(vaultARN, airGappedARN, "out", 2),
			copyJobOf(vaultARN, vaultARN, "within", 3),
		},
	}
	vault, _, err := readVault(t, fake, "shop-daily")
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
		_, _, err := readVault(t, broken, "shop-daily")
		wantCode(t, name+" of another vault", err, api.CodeInternal)
	}
}

// vaultsByName describes every vault under its own name and ARN.
type vaultsByName struct{ *fakeBackup }

func (f vaultsByName) DescribeBackupVault(_ context.Context, in *backup.DescribeBackupVaultInput, _ ...func(*backup.Options)) (*backup.DescribeBackupVaultOutput, error) {
	arn := strings.TrimSuffix(vaultARN, "shop-daily") + *in.BackupVaultName
	return &backup.DescribeBackupVaultOutput{BackupVaultName: in.BackupVaultName, BackupVaultArn: &arn}, nil
}

func TestBackupVaultsGetTheirOwnJobs(t *testing.T) {
	_, scope := configurationScope(t)
	fake := &fakeBackup{
		jobs: []backuptypes.BackupJob{backupJobOf(vaultARN, "daily backup", 1), backupJobOf(weeklyARN, "weekly backup", 1)},
		copies: []backuptypes.CopyJob{
			copyJobOf(unboundVaultARN, airGappedARN, "other", 1), copyJobOf(vaultARN, airGappedARN, "daily out", 2),
			copyJobOf(weeklyARN, airGappedARN, "weekly out", 3), copyJobOf(vaultARN, weeklyARN, "daily to weekly", 4),
		},
	}
	c := backupClient(t, fake)
	c.backup = vaultsByName{fake}
	vaults, cut, err := c.BackupVaults(context.Background(), scope, []string{"shop-daily", "shop-weekly"}, backupFrom, backupTo)
	if err != nil || cut {
		t.Fatalf("cut = %t, err = %v", cut, err)
	}
	for i, want := range [][]string{{"daily backup", "daily to weekly", "daily out"}, {"weekly backup", "daily to weekly", "weekly out"}} {
		var ids []string
		for _, j := range vaults[i].BackupJobs {
			ids = append(ids, j.ID)
		}
		for _, j := range vaults[i].CopyJobs {
			ids = append(ids, j.ID)
		}
		if !slices.Equal(ids, want) {
			t.Errorf("%s: jobs = %q, want %q", vaults[i].Name, ids, want)
		}
	}
	accountLists := 0
	for _, call := range fake.requested {
		if call == "copies " {
			accountLists++
		}
	}
	if accountLists != 1 {
		t.Errorf("the copy jobs of the account were listed %d times", accountLists)
	}
	if _, _, err := c.BackupVaults(context.Background(), scope, []string{"shop-daily", "billing"}, backupFrom, backupTo); err == nil {
		t.Error("an unbound vault beside a bound one is read")
	}
}

func TestBackupVaultCutsLongLists(t *testing.T) {
	var points []backuptypes.RecoveryPointByBackupVault
	for hour := range newestRecoveryPoints + 1 {
		points = append(points, vaultPoint(vaultARN, hour))
	}
	var jobs []backuptypes.BackupJob
	var copies []backuptypes.CopyJob
	for hour := range maxBackupJobs + 1 {
		jobs = append(jobs, backupJobOf(vaultARN, fmt.Sprint(hour), hour))
		copies = append(copies, copyJobOf(vaultARN, airGappedARN, fmt.Sprint(hour), hour))
	}
	for name, tc := range map[string]struct {
		fake                 *fakeBackup
		cut                  bool
		points, jobs, copies int
	}{
		// recoveryPointCount says how many points there are, so listing the newest is no cut.
		"recovery points":      {&fakeBackup{points: points}, false, newestRecoveryPoints, 0, 0},
		"backup jobs":          {&fakeBackup{jobs: jobs}, true, 0, maxBackupJobs, 0},
		"copy jobs":            {&fakeBackup{copies: copies}, true, 0, 0, maxBackupJobs},
		"recovery point pages": {&fakeBackup{points: points[:1], endless: true}, true, newestRecoveryPoints, 0, 0},
		"backup job pages":     {&fakeBackup{jobs: jobs[:1], endlessJobs: true}, true, 0, maxBackupPages, 0},
		"copy job pages":       {&fakeBackup{copies: copies[:1], endlessCopies: true}, true, 0, 0, maxBackupPages},
	} {
		tc.fake.vault = shopVault()
		vault, cut, err := readVault(t, tc.fake, "shop-daily")
		if err != nil || cut != tc.cut || len(vault.RecoveryPoints) != tc.points || len(vault.BackupJobs) != tc.jobs || len(vault.CopyJobs) != tc.copies {
			t.Errorf("%s: cut = %t, %d points, %d backup jobs, %d copy jobs, err = %v", name, cut, len(vault.RecoveryPoints), len(vault.BackupJobs), len(vault.CopyJobs), err)
		}
		if tc.jobs == maxBackupJobs && vault.BackupJobs[0].ID != fmt.Sprint(maxBackupJobs) || tc.copies == maxBackupJobs && vault.CopyJobs[0].ID != fmt.Sprint(maxBackupJobs) {
			t.Errorf("%s: the newest job is not first", name)
		}
	}
}

func TestBackupVaultFailures(t *testing.T) {
	fake := &fakeBackup{vault: shopVault()}
	_, _, err := readVault(t, fake, "billing")
	wantCode(t, "unbound vault", err, api.CodeInternal)
	if len(fake.requested) != 0 {
		t.Errorf("an unbound vault reached AWS: %v", fake.requested)
	}
	other := shopVault()
	other.BackupVaultName = sdkaws.String("billing")
	_, _, err = readVault(t, &fakeBackup{vault: other}, "shop-daily")
	wantCode(t, "another vault described", err, api.CodeInternal)
	for code, want := range map[string]string{
		"ResourceNotFoundException": "backup vault shop-daily not found",
		"AccessDeniedException":     "backup vault shop-daily does not exist, or",
	} {
		_, _, err := readVault(t, &fakeBackup{vaultErr: &smithy.GenericAPIError{Code: code}}, "shop-daily")
		wantCode(t, code, err, api.CodeUpstreamError)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error = %v, want %q", code, err, want)
		}
	}
}
