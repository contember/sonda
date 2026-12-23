package aws

import (
	"context"
	"slices"
	"time"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/backup"
	backuptypes "github.com/aws/aws-sdk-go-v2/service/backup/types"
	"golang.org/x/sync/errgroup"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/authz"
)

// backupAPI is the part of the AWS Backup client the connector uses: describe and list calls only.
type backupAPI interface {
	DescribeBackupVault(ctx context.Context, in *backup.DescribeBackupVaultInput, opts ...func(*backup.Options)) (*backup.DescribeBackupVaultOutput, error)
	ListRecoveryPointsByBackupVault(ctx context.Context, in *backup.ListRecoveryPointsByBackupVaultInput, opts ...func(*backup.Options)) (*backup.ListRecoveryPointsByBackupVaultOutput, error)
	ListBackupJobs(ctx context.Context, in *backup.ListBackupJobsInput, opts ...func(*backup.Options)) (*backup.ListBackupJobsOutput, error)
	ListCopyJobs(ctx context.Context, in *backup.ListCopyJobsInput, opts ...func(*backup.Options)) (*backup.ListCopyJobsOutput, error)
}

const (
	// newestRecoveryPoints is how many recovery points of a vault are returned.
	newestRecoveryPoints = 10
	// maxBackupJobs caps the backup jobs and the copy jobs returned per vault.
	maxBackupJobs = 50
	// backupPage is the most items one AWS Backup list call returns.
	backupPage = 1000
	// maxBackupPages stops paging one list.
	maxBackupPages = 10
	// backupVaultReads bounds the vaults read at once in one request.
	backupVaultReads = 4
)

// BackupVaults describes the bound backup vaults with their newest recovery points, and the backup
// and copy jobs created between from and to, newest first. It reports whether a list was cut.
//
// IAM cannot limit the job lists to a vault, so every job is checked against the vault's ARN.
func (c *Client) BackupVaults(ctx context.Context, scope authz.ResourceScope, names []string, from, to time.Time) ([]api.BackupVault, bool, error) {
	vaults, cuts := make([]api.BackupVault, len(names)), make([]bool, len(names))
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(backupVaultReads)
	for i, name := range names {
		g.Go(func() error {
			var err error
			vaults[i], cuts[i], err = c.backupVault(gctx, scope, name, from, to)
			return err
		})
	}
	if err := g.Wait(); err != nil {
		return nil, false, err
	}
	cut, err := c.addCopiesOut(ctx, vaults, from, to)
	if err != nil {
		return nil, false, err
	}
	for i := range vaults {
		v := &vaults[i]
		slices.SortStableFunc(v.CopyJobs, func(a, b api.CopyJob) int { return newerFirst(a.Created, b.Created) })
		cut = cut || cuts[i] || len(v.CopyJobs) > maxBackupJobs
		v.CopyJobs = v.CopyJobs[:min(len(v.CopyJobs), maxBackupJobs)]
	}
	return vaults, cut, nil
}

// backupVault reads one vault, with the copies into it.
func (c *Client) backupVault(ctx context.Context, scope authz.ResourceScope, name string, from, to time.Time) (api.BackupVault, bool, error) {
	if !scope.HasBackupVault(name) {
		return api.BackupVault{}, false, c.outsideScope()
	}
	out, err := c.backup.DescribeBackupVault(ctx, &backup.DescribeBackupVaultInput{BackupVaultName: sdkaws.String(name)})
	switch {
	case isCode(err, "ResourceNotFoundException"):
		return api.BackupVault{}, false, apierr.Upstream("source %s: backup vault %s not found", c.source.Name, name)
	case isCode(err, "AccessDeniedException"):
		// AWS Backup also answers this for a vault that does not exist.
		return api.BackupVault{}, false, apierr.Upstream("source %s: AWS denied DescribeBackupVault: backup vault %s does not exist, or Sonda's AWS credentials lack the permission", c.source.Name, name)
	case err != nil:
		return api.BackupVault{}, false, c.apiError("DescribeBackupVault", err)
	}
	if sdkaws.ToString(out.BackupVaultName) != name || sdkaws.ToString(out.BackupVaultArn) == "" {
		return api.BackupVault{}, false, c.outsideScope()
	}
	vault := api.BackupVault{
		Name:               name,
		ARN:                *out.BackupVaultArn,
		Type:               string(out.VaultType),
		State:              string(out.VaultState),
		Created:            out.CreationDate,
		Locked:             sdkaws.ToBool(out.Locked),
		LockDate:           out.LockDate,
		MinRetentionDays:   out.MinRetentionDays,
		MaxRetentionDays:   out.MaxRetentionDays,
		RecoveryPointCount: out.NumberOfRecoveryPoints,
	}
	var pointsCut, jobsCut, copiesCut bool
	if vault.RecoveryPoints, pointsCut, err = c.recoveryPoints(ctx, name, vault.ARN); err != nil {
		return api.BackupVault{}, false, err
	}
	if vault.BackupJobs, jobsCut, err = c.backupJobs(ctx, name, vault.ARN, from, to); err != nil {
		return api.BackupVault{}, false, err
	}
	if vault.CopyJobs, copiesCut, err = c.copiesInto(ctx, vault.ARN, from, to); err != nil {
		return api.BackupVault{}, false, err
	}
	return vault, pointsCut || jobsCut || copiesCut, nil
}

// recoveryPoints returns the newest recovery points. AWS documents no order, so every page is
// read; cut reports that the vault holds more than the pages read.
func (c *Client) recoveryPoints(ctx context.Context, name, vaultARN string) ([]api.RecoveryPoint, bool, error) {
	points := []api.RecoveryPoint{}
	cut, err := backupPages(func(next *string) (*string, error) {
		out, err := c.backup.ListRecoveryPointsByBackupVault(ctx, &backup.ListRecoveryPointsByBackupVaultInput{
			BackupVaultName: sdkaws.String(name),
			MaxResults:      sdkaws.Int32(backupPage),
			NextToken:       next,
		})
		if err != nil {
			return nil, c.apiError("ListRecoveryPointsByBackupVault", err)
		}
		for _, p := range out.RecoveryPoints {
			if sdkaws.ToString(p.BackupVaultArn) != vaultARN {
				return nil, c.outsideScope()
			}
			points = append(points, recoveryPoint(p))
		}
		slices.SortStableFunc(points, func(a, b api.RecoveryPoint) int { return newerFirst(a.Created, b.Created) })
		points = points[:min(len(points), newestRecoveryPoints)]
		return out.NextToken, nil
	})
	return points, cut, err
}

func recoveryPoint(p backuptypes.RecoveryPointByBackupVault) api.RecoveryPoint {
	point := api.RecoveryPoint{
		ARN:           sdkaws.ToString(p.RecoveryPointArn),
		Resource:      sdkaws.ToString(p.ResourceArn),
		ResourceType:  sdkaws.ToString(p.ResourceType),
		Status:        string(p.Status),
		StatusMessage: sdkaws.ToString(p.StatusMessage),
		Created:       p.CreationDate,
		Completed:     p.CompletionDate,
		SizeBytes:     p.BackupSizeInBytes,
		Encrypted:     p.IsEncrypted,
		SourceVault:   sdkaws.ToString(p.SourceBackupVaultArn),
	}
	if l := p.Lifecycle; l != nil {
		point.DeleteAfterDays, point.ColdStorageAfterDays = l.DeleteAfterDays, l.MoveToColdStorageAfterDays
	}
	if l := p.CalculatedLifecycle; l != nil {
		point.DeleteAt = l.DeleteAt
	}
	return point
}

func (c *Client) backupJobs(ctx context.Context, name, vaultARN string, from, to time.Time) ([]api.BackupJob, bool, error) {
	jobs := []api.BackupJob{}
	cut, err := backupPages(func(next *string) (*string, error) {
		out, err := c.backup.ListBackupJobs(ctx, &backup.ListBackupJobsInput{
			ByBackupVaultName: sdkaws.String(name),
			ByCreatedAfter:    &from,
			ByCreatedBefore:   &to,
			MaxResults:        sdkaws.Int32(backupPage),
			NextToken:         next,
		})
		if err != nil {
			return nil, c.apiError("ListBackupJobs", err)
		}
		for _, j := range out.BackupJobs {
			if sdkaws.ToString(j.BackupVaultArn) != vaultARN {
				return nil, c.outsideScope()
			}
			jobs = append(jobs, api.BackupJob{
				ID:            sdkaws.ToString(j.BackupJobId),
				State:         string(j.State),
				StatusMessage: sdkaws.ToString(j.StatusMessage),
				Resource:      sdkaws.ToString(j.ResourceArn),
				ResourceType:  sdkaws.ToString(j.ResourceType),
				Created:       j.CreationDate,
				Completed:     j.CompletionDate,
				SizeBytes:     j.BackupSizeInBytes,
				RecoveryPoint: sdkaws.ToString(j.RecoveryPointArn),
			})
		}
		return out.NextToken, nil
	})
	if err != nil {
		return nil, false, err
	}
	slices.SortStableFunc(jobs, func(a, b api.BackupJob) int { return newerFirst(a.Created, b.Created) })
	return jobs[:min(len(jobs), maxBackupJobs)], cut || len(jobs) > maxBackupJobs, nil
}

func (c *Client) copiesInto(ctx context.Context, vaultARN string, from, to time.Time) ([]api.CopyJob, bool, error) {
	jobs := []api.CopyJob{}
	cut, err := c.eachCopyJob(ctx, &vaultARN, from, to, func(j backuptypes.CopyJob) error {
		if sdkaws.ToString(j.DestinationBackupVaultArn) != vaultARN {
			return c.outsideScope()
		}
		jobs = append(jobs, copyJob(j))
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	return jobs, cut, nil
}

// addCopiesOut adds to each vault the copies out of it. AWS can filter by the destination vault
// only, so they are picked from all copy jobs of the account, listed once for all vaults.
func (c *Client) addCopiesOut(ctx context.Context, vaults []api.BackupVault, from, to time.Time) (bool, error) {
	byARN := make(map[string]*api.BackupVault, len(vaults))
	for i := range vaults {
		byARN[vaults[i].ARN] = &vaults[i]
	}
	return c.eachCopyJob(ctx, nil, from, to, func(j backuptypes.CopyJob) error {
		source := sdkaws.ToString(j.SourceBackupVaultArn)
		// A copy within one vault is already listed as a copy into it.
		if vault, ok := byARN[source]; ok && sdkaws.ToString(j.DestinationBackupVaultArn) != source {
			vault.CopyJobs = append(vault.CopyJobs, copyJob(j))
		}
		return nil
	})
}

// eachCopyJob calls add with every copy job created in the range, of one destination vault or of
// the whole account. It reports whether the list was cut.
func (c *Client) eachCopyJob(ctx context.Context, destination *string, from, to time.Time, add func(backuptypes.CopyJob) error) (bool, error) {
	return backupPages(func(next *string) (*string, error) {
		out, err := c.backup.ListCopyJobs(ctx, &backup.ListCopyJobsInput{
			ByDestinationVaultArn: destination,
			ByCreatedAfter:        &from,
			ByCreatedBefore:       &to,
			MaxResults:            sdkaws.Int32(backupPage),
			NextToken:             next,
		})
		if err != nil {
			return nil, c.apiError("ListCopyJobs", err)
		}
		for _, j := range out.CopyJobs {
			if err := add(j); err != nil {
				return nil, err
			}
		}
		return out.NextToken, nil
	})
}

func copyJob(j backuptypes.CopyJob) api.CopyJob {
	return api.CopyJob{
		ID:                       sdkaws.ToString(j.CopyJobId),
		State:                    string(j.State),
		StatusMessage:            sdkaws.ToString(j.StatusMessage),
		Resource:                 sdkaws.ToString(j.ResourceArn),
		ResourceType:             sdkaws.ToString(j.ResourceType),
		Created:                  j.CreationDate,
		Completed:                j.CompletionDate,
		SizeBytes:                j.BackupSizeInBytes,
		SourceVault:              sdkaws.ToString(j.SourceBackupVaultArn),
		SourceRecoveryPoint:      sdkaws.ToString(j.SourceRecoveryPointArn),
		DestinationVault:         sdkaws.ToString(j.DestinationBackupVaultArn),
		DestinationVaultType:     sdkaws.ToString(j.DestinationVaultType),
		DestinationRecoveryPoint: sdkaws.ToString(j.DestinationRecoveryPointArn),
	}
}

// backupPages calls read with each page token until the last page. It reports whether it stopped
// at maxBackupPages.
func backupPages(read func(next *string) (*string, error)) (bool, error) {
	var next *string
	for range maxBackupPages {
		var err error
		if next, err = read(next); err != nil {
			return false, err
		}
		if next == nil {
			return false, nil
		}
	}
	return true, nil
}

func newerFirst(a, b *time.Time) int { return sdkaws.ToTime(b).Compare(sdkaws.ToTime(a)) }
