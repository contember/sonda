package aws

import (
	"context"
	"errors"
	"slices"
	"strconv"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	smtypes "github.com/aws/aws-sdk-go-v2/service/secretsmanager/types"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/authz"
)

// secretsAPI is the part of the Secrets Manager client the connector uses. It has no call that
// returns a value: GetSecretValue and BatchGetSecretValue are deliberately absent.
type secretsAPI interface {
	DescribeSecret(ctx context.Context, in *secretsmanager.DescribeSecretInput, opts ...func(*secretsmanager.Options)) (*secretsmanager.DescribeSecretOutput, error)
}

// Secret describes a bound secret: rotation, dates, versions and replicas. Its description and
// tags are dropped, as whoever created the secret may have written anything there.
func (c *Client) Secret(ctx context.Context, scope authz.ResourceScope, name string) (api.Secret, error) {
	if !scope.HasSecret(name) {
		return api.Secret{}, c.outsideScope()
	}
	out, err := c.secrets.DescribeSecret(ctx, &secretsmanager.DescribeSecretInput{SecretId: sdkaws.String(name)})
	var notFound *smtypes.ResourceNotFoundException
	if errors.As(err, &notFound) {
		return api.Secret{}, apierr.Upstream("source %s: secret %s not found", c.source.Name, name)
	}
	if err != nil {
		return api.Secret{}, c.apiError("DescribeSecret", err)
	}
	// A secret ID that is a partial ARN or another secret's name with a suffix resolves to it.
	if sdkaws.ToString(out.Name) != name {
		return api.Secret{}, c.outsideScope()
	}
	secret := api.Secret{
		Name:             name,
		KMSKey:           sdkaws.ToString(out.KmsKeyId),
		RotationEnabled:  sdkaws.ToBool(out.RotationEnabled),
		RotationFunction: sdkaws.ToString(out.RotationLambdaARN),
		OwningService:    sdkaws.ToString(out.OwningService),
		Stages:           []string{},
		Versions:         len(out.VersionIdsToStages),
		Created:          out.CreatedDate,
		LastChanged:      out.LastChangedDate,
		LastRotated:      out.LastRotatedDate,
		LastAccessed:     out.LastAccessedDate,
		NextRotation:     out.NextRotationDate,
		Deleted:          out.DeletedDate,
	}
	if r := out.RotationRules; r != nil {
		switch {
		case r.ScheduleExpression != nil:
			secret.RotationSchedule = sdkaws.ToString(r.ScheduleExpression)
		case r.AutomaticallyAfterDays != nil:
			secret.RotationSchedule = "every " + strconv.FormatInt(*r.AutomaticallyAfterDays, 10) + " days"
		}
	}
	for _, stages := range out.VersionIdsToStages {
		secret.Stages = append(secret.Stages, stages...)
	}
	slices.Sort(secret.Stages)
	secret.Stages = slices.Compact(secret.Stages)
	for _, r := range out.ReplicationStatus {
		secret.Replicas = append(secret.Replicas, api.SecretReplica{Region: sdkaws.ToString(r.Region), Status: string(r.Status)})
	}
	return secret, nil
}
