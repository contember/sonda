package aws

import (
	"context"
	"errors"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ecr"
	ecrtypes "github.com/aws/aws-sdk-go-v2/service/ecr/types"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/authz"
)

// repositoryAPI is the ECR call that reads repository settings. It is apart from ecrAPI, as the
// resources capability needs it and the images capability does not.
type repositoryAPI interface {
	DescribeRepositories(ctx context.Context, in *ecr.DescribeRepositoriesInput, opts ...func(*ecr.Options)) (*ecr.DescribeRepositoriesOutput, error)
}

// Repository describes the settings of a bound ECR repository: tag mutability, scan on push and
// encryption.
func (c *Client) Repository(ctx context.Context, scope authz.ResourceScope, name string) (api.Repository, error) {
	if !scope.HasECRRepository(name) {
		return api.Repository{}, c.outsideScope()
	}
	out, err := c.repositories.DescribeRepositories(ctx, &ecr.DescribeRepositoriesInput{RepositoryNames: []string{name}})
	var notFound *ecrtypes.RepositoryNotFoundException
	if errors.As(err, &notFound) || (err == nil && len(out.Repositories) == 0) {
		return api.Repository{}, apierr.Upstream("source %s: ECR repository %s not found", c.source.Name, name)
	}
	if err != nil {
		return api.Repository{}, c.apiError("DescribeRepositories", err)
	}
	if len(out.Repositories) != 1 || sdkaws.ToString(out.Repositories[0].RepositoryName) != name {
		return api.Repository{}, c.outsideScope()
	}
	r := out.Repositories[0]
	repo := api.Repository{
		Name:          name,
		URI:           sdkaws.ToString(r.RepositoryUri),
		TagMutability: string(r.ImageTagMutability),
		Created:       r.CreatedAt,
	}
	if r.ImageScanningConfiguration != nil {
		repo.ScanOnPush = r.ImageScanningConfiguration.ScanOnPush
	}
	if e := r.EncryptionConfiguration; e != nil {
		repo.Encryption, repo.KMSKey = string(e.EncryptionType), sdkaws.ToString(e.KmsKey)
	}
	return repo, nil
}
