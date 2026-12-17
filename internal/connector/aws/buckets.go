package aws

import (
	"context"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/authz"
)

// Bucket reads a bound bucket's versioning and lifecycle rules. It never lists or reads objects.
func (c *Client) Bucket(ctx context.Context, scope authz.ResourceScope, name string) (api.Bucket, error) {
	if !scope.HasS3Bucket(name) {
		return api.Bucket{}, c.outsideScope()
	}
	versioning, err := c.s3.GetBucketVersioning(ctx, &s3.GetBucketVersioningInput{Bucket: sdkaws.String(name)})
	if err != nil {
		return api.Bucket{}, c.bucketError(name, "GetBucketVersioning", err)
	}
	bucket := api.Bucket{
		Name:       name,
		Versioning: string(versioning.Status),
		MFADelete:  string(versioning.MFADelete),
		Lifecycle:  []api.LifecycleRule{},
	}
	lifecycle, err := c.s3.GetBucketLifecycleConfiguration(ctx, &s3.GetBucketLifecycleConfigurationInput{Bucket: sdkaws.String(name)})
	if isCode(err, "NoSuchLifecycleConfiguration") {
		return bucket, nil
	}
	if err != nil {
		return api.Bucket{}, c.bucketError(name, "GetBucketLifecycleConfiguration", err)
	}
	bucket.TransitionMinimumSize = string(lifecycle.TransitionDefaultMinimumObjectSize)
	for _, r := range lifecycle.Rules {
		bucket.Lifecycle = append(bucket.Lifecycle, lifecycleRule(r))
	}
	return bucket, nil
}

func (c *Client) bucketError(name, operation string, err error) error {
	if isCode(err, "NoSuchBucket") {
		return apierr.Upstream("source %s: S3 bucket %s not found", c.source.Name, name)
	}
	// S3 answers a request signed for another region with a redirect or a region mismatch.
	if isCode(err, "PermanentRedirect") || isCode(err, "AuthorizationHeaderMalformed") {
		return apierr.Upstream("source %s: S3 bucket %s is not in region %s", c.source.Name, name, c.source.AWS.Region)
	}
	return c.apiError(operation, err)
}

func lifecycleRule(r s3types.LifecycleRule) api.LifecycleRule {
	rule := api.LifecycleRule{
		ID:      sdkaws.ToString(r.ID),
		Enabled: r.Status == s3types.ExpirationStatusEnabled,
		// The rule-level prefix is the legacy form of the filter.
		Prefix: sdkaws.ToString(r.Prefix),
	}
	if f := r.Filter; f != nil {
		rule.Prefix = valueOr(sdkaws.ToString(f.Prefix), rule.Prefix)
		rule.ObjectSizeGreaterThan, rule.ObjectSizeLessThan = f.ObjectSizeGreaterThan, f.ObjectSizeLessThan
		tags := []s3types.Tag{}
		if f.Tag != nil {
			tags = append(tags, *f.Tag)
		}
		if and := f.And; and != nil {
			rule.Prefix = valueOr(sdkaws.ToString(and.Prefix), rule.Prefix)
			rule.ObjectSizeGreaterThan = firstSet(and.ObjectSizeGreaterThan, rule.ObjectSizeGreaterThan)
			rule.ObjectSizeLessThan = firstSet(and.ObjectSizeLessThan, rule.ObjectSizeLessThan)
			tags = append(tags, and.Tags...)
		}
		for _, t := range tags {
			if rule.Tags == nil {
				rule.Tags = map[string]string{}
			}
			rule.Tags[sdkaws.ToString(t.Key)] = sdkaws.ToString(t.Value)
		}
	}
	if e := r.Expiration; e != nil {
		rule.ExpirationDays = optionalInt(e.Days)
		rule.ExpirationDate = e.Date
		rule.ExpiredObjectDeleteMarker = sdkaws.ToBool(e.ExpiredObjectDeleteMarker)
	}
	if e := r.NoncurrentVersionExpiration; e != nil {
		rule.NoncurrentExpirationDays = optionalInt(e.NoncurrentDays)
		rule.NewerNoncurrentVersions = optionalInt(e.NewerNoncurrentVersions)
	}
	for _, t := range r.Transitions {
		rule.Transitions = append(rule.Transitions, api.LifecycleTransition{StorageClass: string(t.StorageClass), Days: optionalInt(t.Days), Date: t.Date})
	}
	for _, t := range r.NoncurrentVersionTransitions {
		rule.Transitions = append(rule.Transitions, api.LifecycleTransition{
			StorageClass:            string(t.StorageClass),
			Days:                    optionalInt(t.NoncurrentDays),
			Noncurrent:              true,
			NewerNoncurrentVersions: optionalInt(t.NewerNoncurrentVersions),
		})
	}
	if a := r.AbortIncompleteMultipartUpload; a != nil {
		rule.AbortMultipartUploadDays = optionalInt(a.DaysAfterInitiation)
	}
	return rule
}

// optionalInt converts an optional AWS count; nil stays nil, so an unset action is not shown as 0.
func optionalInt(v *int32) *int {
	if v == nil {
		return nil
	}
	n := int(*v)
	return &n
}

func firstSet[T any](a, b *T) *T {
	if a != nil {
		return a
	}
	return b
}
