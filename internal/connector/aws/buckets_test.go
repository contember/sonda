package aws

import (
	"context"
	"testing"
	"time"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"

	"github.com/contember/sonda/api"
)

// fakeBuckets answers the bucket reads; the object reads of the embedded interface are never called.
type fakeBuckets struct {
	s3API
	versioning   s3.GetBucketVersioningOutput
	rules        []s3types.LifecycleRule
	lifecycleErr error
	versionErr   error
	requested    []string
}

func (f *fakeBuckets) GetBucketVersioning(_ context.Context, in *s3.GetBucketVersioningInput, _ ...func(*s3.Options)) (*s3.GetBucketVersioningOutput, error) {
	f.requested = append(f.requested, *in.Bucket)
	if f.versionErr != nil {
		return nil, f.versionErr
	}
	return &f.versioning, nil
}

func (f *fakeBuckets) GetBucketLifecycleConfiguration(_ context.Context, in *s3.GetBucketLifecycleConfigurationInput, _ ...func(*s3.Options)) (*s3.GetBucketLifecycleConfigurationOutput, error) {
	if f.lifecycleErr != nil {
		return nil, f.lifecycleErr
	}
	return &s3.GetBucketLifecycleConfigurationOutput{Rules: f.rules}, nil
}

func bucketsClient(t *testing.T, fake *fakeBuckets) *Client {
	t.Helper()
	cfg, _ := configurationScope(t)
	c := newClient(cfg.Sources["aws"], &fakeLogs{}, nil, &fakeIdentity{})
	c.s3 = fake
	return c
}

func TestBucketLifecycle(t *testing.T) {
	_, scope := configurationScope(t)
	date := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	fake := &fakeBuckets{
		versioning: s3.GetBucketVersioningOutput{Status: s3types.BucketVersioningStatusEnabled},
		rules: []s3types.LifecycleRule{
			{
				ID:     sdkaws.String("expire-logs"),
				Status: s3types.ExpirationStatusEnabled,
				Filter: &s3types.LifecycleRuleFilter{And: &s3types.LifecycleRuleAndOperator{
					Prefix: sdkaws.String("logs/"),
					Tags:   []s3types.Tag{{Key: sdkaws.String("class"), Value: sdkaws.String("audit")}},
				}},
				Expiration:                     &s3types.LifecycleExpiration{Days: sdkaws.Int32(400)},
				NoncurrentVersionExpiration:    &s3types.NoncurrentVersionExpiration{NoncurrentDays: sdkaws.Int32(30), NewerNoncurrentVersions: sdkaws.Int32(2)},
				Transitions:                    []s3types.Transition{{Days: sdkaws.Int32(90), StorageClass: s3types.TransitionStorageClassGlacierIr}},
				NoncurrentVersionTransitions:   []s3types.NoncurrentVersionTransition{{NoncurrentDays: sdkaws.Int32(7), StorageClass: s3types.TransitionStorageClassStandardIa}},
				AbortIncompleteMultipartUpload: &s3types.AbortIncompleteMultipartUpload{DaysAfterInitiation: sdkaws.Int32(1)},
			},
			// The legacy rule-level prefix, a dated expiration and a disabled rule.
			{Prefix: sdkaws.String("tmp/"), Status: s3types.ExpirationStatusDisabled, Expiration: &s3types.LifecycleExpiration{Date: &date}},
		},
	}
	bucket, err := bucketsClient(t, fake).Bucket(context.Background(), scope, "shop-logs")
	if err != nil {
		t.Fatal(err)
	}
	if bucket.Name != "shop-logs" || bucket.Versioning != "Enabled" || len(bucket.Lifecycle) != 2 {
		t.Fatalf("bucket = %+v", bucket)
	}
	r := bucket.Lifecycle[0]
	if r.ID != "expire-logs" || !r.Enabled || r.Prefix != "logs/" || r.Tags["class"] != "audit" || *r.ExpirationDays != 400 ||
		*r.NoncurrentExpirationDays != 30 || *r.NewerNoncurrentVersions != 2 || *r.AbortMultipartUploadDays != 1 || r.ExpirationDate != nil {
		t.Errorf("rule = %+v", r)
	}
	if len(r.Transitions) != 2 || r.Transitions[0].StorageClass != "GLACIER_IR" || *r.Transitions[0].Days != 90 || r.Transitions[0].Noncurrent ||
		!r.Transitions[1].Noncurrent || *r.Transitions[1].Days != 7 {
		t.Errorf("transitions = %+v", r.Transitions)
	}
	legacy := bucket.Lifecycle[1]
	if legacy.Enabled || legacy.Prefix != "tmp/" || legacy.ExpirationDays != nil || !legacy.ExpirationDate.Equal(date) {
		t.Errorf("legacy rule = %+v", legacy)
	}
}

func TestBucketWithoutLifecycle(t *testing.T) {
	_, scope := configurationScope(t)
	fake := &fakeBuckets{lifecycleErr: &smithy.GenericAPIError{Code: "NoSuchLifecycleConfiguration"}}
	bucket, err := bucketsClient(t, fake).Bucket(context.Background(), scope, "shop-assets")
	if err != nil {
		t.Fatal(err)
	}
	// A bucket without rules says so with an empty list, and versioning that was never enabled is empty.
	if bucket.Lifecycle == nil || len(bucket.Lifecycle) != 0 || bucket.Versioning != "" {
		t.Errorf("bucket = %+v", bucket)
	}
}

func TestBucketFailures(t *testing.T) {
	_, scope := configurationScope(t)
	fake := &fakeBuckets{}
	_, err := bucketsClient(t, fake).Bucket(context.Background(), scope, "other-bucket")
	wantCode(t, "unbound bucket", err, api.CodeInternal)
	if len(fake.requested) != 0 {
		t.Errorf("an unbound bucket reached AWS: %v", fake.requested)
	}
	for name, fake := range map[string]*fakeBuckets{
		"missing":          {versionErr: &smithy.GenericAPIError{Code: "NoSuchBucket"}},
		"denied":           {versionErr: &smithy.GenericAPIError{Code: "AccessDenied"}},
		"lifecycle denied": {lifecycleErr: &smithy.GenericAPIError{Code: "AccessDenied"}},
	} {
		_, err := bucketsClient(t, fake).Bucket(context.Background(), scope, "shop-logs")
		wantCode(t, name, err, api.CodeUpstreamError)
	}
}
