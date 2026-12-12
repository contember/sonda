package cloudflare

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"time"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/config"
)

const (
	// MaxR2ObjectBytes bounds what is read of one object; a larger object is read from its end,
	// where a run's output ends.
	MaxR2ObjectBytes = 8 << 20
	// MaxR2Objects bounds the objects one listing returns, ten list calls.
	MaxR2Objects = 10_000
)

// r2API is the part of the S3 client the R2 reads use.
type r2API interface {
	ListObjectsV2(ctx context.Context, in *s3.ListObjectsV2Input, opts ...func(*s3.Options)) (*s3.ListObjectsV2Output, error)
	GetObject(ctx context.Context, in *s3.GetObjectInput, opts ...func(*s3.Options)) (*s3.GetObjectOutput, error)
}

// newR2 builds an S3 client for the account's R2 endpoint with the token's static credentials.
// Checksums only when required: R2 does not support every checksum the SDK sends by default.
func newR2(creds *config.R2Credentials) r2API {
	return s3.New(s3.Options{
		Region:                     "auto",
		BaseEndpoint:               sdkaws.String(creds.Endpoint),
		UsePathStyle:               true,
		Credentials:                credentials.NewStaticCredentialsProvider(creds.AccessKeyID, creds.SecretAccessKey, ""),
		RequestChecksumCalculation: sdkaws.RequestChecksumCalculationWhenRequired,
		ResponseChecksumValidation: sdkaws.ResponseChecksumValidationWhenRequired,
	})
}

// R2Object is an object of the scope's bucket; Key is the full key.
type R2Object struct {
	Key          string
	Size         int64
	LastModified time.Time
}

// R2Objects lists the objects whose keys start with prefix, which must lie under the scope's
// prefix. More than MaxR2Objects is limit_exceeded.
func (c *Client) R2Objects(ctx context.Context, scope authz.R2LogScope, prefix string) ([]R2Object, error) {
	if err := c.r2Ready(scope); err != nil {
		return nil, err
	}
	if !strings.HasPrefix(prefix, scope.Prefix()) {
		return nil, fmt.Errorf("source %s: prefix %q is outside the bound prefix %q", c.source.Name, prefix, scope.Prefix())
	}
	input := &s3.ListObjectsV2Input{Bucket: sdkaws.String(scope.Bucket()), Prefix: sdkaws.String(prefix)}
	var objects []R2Object
	for {
		out, err := c.r2.ListObjectsV2(ctx, input)
		if err != nil {
			return nil, c.r2Error("ListObjectsV2", err)
		}
		for _, o := range out.Contents {
			key := sdkaws.ToString(o.Key)
			// Defense in depth: the listing must hold only keys under the requested prefix.
			if !strings.HasPrefix(key, prefix) {
				return nil, fmt.Errorf("source %s: R2 listed key %q outside the prefix %q", c.source.Name, key, prefix)
			}
			if !safeR2Key(key) {
				continue
			}
			if len(objects) == MaxR2Objects {
				return nil, apierr.New(api.CodeLimitExceeded, "more than %d objects under %s; narrow the prefix, or expire old objects with a lifecycle rule", MaxR2Objects, prefix)
			}
			objects = append(objects, R2Object{Key: key, Size: sdkaws.ToInt64(o.Size), LastModified: sdkaws.ToTime(o.LastModified)})
		}
		if !sdkaws.ToBool(out.IsTruncated) || out.NextContinuationToken == nil {
			return objects, nil
		}
		input.ContinuationToken = out.NextContinuationToken
	}
}

// R2Stat returns the object with exactly key, which must lie under the scope's prefix. A
// listing finds it, so a read needs no permission beyond listing and reading.
func (c *Client) R2Stat(ctx context.Context, scope authz.R2LogScope, key string) (R2Object, error) {
	if err := c.r2Ready(scope); err != nil {
		return R2Object{}, err
	}
	if err := c.checkR2Key(scope, key); err != nil {
		return R2Object{}, err
	}
	out, err := c.r2.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: sdkaws.String(scope.Bucket()), Prefix: sdkaws.String(key), MaxKeys: sdkaws.Int32(1)})
	if err != nil {
		return R2Object{}, c.r2Error("ListObjectsV2", err)
	}
	if len(out.Contents) == 0 || sdkaws.ToString(out.Contents[0].Key) != key {
		return R2Object{}, apierr.NotFound("object %q not found", strings.TrimPrefix(key, scope.Prefix()))
	}
	o := out.Contents[0]
	return R2Object{Key: key, Size: sdkaws.ToInt64(o.Size), LastModified: sdkaws.ToTime(o.LastModified)}, nil
}

// R2Read reads an object under the scope's prefix: all of it, or its last MaxR2ObjectBytes
// from the first whole line on, with cut true.
func (c *Client) R2Read(ctx context.Context, scope authz.R2LogScope, object R2Object) ([]byte, bool, error) {
	if err := c.r2Ready(scope); err != nil {
		return nil, false, err
	}
	if err := c.checkR2Key(scope, object.Key); err != nil {
		return nil, false, err
	}
	input := &s3.GetObjectInput{Bucket: sdkaws.String(scope.Bucket()), Key: sdkaws.String(object.Key)}
	cut := object.Size > MaxR2ObjectBytes
	if cut {
		input.Range = sdkaws.String(fmt.Sprintf("bytes=%d-", object.Size-MaxR2ObjectBytes))
	}
	out, err := c.r2.GetObject(ctx, input)
	if err != nil {
		return nil, false, c.r2Error("GetObject", err)
	}
	defer out.Body.Close()
	if cut && out.ContentRange == nil {
		return nil, false, apierr.Upstream("source %s: R2 ignored the range of %s", c.source.Name, object.Key)
	}
	data, err := io.ReadAll(io.LimitReader(out.Body, MaxR2ObjectBytes+1))
	if err != nil {
		return nil, false, c.r2Error("GetObject", err)
	}
	if len(data) > MaxR2ObjectBytes {
		// The object grew since it was listed; keep the bytes that fit.
		data, cut = data[:MaxR2ObjectBytes], true
	}
	if cut {
		// The range starts inside a line; drop the partial line.
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			data = data[i+1:]
		}
	}
	return data, cut, nil
}

func (c *Client) r2Ready(scope authz.R2LogScope) error {
	if c.r2 == nil {
		return fmt.Errorf("source %s has no r2 credentials", c.source.Name)
	}
	if scope.Source() != c.source {
		return fmt.Errorf("source %s: scope of source %s", c.source.Name, scope.Source().Name)
	}
	return nil
}

// checkR2Key is the connector's own check of every key it reads: under the bound prefix, and
// without segments a path normalization would resolve.
func (c *Client) checkR2Key(scope authz.R2LogScope, key string) error {
	if !strings.HasPrefix(key, scope.Prefix()) || !safeR2Key(key) {
		return fmt.Errorf("source %s: key %q is outside the bound prefix %q", c.source.Name, key, scope.Prefix())
	}
	return nil
}

func safeR2Key(key string) bool {
	return !strings.Contains(key, `\`) && !slices.ContainsFunc(strings.Split(key, "/"), func(s string) bool {
		return s == "." || s == ".."
	})
}

// r2AuthCodes are the S3 error codes of a refused or invalid R2 token.
var r2AuthCodes = []string{"AccessDenied", "InvalidAccessKeyId", "SignatureDoesNotMatch", "Unauthorized", "ExpiredToken"}

// r2Error converts an SDK error into one safe to show: auth messages are not repeated, and an
// error without an API code (credentials, request building) stays internal.
func (c *Client) r2Error(operation string, err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	var apiErr smithy.APIError
	if !errors.As(err, &apiErr) {
		var netErr net.Error
		if errors.As(err, &netErr) {
			return apierr.Upstream("source %s: R2 is unreachable: %v", c.source.Name, netErr)
		}
		return fmt.Errorf("source %s: R2 %s: %w", c.source.Name, operation, err)
	}
	code := apiErr.ErrorCode()
	switch {
	case code == "NoSuchKey" || code == "NotFound":
		return apierr.NotFound("object not found")
	case code == "NoSuchBucket":
		return apierr.Upstream("source %s: the R2 bucket does not exist", c.source.Name)
	case slices.Contains(r2AuthCodes, code):
		return apierr.Upstream("source %s: R2 denied %s (%s); check the R2 token's permissions on the bucket", c.source.Name, operation, code)
	}
	return apierr.Upstream("source %s: R2 %s failed: %s: %s", c.source.Name, operation, code, apiErr.ErrorMessage())
}
