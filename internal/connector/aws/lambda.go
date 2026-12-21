package aws

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	lambdatypes "github.com/aws/aws-sdk-go-v2/service/lambda/types"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/authz"
)

// lambdaAPI is the part of the Lambda client the connector uses. Not GetFunction: it returns a
// presigned URL that downloads the function's code.
type lambdaAPI interface {
	GetFunctionConfiguration(ctx context.Context, in *lambda.GetFunctionConfigurationInput, opts ...func(*lambda.Options)) (*lambda.GetFunctionConfigurationOutput, error)
	Invoke(ctx context.Context, in *lambda.InvokeInput, opts ...func(*lambda.Options)) (*lambda.InvokeOutput, error)
}

// SQLRelayARN returns the unqualified ARN of the scope's sonda-sql-relay function in the
// source's account and region: the audience of its request tokens.
func (c *Client) SQLRelayARN(ctx context.Context, scope authz.SQLScope) (string, error) {
	account, err := c.account(ctx)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("arn:%s:lambda:%s:%s:function:%s", partition(c.source.AWS.Region), c.source.AWS.Region, account, scope.Function()), nil
}

func partition(region string) string {
	switch {
	case strings.HasPrefix(region, "cn-"):
		return "aws-cn"
	case strings.HasPrefix(region, "us-gov-"):
		return "aws-us-gov"
	}
	return "aws"
}

// InvokeSQLRelay invokes the relay function (SQLRelayARN) with payload and returns its
// response. The relay answers its own errors in the response; a function error, a throttle
// (its reserved concurrency is full) or an AWS error is an error here.
func (c *Client) InvokeSQLRelay(ctx context.Context, scope authz.SQLScope, functionARN string, payload []byte) ([]byte, error) {
	out, err := c.lambda.Invoke(ctx, &lambda.InvokeInput{
		FunctionName:   sdkaws.String(functionARN),
		InvocationType: lambdatypes.InvocationTypeRequestResponse,
		Payload:        payload,
	}, func(o *lambda.Options) {
		// A retry after a lost response could run the query again on another instance.
		o.RetryMaxAttempts = 1
	})
	var throttled *lambdatypes.TooManyRequestsException
	if errors.As(err, &throttled) {
		return nil, apierr.New(api.CodeRateLimited, "the SQL relay of %s runs as many queries as it allows; retry in a few seconds", scope.Service())
	}
	var notFound *lambdatypes.ResourceNotFoundException
	if errors.As(err, &notFound) {
		return nil, apierr.Upstream("source %s: Lambda function %s not found", c.source.Name, scope.Function())
	}
	if err != nil {
		return nil, c.apiError("Invoke", err)
	}
	if out.FunctionError != nil {
		return nil, apierr.Upstream("source %s: the SQL relay %s failed (%s)", c.source.Name, scope.Function(), sdkaws.ToString(out.FunctionError))
	}
	return out.Payload, nil
}

// FunctionConfig is a Lambda function's configuration without the values of its environment
// variables, which often hold credentials and which IAM cannot exclude from the response.
type FunctionConfig struct {
	Name             string
	Runtime          string
	Architectures    []string
	PackageType      string
	Handler          string
	MemoryMB         int
	TimeoutSeconds   int
	State            string
	StateReason      string
	LastUpdateStatus string
	LastModified     string
	CodeSize         int64
	Layers           []lambdatypes.Layer
	// EnvironmentNames are the names of the environment variables, sorted.
	EnvironmentNames []string
	// EnvironmentError is true when Lambda could not decrypt the variables; its message is
	// dropped, because it can echo key details.
	EnvironmentError bool
}

// Function reads the configuration of a bound function and drops every environment value
// before it leaves the connector.
func (c *Client) Function(ctx context.Context, scope authz.ResourceScope, name string) (FunctionConfig, error) {
	if !scope.HasLambda(name) {
		return FunctionConfig{}, c.outsideScope()
	}
	out, err := c.lambda.GetFunctionConfiguration(ctx, &lambda.GetFunctionConfigurationInput{FunctionName: sdkaws.String(name)})
	var notFound *lambdatypes.ResourceNotFoundException
	if errors.As(err, &notFound) {
		return FunctionConfig{}, apierr.Upstream("source %s: Lambda function %s not found", c.source.Name, name)
	}
	if err != nil {
		return FunctionConfig{}, c.apiError("GetFunctionConfiguration", err)
	}
	if sdkaws.ToString(out.FunctionName) != name {
		return FunctionConfig{}, c.outsideScope()
	}
	config := FunctionConfig{
		Name:             name,
		Runtime:          string(out.Runtime),
		PackageType:      string(out.PackageType),
		Handler:          sdkaws.ToString(out.Handler),
		MemoryMB:         int(sdkaws.ToInt32(out.MemorySize)),
		TimeoutSeconds:   int(sdkaws.ToInt32(out.Timeout)),
		State:            string(out.State),
		StateReason:      sdkaws.ToString(out.StateReason),
		LastUpdateStatus: string(out.LastUpdateStatus),
		LastModified:     sdkaws.ToString(out.LastModified),
		CodeSize:         out.CodeSize,
		Layers:           out.Layers,
		EnvironmentNames: []string{},
	}
	for _, arch := range out.Architectures {
		config.Architectures = append(config.Architectures, string(arch))
	}
	if env := out.Environment; env != nil {
		for key := range env.Variables {
			config.EnvironmentNames = append(config.EnvironmentNames, key)
		}
		slices.Sort(config.EnvironmentNames)
		config.EnvironmentError = env.Error != nil
	}
	return config, nil
}
