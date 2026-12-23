// Package aws queries CloudWatch Logs Insights, CloudWatch Metrics, RDS Performance Insights,
// load balancer access logs in S3, the tasks of ECS services, ECR images with their scan
// findings, and the configuration of RDS, ElastiCache, ACM, Lambda, EKS, load balancer, Secrets
// Manager (metadata only), VPC, ECR repository, CloudWatch alarm, Auto Scaling, CloudWatch Logs
// log group (metadata only) and AWS Backup vault resources, and an account's GuardDuty findings,
// CloudTrail events, costs and budgets.
package aws

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	"github.com/aws/aws-sdk-go-v2/service/acm"
	"github.com/aws/aws-sdk-go-v2/service/autoscaling"
	"github.com/aws/aws-sdk-go-v2/service/backup"
	"github.com/aws/aws-sdk-go-v2/service/budgets"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	"github.com/aws/aws-sdk-go-v2/service/costexplorer"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ecr"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	"github.com/aws/aws-sdk-go-v2/service/eks"
	"github.com/aws/aws-sdk-go-v2/service/elasticache"
	elb "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	"github.com/aws/aws-sdk-go-v2/service/guardduty"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	"github.com/aws/aws-sdk-go-v2/service/pi"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	"github.com/aws/aws-sdk-go-v2/service/route53resolver"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"

	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/config"
)

// logsAPI is the part of the CloudWatch Logs client the connector uses.
type logsAPI interface {
	StartQuery(ctx context.Context, in *cloudwatchlogs.StartQueryInput, opts ...func(*cloudwatchlogs.Options)) (*cloudwatchlogs.StartQueryOutput, error)
	GetQueryResults(ctx context.Context, in *cloudwatchlogs.GetQueryResultsInput, opts ...func(*cloudwatchlogs.Options)) (*cloudwatchlogs.GetQueryResultsOutput, error)
	StopQuery(ctx context.Context, in *cloudwatchlogs.StopQueryInput, opts ...func(*cloudwatchlogs.Options)) (*cloudwatchlogs.StopQueryOutput, error)
	ListLogGroupsForQuery(ctx context.Context, in *cloudwatchlogs.ListLogGroupsForQueryInput, opts ...func(*cloudwatchlogs.Options)) (*cloudwatchlogs.ListLogGroupsForQueryOutput, error)
	GetLogGroupFields(ctx context.Context, in *cloudwatchlogs.GetLogGroupFieldsInput, opts ...func(*cloudwatchlogs.Options)) (*cloudwatchlogs.GetLogGroupFieldsOutput, error)
	DescribeLogGroups(ctx context.Context, in *cloudwatchlogs.DescribeLogGroupsInput, opts ...func(*cloudwatchlogs.Options)) (*cloudwatchlogs.DescribeLogGroupsOutput, error)
}

// identityAPI resolves the account of Sonda's credentials.
type identityAPI interface {
	GetCallerIdentity(ctx context.Context, in *sts.GetCallerIdentityInput, opts ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error)
}

// metricsAPI is the part of the CloudWatch client the connector uses.
type metricsAPI interface {
	GetMetricData(ctx context.Context, in *cloudwatch.GetMetricDataInput, opts ...func(*cloudwatch.Options)) (*cloudwatch.GetMetricDataOutput, error)
	ListMetrics(ctx context.Context, in *cloudwatch.ListMetricsInput, opts ...func(*cloudwatch.Options)) (*cloudwatch.ListMetricsOutput, error)
}

type Client struct {
	source       *config.Source
	logs         logsAPI
	metrics      metricsAPI
	identity     identityAPI
	ecs          ecsAPI
	ecr          ecrAPI
	rds          rdsAPI
	cache        elastiCacheAPI
	acm          acmAPI
	lambda       lambdaAPI
	eks          eksAPI
	s3           s3API
	pi           piAPI
	elb          elbAPI
	secrets      secretsAPI
	ec2          ec2API
	resolver     resolverAPI
	repositories repositoryAPI
	alarms       alarmAPI
	autoscaling  autoScalingAPI
	backup       backupAPI
	guardDuty    guardDutyAPI
	cloudTrail   cloudTrailAPI
	costExplorer costExplorerAPI
	budgets      budgetsAPI
	organization organizationsAPI
	// costCache keeps Cost Explorer results and counts the billed requests.
	costCache *costCache
	// scans keeps the scan summaries of listed images.
	scans *scanCache
	// accountMu guards accountID, the account of Sonda's credentials once resolved.
	accountMu sync.Mutex
	accountID string
	// firstPoll and maxPoll bound the backoff between GetQueryResults calls.
	firstPoll time.Duration
	maxPoll   time.Duration
}

// New uses cfg from awsauth.Config, whose credentials are resolved on the first request.
func New(src *config.Source, cfg sdkaws.Config) *Client {
	metrics, registry := cloudwatch.NewFromConfig(cfg), ecr.NewFromConfig(cfg)
	c := newClient(src, cloudwatchlogs.NewFromConfig(cfg), metrics, sts.NewFromConfig(cfg))
	c.ecs = ecs.NewFromConfig(cfg)
	c.ecr, c.repositories = registry, registry
	c.rds = rds.NewFromConfig(cfg)
	c.cache = elasticache.NewFromConfig(cfg)
	c.acm = acm.NewFromConfig(cfg)
	c.lambda = lambda.NewFromConfig(cfg)
	c.eks = eks.NewFromConfig(cfg)
	c.s3 = s3.NewFromConfig(cfg)
	c.pi = pi.NewFromConfig(cfg)
	c.elb = elb.NewFromConfig(cfg)
	c.secrets = secretsmanager.NewFromConfig(cfg)
	c.ec2 = ec2.NewFromConfig(cfg)
	c.resolver = route53resolver.NewFromConfig(cfg)
	c.alarms = metrics
	c.autoscaling = autoscaling.NewFromConfig(cfg)
	c.backup = backup.NewFromConfig(cfg)
	c.guardDuty = guardduty.NewFromConfig(cfg)
	c.cloudTrail = cloudtrail.NewFromConfig(cfg)
	c.costExplorer = costexplorer.NewFromConfig(cfg, func(o *costexplorer.Options) { o.Region = billingRegion })
	c.budgets = budgets.NewFromConfig(cfg, func(o *budgets.Options) { o.Region = billingRegion })
	c.organization = organizations.NewFromConfig(cfg, func(o *organizations.Options) { o.Region = billingRegion })
	return c
}

func newClient(src *config.Source, logs logsAPI, metrics metricsAPI, identity identityAPI) *Client {
	return &Client{
		source:    src,
		logs:      logs,
		metrics:   metrics,
		identity:  identity,
		scans:     newScanCache(time.Now),
		costCache: newCostCache(time.Now),
		firstPoll: 250 * time.Millisecond,
		maxPoll:   2 * time.Second,
	}
}

var authErrorCodes = map[string]bool{
	"AccessDenied":                true,
	"AccessDeniedException":       true,
	"UnauthorizedOperation":       true,
	"NotAuthorized":               true,
	"UnrecognizedClientException": true,
	"InvalidClientTokenId":        true,
	"ExpiredToken":                true,
	"ExpiredTokenException":       true,
	"InvalidSignatureException":   true,
	"SignatureDoesNotMatch":       true,
	"IncompleteSignature":         true,
	"MissingAuthenticationToken":  true,
}

// apiError converts an SDK error into an error safe to show. Messages of auth failures name
// principals, and messages of credential providers can echo credentials, so neither is shown;
// the latter stay plain errors, which the HTTP layer logs and reports as internal.
func (c *Client) apiError(operation string, err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	var apiErr smithy.APIError
	if !errors.As(err, &apiErr) {
		var netErr net.Error
		if errors.As(err, &netErr) {
			return apierr.Upstream("source %s is unreachable: %v", c.source.Name, netErr)
		}
		return fmt.Errorf("source %s: %s: %w", c.source.Name, operation, err)
	}
	code := apiErr.ErrorCode()
	_, throttled := retry.DefaultThrottleErrorCodes[code]
	switch {
	case code == "MalformedQueryException":
		return apierr.InvalidQuery("invalid Logs Insights query: %s", apiErr.ErrorMessage())
	case authErrorCodes[code]:
		return apierr.Upstream("source %s: AWS denied %s (%s); check the permissions of Sonda's AWS credentials", c.source.Name, operation, code)
	case throttled || code == "LimitExceededException":
		return apierr.Upstream("source %s: AWS throttled %s (%s); retry later", c.source.Name, operation, code)
	}
	return apierr.Upstream("source %s: %s failed: %s: %s", c.source.Name, operation, code, apiErr.ErrorMessage())
}

// isCode reports whether err is an AWS API error with the code, for services such as EC2 that
// model no exception types.
func isCode(err error, code string) bool {
	var apiErr smithy.APIError
	return errors.As(err, &apiErr) && apiErr.ErrorCode() == code
}
