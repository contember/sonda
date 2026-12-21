package aws

import (
	"context"
	"testing"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	lambdatypes "github.com/aws/aws-sdk-go-v2/service/lambda/types"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/config"
	"github.com/contember/sonda/internal/identities"
)

func sqlScope(t *testing.T) (*config.Config, authz.SQLScope) {
	t.Helper()
	cfg, err := config.Parse([]byte(`
identity: { issuer: https://sonda.example.com }
sources:
  aws: { type: aws, region: eu-central-1 }
projects:
  shop:
    services:
      db:
        environments:
          production:
            data: { source: aws, sql_function: shop-sql-relay, database: shop }
`), func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	identity := &authz.Identity{Name: "agent", Grants: []identities.Grant{{Service: "db", Environment: "production", Capability: api.CapabilityData}}}
	data, err := authz.New(cfg, nil).DataScope(identity, "db", "production")
	if err != nil {
		t.Fatal(err)
	}
	scope, ok := data.SQL()
	if !ok {
		t.Fatal("not an SQL scope")
	}
	return cfg, scope
}

func TestSQLRelayARN(t *testing.T) {
	cfg, scope := sqlScope(t)
	got, err := resourceClient(cfg, &fakeResources{}).SQLRelayARN(context.Background(), scope)
	if want := "arn:aws:lambda:eu-central-1:" + account + ":function:shop-sql-relay"; err != nil || got != want {
		t.Errorf("SQLRelayARN = %q, %v, want %q", got, err, want)
	}
	for region, want := range map[string]string{"eu-central-1": "aws", "cn-north-1": "aws-cn", "us-gov-west-1": "aws-us-gov"} {
		if got := partition(region); got != want {
			t.Errorf("partition(%s) = %s, want %s", region, got, want)
		}
	}
}

func TestInvokeSQLRelay(t *testing.T) {
	cfg, scope := sqlScope(t)
	const arn = "arn:aws:lambda:eu-central-1:" + account + ":function:shop-sql-relay"
	fake := &fakeResources{invokeOut: &lambda.InvokeOutput{Payload: []byte(`{"rows":[]}`)}}
	out, err := resourceClient(cfg, fake).InvokeSQLRelay(context.Background(), scope, arn, []byte(`{"sql":"SELECT 1"}`))
	if err != nil || string(out) != `{"rows":[]}` {
		t.Fatalf("out = %s, err = %v", out, err)
	}
	// The function the token was signed for, not one of the same name elsewhere.
	if sdkaws.ToString(fake.invoked.FunctionName) != arn || fake.invoked.InvocationType != lambdatypes.InvocationTypeRequestResponse {
		t.Errorf("invoked %+v", fake.invoked)
	}
	if fake.invokeOptions.RetryMaxAttempts != 1 {
		t.Errorf("Invoke retries %d times; a retry could run the query twice", fake.invokeOptions.RetryMaxAttempts)
	}

	fake = &fakeResources{invokeErr: &lambdatypes.TooManyRequestsException{Message: sdkaws.String("Rate Exceeded.")}}
	_, err = resourceClient(cfg, fake).InvokeSQLRelay(context.Background(), scope, arn, nil)
	wantCode(t, "throttled", err, api.CodeRateLimited)

	fake = &fakeResources{invokeOut: &lambda.InvokeOutput{FunctionError: sdkaws.String("Unhandled"), Payload: []byte(`{"errorMessage":"boom"}`)}}
	_, err = resourceClient(cfg, fake).InvokeSQLRelay(context.Background(), scope, arn, nil)
	wantCode(t, "function error", err, api.CodeUpstreamError)
}
