// Command sonda-sql-relay is the Lambda function that runs Sonda's read-only SQL next to a
// database, in its VPC. Sonda invokes it with a request it signed; the function verifies the
// signature against Sonda's JWKS, reads the read-only role's password from Secrets Manager and
// runs the query in a read-only transaction. Configure it with SONDA_SQL_RELAY_CONFIG (JSON,
// see internal/sqlrelay.Config). Build: GOOS=linux GOARCH=arm64 go build -tags lambda.norpc
// -o bootstrap ./cmd/sonda-sql-relay, for the provided.al2023 runtime.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/aws/aws-lambda-go/lambda"
	"github.com/aws/aws-lambda-go/lambdacontext"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"

	"github.com/contember/sonda/internal/sqlrelay"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(log); err != nil {
		log.Error("start", "error", err.Error())
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	cfg, err := sqlrelay.ParseConfig([]byte(os.Getenv("SONDA_SQL_RELAY_CONFIG")))
	if err != nil {
		return err
	}
	awsCfg, err := awsconfig.LoadDefaultConfig(context.Background())
	if err != nil {
		return err
	}
	verifier := sqlrelay.NewVerifier(cfg.Issuer, &http.Client{Timeout: 5 * time.Second})
	relay := sqlrelay.New(cfg, verifier, sqlrelay.NewSecretsManager(secretsmanager.NewFromConfig(awsCfg)), log)
	lambda.Start(func(ctx context.Context, req sqlrelay.Request) (sqlrelay.Response, error) {
		// The request token's audience must name this function in this account and region.
		invoked, ok := lambdacontext.FromContext(ctx)
		if !ok {
			return sqlrelay.Response{}, errors.New("no Lambda context")
		}
		function, err := sqlrelay.FunctionARN(invoked.InvokedFunctionArn)
		if err != nil {
			return sqlrelay.Response{}, err
		}
		return relay.Handle(ctx, function, req)
	})
	return nil
}
