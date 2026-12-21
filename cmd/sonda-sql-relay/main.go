// Command sonda-sql-relay is the Lambda function that runs Sonda's read-only SQL next to a
// database, in its VPC. Sonda invokes it with a request it signed; the function verifies the
// signature against Sonda's JWKS, reads the read-only role's password from Secrets Manager and
// runs the query in a read-only transaction. Configure it with SONDA_SQL_RELAY_CONFIG (JSON,
// see internal/sqlrelay.Config). Build: GOOS=linux GOARCH=arm64 go build -tags lambda.norpc
// -o bootstrap ./cmd/sonda-sql-relay, for the provided.al2023 runtime.
package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/aws/aws-lambda-go/lambda"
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
	// Set by Lambda; the request token's audience must name this function.
	function := os.Getenv("AWS_LAMBDA_FUNCTION_NAME")
	awsCfg, err := awsconfig.LoadDefaultConfig(context.Background())
	if err != nil {
		return err
	}
	verifier := sqlrelay.NewVerifier(cfg.Issuer, function, &http.Client{Timeout: 5 * time.Second})
	relay := sqlrelay.New(cfg, verifier, sqlrelay.NewSecretsManager(secretsmanager.NewFromConfig(awsCfg)), log)
	lambda.Start(relay.Handle)
	return nil
}
