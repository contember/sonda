package sqlrelay

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
)

type secretsAPI interface {
	GetSecretValue(ctx context.Context, in *secretsmanager.GetSecretValueInput, opts ...func(*secretsmanager.Options)) (*secretsmanager.GetSecretValueOutput, error)
}

// SecretsManager reads each role's password from its secret on every request, so a rotated
// password applies at once. Its errors never quote the secret.
type SecretsManager struct {
	client secretsAPI
}

func NewSecretsManager(client *secretsmanager.Client) *SecretsManager {
	return &SecretsManager{client: client}
}

func (s *SecretsManager) Password(ctx context.Context, db Database) (string, error) {
	out, err := s.client.GetSecretValue(ctx, &secretsmanager.GetSecretValueInput{SecretId: aws.String(db.SecretARN)})
	if err != nil {
		return "", fmt.Errorf("read secret %s: %w", db.SecretARN, err)
	}
	var fields map[string]any
	if out.SecretString == nil || json.Unmarshal([]byte(*out.SecretString), &fields) != nil {
		return "", fmt.Errorf("secret %s is not a JSON object", db.SecretARN)
	}
	password, ok := fields[db.SecretKey].(string)
	if !ok || password == "" {
		return "", fmt.Errorf("secret %s has no string %s", db.SecretARN, db.SecretKey)
	}
	return password, nil
}
