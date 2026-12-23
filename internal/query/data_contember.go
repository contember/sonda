package query

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/config"
	"github.com/contember/sonda/internal/connector/contember"
	"github.com/contember/sonda/internal/gqlguard"
	"github.com/contember/sonda/internal/policy"
)

// schemaLoadTimeout bounds one introspection, also at startup.
const schemaLoadTimeout = 15 * time.Second

type contemberData struct {
	scope   authz.ContemberScope
	client  *contember.Client
	schemas *schemaCache
	limits  config.Limits
}

func newContemberData(scope authz.ContemberScope, client *contember.Client, schemas *schemaCache, limits config.Limits) dataBackend {
	return &contemberData{scope: scope, client: client, schemas: schemas, limits: limits}
}

func (b *contemberData) dialect() api.Dialect { return api.DialectContemberGraphQL }

func (b *contemberData) schema(ctx context.Context) (*gqlguard.Schema, gqlguard.Rules, error) {
	key := b.scope.Source().Name + "/" + b.scope.Project() + "/" + b.scope.Stage()
	schema, err := b.schemas.get(key, func() (*gqlguard.Schema, error) {
		// Concurrent requests share this load, so it must not end when the first caller's
		// request does.
		loadCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), schemaLoadTimeout)
		defer cancel()
		return LoadContemberSchema(loadCtx, b.client, b.scope)
	})
	if err == nil {
		// Schemas are shared by bindings on the same project stage; the binding's own entries
		// are checked on every request, also when the engine was down at startup.
		if errs := bindingErrors(schema, b.scope); len(errs) > 0 {
			err = &ClosedBindingError{err: apierr.Upstream("data binding %s/%s is misconfigured and serves nothing: %s", b.scope.Service(), b.scope.Environment(), strings.Join(errs, "; "))}
		}
	}
	return schema, policy.DataRules(b.scope, b.limits), err
}

func (b *contemberData) query(ctx context.Context, text string, variables json.RawMessage) (dataQuery, error) {
	schema, _, err := b.schema(ctx)
	if err != nil {
		return dataQuery{}, err
	}
	q, err := policy.ScopeContemberGraphQL(b.scope, schema, text, variables, b.limits)
	if err != nil {
		return dataQuery{}, err
	}
	recordQuery(ctx, b.scope.Target, q.String())
	// The response must fit max_response_bytes after redaction and wrapping; twice that is
	// read, so redaction can still shorten it, and nothing larger is read or redacted.
	data, err := b.client.Query(ctx, q, 2*b.limits.MaxResponseBytes, b.limits.MaxResponseBytes)
	if err != nil {
		return dataQuery{}, err
	}
	return dataQuery{
		query: q.String(),
		rows:  q.Rows(),
		data:  data,
		// The query is already in data.query; it is not repeated here.
		source: api.SourceRef{Kind: string(config.SourceContember)},
	}, nil
}

// LoadContemberSchema introspects the project stage and refuses an API key whose role can
// write in the bound project stage. Sonda never calls another project or stage, but a key
// with other memberships could still write there, so operators give the key one read-only
// membership.
func LoadContemberSchema(ctx context.Context, client *contember.Client, scope authz.ContemberScope) (*gqlguard.Schema, error) {
	data, err := client.Introspect(ctx, scope)
	if err != nil {
		return nil, err
	}
	schema, err := gqlguard.LoadIntrospection(data)
	if err != nil {
		return nil, apierr.Upstream("source %s: %v", scope.Source().Name, err)
	}
	if write := schema.WriteFields(); len(write) > 0 {
		shown := write[:min(len(write), 3)]
		return nil, &ClosedBindingError{writeAccess: true, err: apierr.Upstream("source %s is disabled: its API key can write (%s); give it a read-only role", scope.Source().Name, strings.Join(shown, ", "))}
	}
	relations, err := client.Relations(ctx, scope)
	if err != nil {
		return nil, err
	}
	if err := schema.AddRelations(relations); err != nil {
		return nil, apierr.Upstream("source %s: %v", scope.Source().Name, err)
	}
	return schema, nil
}

// ClosedBindingError marks a data binding that serves nothing until an operator acts: its key
// can write, or it names entities or fields the live schema does not have. A schema can change
// at any time, so the server logs it for every refused request, not only at startup.
type ClosedBindingError struct {
	err         *apierr.Error
	writeAccess bool
}

func (e *ClosedBindingError) Error() string { return e.err.Error() }
func (e *ClosedBindingError) Unwrap() error { return e.err }
