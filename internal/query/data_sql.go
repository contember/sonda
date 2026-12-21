package query

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/shape"
	"github.com/contember/sonda/internal/sqlguard"
	"github.com/contember/sonda/internal/sqlrelay"
)

// defaultSQLRows is the row limit of an SQL query that names none.
const defaultSQLRows = 200

var sqlUntrusted = []string{"data.rows", "data.columns[].name"}

// QuerySQL runs one read-only SQL statement on the database of the service's SQL data binding,
// through its relay. The relay runs only what Sonda signed: this request, for this identity.
func (s *Service) QuerySQL(ctx context.Context, identity *authz.Identity, service string, req api.DataSQLRequest) (api.Response[api.DataSQLResult], error) {
	var none api.Response[api.DataSQLResult]
	data, err := s.authz.DataScope(identity, service, req.Environment)
	if err != nil {
		return none, err
	}
	scope, ok := data.SQL()
	if !ok {
		return none, apierr.InvalidRequest("the data of %s is in dialect %s; use data query", service, data.Dialect())
	}
	maxRows := min(identity.Limits.DataMaxRows, sqlrelay.MaxRows)
	limit := req.Limit
	if limit == 0 {
		limit = min(defaultSQLRows, maxRows)
	}
	if limit < 1 || limit > maxRows {
		return none, apierr.New(api.CodeLimitExceeded, "limit is 1 to %d", maxRows)
	}
	if len(req.SQL) > identity.Limits.DataMaxQueryBytes {
		return none, apierr.New(api.CodeLimitExceeded, "the query is over data_max_query_bytes (%d bytes)", identity.Limits.DataMaxQueryBytes)
	}
	query, err := sqlguard.Check(req.SQL)
	var refusal *sqlguard.Refusal
	if errors.As(err, &refusal) {
		return none, apierr.InvalidQuery("%s", refusal.Reason)
	}
	if err != nil {
		return none, err
	}
	issuer := s.connectors.Issuer
	client, ok := s.connectors.AWS[scope.Source().Name]
	if issuer == nil || !ok {
		return none, apierr.New(api.CodeInternal, "the SQL binding of %s has no identity issuer or aws client", service)
	}
	relayReq := sqlrelay.Request{
		Database: scope.Database(),
		SQL:      query.Text,
		Limit:    limit,
		MaxBytes: min(identity.Limits.MaxResponseBytes, sqlrelay.MaxBytes),
	}
	claims := sqlrelay.NewClaims(issuer.URL(), scope.Function(), requestID(), identity.Name, scope.Service(), scope.Environment(), relayReq, s.now())
	if relayReq.Token, err = issuer.Sign(claims); err != nil {
		return none, fmt.Errorf("sign the SQL request: %w", err)
	}
	payload, err := json.Marshal(relayReq)
	if err != nil {
		return none, err
	}
	recordQuery(ctx, scope.Target, fmt.Sprintf("sql %s/%s id=%s limit=%d %s", scope.Function(), scope.Database(), claims.ID, limit, query.Text))
	out, err := client.InvokeSQLRelay(ctx, scope, payload)
	if err != nil {
		return none, err
	}
	var resp sqlrelay.Response
	if err := json.Unmarshal(out, &resp); err != nil {
		return none, apierr.Upstream("the SQL relay %s returned no valid response", scope.Function())
	}
	if resp.Error != nil {
		return none, relayError(scope, resp.Error)
	}
	rows := resp.Rows
	if rows == nil {
		rows = []json.RawMessage{}
	}
	encoded, err := json.Marshal(rows)
	if err != nil {
		return none, apierr.Upstream("the SQL relay %s returned invalid rows", scope.Function())
	}
	redacted, err := shape.RedactJSON(s.redactor, encoded)
	if err != nil {
		return none, apierr.Upstream("the SQL relay %s returned invalid rows: %v", scope.Function(), err)
	}
	result := api.DataSQLResult{SQL: query.Text, Columns: make([]api.DataSQLColumn, len(resp.Columns)), Truncated: resp.Truncated, ExecutionMs: resp.ExecutionMs}
	for i, c := range resp.Columns {
		result.Columns[i] = api.DataSQLColumn(c)
	}
	if err := json.Unmarshal(redacted, &result.Rows); err != nil {
		return none, apierr.Upstream("the SQL relay %s returned invalid rows", scope.Function())
	}
	meta := api.Meta{
		Service:     scope.Service(),
		Environment: scope.Environment(),
		Sources:     []api.SourceRef{{Kind: "sql-relay"}},
		Truncated:   resp.Truncated,
		Untrusted:   sqlUntrusted,
	}
	return api.Response[api.DataSQLResult]{Data: result, Meta: meta}, nil
}

// relayError maps the relay's error to the agent's: its query or limits are the agent's to
// fix; a refused token, a role that is not read-only or a database failure are the operator's.
func relayError(scope authz.SQLScope, e *sqlrelay.Error) error {
	switch e.Code {
	case sqlrelay.ErrInvalidQuery:
		return apierr.InvalidQuery("%s", e.Message)
	case sqlrelay.ErrLimitExceeded:
		return apierr.New(api.CodeLimitExceeded, "%s (max_response_bytes)", e.Message)
	case sqlrelay.ErrTimeout:
		return apierr.New(api.CodeTimeout, "the statement timeout of %s stopped the query: %s", scope.Database(), e.Message)
	}
	return apierr.Upstream("the SQL relay %s refused or failed (%s): %s", scope.Function(), e.Code, e.Message)
}

// requestID names one SQL request in Sonda's audit and the relay's log.
func requestID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
