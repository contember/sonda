// Package sqlrelay is the read-only SQL relay that runs next to a database (as the Lambda
// function cmd/sonda-sql-relay) and the request format Sonda invokes it with. The relay
// verifies that Sonda signed the request, checks the query again, verifies the database role
// cannot write and runs the query in a read-only transaction that is always rolled back.
package sqlrelay

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
)

const (
	// AudiencePrefix plus the function's unqualified ARN is the aud of a request token, so a
	// token works for one function only and never at AWS STS.
	AudiencePrefix = "sonda-sql-relay:"
	// MaxRows caps the rows of one query whatever Sonda asks for.
	MaxRows = 500
	// MaxBytes caps the encoded rows of one response, below Lambda's 6 MB response limit.
	MaxBytes = 4 << 20
)

// Request is the payload Sonda invokes the relay with.
type Request struct {
	Database string `json:"database"`
	SQL      string `json:"sql"`
	Limit    int    `json:"limit"`
	MaxBytes int    `json:"maxBytes"`
	// Token is a JWT Sonda signed for this request (Claims).
	Token string `json:"token"`
}

// Digest is the SHA-256 of the request without its token, base64url-encoded: the request
// claim of the token, so a token runs only the request it was signed for.
func (r Request) Digest() string {
	body, err := json.Marshal(struct {
		Database string `json:"database"`
		SQL      string `json:"sql"`
		Limit    int    `json:"limit"`
		MaxBytes int    `json:"maxBytes"`
	}{r.Database, r.SQL, r.Limit, r.MaxBytes})
	if err != nil {
		// Strings and integers always marshal.
		panic(err)
	}
	sum := sha256.Sum256(body)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// Response is the relay's answer. Error is set when nothing or only part ran; then the other
// fields are empty.
type Response struct {
	Columns []Column `json:"columns,omitempty"`
	// Rows holds one JSON array per row, cells in column order.
	Rows      []json.RawMessage `json:"rows,omitempty"`
	Truncated bool              `json:"truncated,omitempty"`
	// ExecutionMs is the time of the query alone, without connecting or the role check.
	ExecutionMs float64 `json:"executionMs"`
	Error       *Error  `json:"error,omitempty"`
}

type Column struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

type ErrorCode string

const (
	// ErrUnauthorized: the token is missing, invalid, expired or not for this request.
	ErrUnauthorized ErrorCode = "unauthorized"
	// ErrForbidden: the database is not served, or its role is not read-only.
	ErrForbidden ErrorCode = "forbidden"
	// ErrInvalidQuery: the guard refused the query, or the database rejected it.
	ErrInvalidQuery ErrorCode = "invalid_query"
	// ErrLimitExceeded: the result is over the byte cap.
	ErrLimitExceeded ErrorCode = "limit_exceeded"
	// ErrTimeout: the statement or lock timeout cancelled the query.
	ErrTimeout ErrorCode = "timeout"
	// ErrDatabase: connecting, the password or the database failed.
	ErrDatabase ErrorCode = "database_error"
)

type Error struct {
	Code    ErrorCode `json:"code"`
	Message string    `json:"message"`
	// SQLState is the database's error code, when the database refused or failed the query.
	SQLState string `json:"sqlstate,omitempty"`
}

func fail(code ErrorCode, message string) Response {
	return Response{Error: &Error{Code: code, Message: message}}
}
