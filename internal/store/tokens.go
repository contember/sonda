package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/contember/sonda/internal/token"
)

// maxTokens bounds the tokens of one identity.
const maxTokens = 20

// liveTokens joins the tokens to the links that keep them working.
const liveTokens = `identity_tokens t JOIN identity_people p
	ON p.identity = t.identity AND p.issuer = t.issuer AND p.subject = t.subject`

var (
	ErrTokenExists   = errors.New("token already exists")
	ErrTooManyTokens = errors.New("the identity has too many tokens")
)

// Token is one a person approved for the command line tool on one computer.
type Token struct {
	token.Request
	CreatedAt time.Time
}

// Tokens returns the identity's approved tokens that work, oldest first, without its own token.
func (s *Store) Tokens(ctx context.Context, identity string) ([]Token, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT t.token_sha256, t.name, t.created_at FROM `+liveTokens+` WHERE t.identity = $1 ORDER BY t.created_at, t.name`, identity)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var tokens []Token
	for rows.Next() {
		var t Token
		var hash []byte
		var createdAt int64
		if err := rows.Scan(&hash, &t.Name, &createdAt); err != nil {
			return nil, err
		}
		if len(hash) != len(t.Hash) {
			return nil, errors.New("stored token hash has a wrong length")
		}
		t.Hash, t.CreatedAt = token.Hash(hash), time.UnixMilli(createdAt)
		tokens = append(tokens, t)
	}
	return tokens, rows.Err()
}

// AddToken stores a token the person approved for their identity; replace ends the identity's
// tokens of the same name. It returns ErrPersonNotFound when the person was unlinked meanwhile.
func (s *Store) AddToken(ctx context.Context, person Person, t Token, replace bool) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		// Locks the link, so unlinking waits and then ends this token too, and so that two
		// approvals cannot both pass the count.
		result, err := tx.ExecContext(ctx, `UPDATE identity_people SET created_at = created_at WHERE identity = $1 AND issuer = $2 AND subject = $3`,
			person.Identity, person.Issuer, person.Subject)
		if err != nil {
			return err
		}
		if n, err := result.RowsAffected(); err != nil {
			return err
		} else if n == 0 {
			return ErrPersonNotFound
		}
		if err := deleteStaleTokens(ctx, tx, person); err != nil {
			return err
		}
		var taken int
		if err := tx.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM identities WHERE token_sha256 = $1)
			+ (SELECT COUNT(*) FROM identity_tokens WHERE token_sha256 = $1)`, t.Hash[:]).Scan(&taken); err != nil {
			return err
		}
		if taken > 0 {
			return ErrTokenExists
		}
		if replace {
			if _, err := tx.ExecContext(ctx, `DELETE FROM identity_tokens WHERE identity = $1 AND name = $2`, person.Identity, t.Name); err != nil {
				return err
			}
		}
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM identity_tokens WHERE identity = $1`, person.Identity).Scan(&count); err != nil {
			return err
		}
		if count >= maxTokens {
			return ErrTooManyTokens
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO identity_tokens (token_sha256, identity, issuer, subject, name, created_at) VALUES ($1, $2, $3, $4, $5, $6)`,
			t.Hash[:], person.Identity, person.Issuer, person.Subject, t.Name, t.CreatedAt.UnixMilli())
		if s.isUniqueViolation(err) {
			return ErrTokenExists
		}
		return err
	})
}

// EndToken deletes one approved token of the identity and returns its name; a missing one is not
// an error.
func (s *Store) EndToken(ctx context.Context, identity string, hash token.Hash) (name string, err error) {
	err = s.db.QueryRowContext(ctx, `DELETE FROM identity_tokens WHERE identity = $1 AND token_sha256 = $2 RETURNING name`, identity, hash[:]).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return name, err
}

// deleteStaleTokens deletes the tokens that somebody else than the linked person p approved.
func deleteStaleTokens(ctx context.Context, tx *sql.Tx, p Person) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM identity_tokens WHERE identity = $1 AND NOT (issuer = $2 AND subject = $3)`, p.Identity, p.Issuer, p.Subject)
	return err
}
