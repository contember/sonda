package store

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"time"
)

var (
	ErrPersonNotFound = errors.New("person not found")
	// ErrSubjectTaken refuses to link a subject that is already linked to another identity.
	ErrSubjectTaken = errors.New("subject is linked to another identity")
	// ErrIdentityNotFound refuses to link a person to an identity that does not exist.
	ErrIdentityNotFound = errors.New("identity not found")
)

// Person links a person at an OAuth issuer to the identity whose grants they get. Admin lets
// them manage Sonda when the issuer's token names no roles; a token's roles claim decides
// instead (see AdminSessionKind).
type Person struct {
	Identity  string
	Issuer    string
	Subject   string
	Admin     bool
	CreatedAt time.Time
}

const personColumns = `identity, issuer, subject, admin, created_at`

func (s *Store) PersonBySubject(ctx context.Context, issuer, subject string) (Person, error) {
	return s.getPerson(ctx, `SELECT `+personColumns+` FROM identity_people WHERE issuer = $1 AND subject = $2`, issuer, subject)
}

func (s *Store) PersonByIdentity(ctx context.Context, identity string) (Person, error) {
	return s.getPerson(ctx, `SELECT `+personColumns+` FROM identity_people WHERE identity = $1`, identity)
}

func (s *Store) getPerson(ctx context.Context, query string, args ...any) (Person, error) {
	p, err := scanPerson(s.db.QueryRowContext(ctx, query, args...))
	if errors.Is(err, sql.ErrNoRows) {
		return Person{}, ErrPersonNotFound
	}
	return p, err
}

// People returns every link, sorted by identity.
func (s *Store) People(ctx context.Context) ([]Person, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+personColumns+` FROM identity_people ORDER BY identity`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var people []Person
	for rows.Next() {
		p, err := scanPerson(rows)
		if err != nil {
			return nil, err
		}
		people = append(people, p)
	}
	return people, rows.Err()
}

func scanPerson(row rowScanner) (Person, error) {
	var p Person
	var createdAt int64
	err := row.Scan(&p.Identity, &p.Issuer, &p.Subject, &p.Admin, &createdAt)
	p.CreatedAt = time.UnixMilli(createdAt)
	return p, err
}

// LinkPerson links the person to p.Identity, replacing the identity's previous link. The tokens
// a different person approved end with their link.
func (s *Store) LinkPerson(ctx context.Context, p Person) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		var exists int
		err := tx.QueryRowContext(ctx, `SELECT 1 FROM identities WHERE name = $1`, p.Identity).Scan(&exists)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrIdentityNotFound
		}
		if err != nil {
			return err
		}
		var issuer, subject string
		err = tx.QueryRowContext(ctx, `DELETE FROM identity_people WHERE identity = $1 RETURNING issuer, subject`, p.Identity).Scan(&issuer, &subject)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO identity_people (`+personColumns+`) VALUES ($1, $2, $3, $4, $5)`,
			p.Identity, p.Issuer, p.Subject, p.Admin, p.CreatedAt.UnixMilli())
		if s.isUniqueViolation(err) {
			return ErrSubjectTaken
		}
		if err != nil {
			return err
		}
		if issuer == p.Issuer && subject == p.Subject {
			return nil
		}
		// All of them: an older Sonda changes links without knowing this table, so it may hold
		// tokens p approved under an earlier link.
		_, err = tx.ExecContext(ctx, `DELETE FROM identity_tokens WHERE identity = $1`, p.Identity)
		return err
	})
}

// UnlinkPerson removes the identity's link and the tokens the person approved; a missing link is
// not an error. The person's sessions end with it, because every request looks the link up again.
func (s *Store) UnlinkPerson(ctx context.Context, identity string) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		// The link first: AddToken locks it, so no token appears after the tokens are deleted.
		if _, err := tx.ExecContext(ctx, `DELETE FROM identity_people WHERE identity = $1`, identity); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM identity_tokens WHERE identity = $1`, identity)
		return err
	})
}

// AdminSessionKind tells a break-glass session from a person's, and for a person, what decides
// their role. A kind an older Sonda does not know ends the session there, and this Sonda ends
// the sessions of kind "person" that an older one wrote without reading the token's roles.
type AdminSessionKind string

const (
	// SessionPersonLink: the token named no roles; the link's Admin flag decides.
	SessionPersonLink AdminSessionKind = "person-link"
	// SessionPersonAdmin: the token's roles made the person an administrator, linked or not.
	SessionPersonAdmin AdminSessionKind = "person-admin"
	// SessionPersonViewer: the token's roles made the person a viewer of their linked identity.
	SessionPersonViewer AdminSessionKind = "person-viewer"
	SessionBreakGlass   AdminSessionKind = "break-glass"
)

var ErrSessionNotFound = errors.New("admin session not found")

// AdminSession is a signed-in admin UI session. Issuer, Subject and Label are set for a
// person; Credential binds a break-glass session to the admin token it was opened with.
type AdminSession struct {
	Kind       AdminSessionKind
	Issuer     string
	Subject    string
	Label      string
	Credential []byte
	ExpiresAt  time.Time
	// Tokens is nil for break-glass and for a session written before Sonda kept tokens.
	Tokens *SessionTokens
}

// SessionTokens ties a person's session to the authorization server's grant.
type SessionTokens struct {
	// SealedRefreshToken is the refresh token encrypted by the caller, empty when the server
	// issued none.
	SealedRefreshToken []byte
	// ExpiresAt is when the access token that last named the person's role expires.
	ExpiresAt time.Time
}

// CreateAdminSession stores a session under the hash of its cookie value and drops expired ones.
func (s *Store) CreateAdminSession(ctx context.Context, idHash [32]byte, session AdminSession) error {
	now := s.now()
	if _, err := s.db.ExecContext(ctx, `DELETE FROM admin_sessions WHERE expires_at < $1`, now.Unix()); err != nil {
		return err
	}
	credential := session.Credential
	if credential == nil {
		credential = []byte{}
	}
	return s.inTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx,
			`INSERT INTO admin_sessions (id_sha256, kind, issuer, subject, label, credential, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
			idHash[:], string(session.Kind), session.Issuer, session.Subject, session.Label, credential, session.ExpiresAt.Unix())
		if err != nil || session.Tokens == nil {
			return err
		}
		return upsertSessionTokens(ctx, tx, idHash, *session.Tokens)
	})
}

// RefreshAdminSession stores a person's new tokens and the kind and label their new access token
// gave. It returns ErrSessionNotFound when the session ended meanwhile.
func (s *Store) RefreshAdminSession(ctx context.Context, idHash [32]byte, kind AdminSessionKind, label string, tokens SessionTokens) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `UPDATE admin_sessions SET kind = $1, label = $2 WHERE id_sha256 = $3 AND expires_at > $4`,
			string(kind), label, idHash[:], s.now().Unix())
		if err != nil {
			return err
		}
		if n, err := result.RowsAffected(); err != nil || n == 0 {
			return cmp.Or(err, ErrSessionNotFound)
		}
		return upsertSessionTokens(ctx, tx, idHash, tokens)
	})
}

func upsertSessionTokens(ctx context.Context, tx *sql.Tx, idHash [32]byte, tokens SessionTokens) error {
	sealed := tokens.SealedRefreshToken
	if sealed == nil {
		sealed = []byte{}
	}
	_, err := tx.ExecContext(ctx,
		`INSERT INTO admin_session_tokens (id_sha256, refresh_token, expires_at) VALUES ($1, $2, $3)
		ON CONFLICT (id_sha256) DO UPDATE SET refresh_token = excluded.refresh_token, expires_at = excluded.expires_at`,
		idHash[:], sealed, tokens.ExpiresAt.Unix())
	return err
}

// AdminSession returns ErrSessionNotFound for unknown and expired sessions alike.
func (s *Store) AdminSession(ctx context.Context, idHash [32]byte) (AdminSession, error) {
	var session AdminSession
	var kind string
	var expiresAt int64
	var sealed []byte
	var tokensExpireAt sql.NullInt64
	err := s.db.QueryRowContext(ctx,
		`SELECT s.kind, s.issuer, s.subject, s.label, s.credential, s.expires_at, t.refresh_token, t.expires_at
		FROM admin_sessions s LEFT JOIN admin_session_tokens t ON t.id_sha256 = s.id_sha256
		WHERE s.id_sha256 = $1 AND s.expires_at > $2`,
		idHash[:], s.now().Unix(),
	).Scan(&kind, &session.Issuer, &session.Subject, &session.Label, &session.Credential, &expiresAt, &sealed, &tokensExpireAt)
	if errors.Is(err, sql.ErrNoRows) {
		return AdminSession{}, ErrSessionNotFound
	}
	session.Kind = AdminSessionKind(kind)
	session.ExpiresAt = time.Unix(expiresAt, 0)
	if tokensExpireAt.Valid {
		session.Tokens = &SessionTokens{SealedRefreshToken: sealed, ExpiresAt: time.Unix(tokensExpireAt.Int64, 0)}
	}
	return session, err
}

func (s *Store) DeleteAdminSession(ctx context.Context, idHash [32]byte) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM admin_sessions WHERE id_sha256 = $1`, idHash[:])
	return err
}
