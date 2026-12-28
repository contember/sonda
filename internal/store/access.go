package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/identities"
)

var (
	ErrRequestNotFound = errors.New("access request not found")
	// ErrRequestPending refuses a second open request for the same project environment.
	ErrRequestPending = errors.New("an access request for this project environment is already waiting")
	ErrTooManyPending = errors.New("too many access requests are waiting")
	// ErrRequestDecided refuses to decide a request twice.
	ErrRequestDecided = errors.New("the access request is already decided")
)

type AccessRequest struct {
	ID           int64
	Identity     string
	Project      string
	Environment  string
	Capabilities []api.Capability
	// DurationDays is 0 for permanent access.
	DurationDays int
	// Reason is free text of the requester, possibly written by an agent: untrusted.
	Reason string
	// ViaToken is set when the request came through the API with the identity's token, which
	// agents share, and not from the person's own sign-in.
	ViaToken  bool
	CreatedAt time.Time
	Status    api.AccessRequestStatus
	// The fields below are set once the request is decided.
	DecidedAt           time.Time
	DecidedBy           string
	GrantedCapabilities []api.Capability
	GrantedDurationDays int
	Refusal             string
}

const accessRequestColumns = `id, identity, project, environment, capabilities, duration_days, reason, via_token,
	created_at, status, decided_at, decided_by, granted_capabilities, granted_duration_days, refusal`

// CreateAccessRequest stores a pending request and returns its ID. An identity has at most one
// pending request for a project environment and maxPending in total.
func (s *Store) CreateAccessRequest(ctx context.Context, request AccessRequest, maxPending int) (int64, error) {
	var id int64
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		// Locks the identity, so concurrent requests cannot both take its last place.
		result, err := tx.ExecContext(ctx, `UPDATE identities SET created_at = created_at WHERE name = $1`, request.Identity)
		if err := requireOneRow(result, err); err != nil {
			return err
		}
		var pending int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM access_requests WHERE identity = $1 AND status = $2`,
			request.Identity, string(api.AccessPending)).Scan(&pending); err != nil {
			return err
		}
		if pending >= maxPending {
			return ErrTooManyPending
		}
		err = tx.QueryRowContext(ctx,
			`INSERT INTO access_requests (identity, project, environment, capabilities, duration_days, reason, via_token,
				created_at, status, decided_by, granted_capabilities, granted_duration_days, refusal)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, '', '', 0, '') RETURNING id`,
			request.Identity, request.Project, request.Environment, joinCapabilities(request.Capabilities), request.DurationDays,
			request.Reason, request.ViaToken, request.CreatedAt.UnixMilli(), string(api.AccessPending)).Scan(&id)
		if s.isUniqueViolation(err) {
			return ErrRequestPending
		}
		return err
	})
	return id, err
}

func (s *Store) AccessRequest(ctx context.Context, id int64) (AccessRequest, error) {
	list, err := s.accessRequests(ctx, `WHERE id = $1`, id)
	if err != nil {
		return AccessRequest{}, err
	}
	if len(list) == 0 {
		return AccessRequest{}, ErrRequestNotFound
	}
	return list[0], nil
}

// PendingAccessRequests returns the requests that wait for a decision, oldest first.
func (s *Store) PendingAccessRequests(ctx context.Context) ([]AccessRequest, error) {
	return s.accessRequests(ctx, `WHERE status = $1 ORDER BY id`, string(api.AccessPending))
}

// DecidedAccessRequests returns the last decided requests, newest decision first.
func (s *Store) DecidedAccessRequests(ctx context.Context, limit int) ([]AccessRequest, error) {
	return s.accessRequests(ctx, `WHERE status <> $1 ORDER BY decided_at DESC, id DESC LIMIT $2`, string(api.AccessPending), limit)
}

// AccessRequestsOf returns the requests of an identity: the pending ones, then the last decided,
// newest first.
func (s *Store) AccessRequestsOf(ctx context.Context, identity string, limit int) ([]AccessRequest, error) {
	return s.accessRequests(ctx, `WHERE identity = $1 ORDER BY CASE WHEN status = $2 THEN 0 ELSE 1 END, id DESC LIMIT $3`,
		identity, string(api.AccessPending), limit)
}

func (s *Store) accessRequests(ctx context.Context, where string, args ...any) ([]AccessRequest, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+accessRequestColumns+` FROM access_requests `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []AccessRequest
	for rows.Next() {
		request, err := scanAccessRequest(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, request)
	}
	return list, rows.Err()
}

func scanAccessRequest(row rowScanner) (AccessRequest, error) {
	var r AccessRequest
	var capabilities, status, granted string
	var createdAt int64
	var decidedAt sql.NullInt64
	err := row.Scan(&r.ID, &r.Identity, &r.Project, &r.Environment, &capabilities, &r.DurationDays, &r.Reason, &r.ViaToken,
		&createdAt, &status, &decidedAt, &r.DecidedBy, &granted, &r.GrantedDurationDays, &r.Refusal)
	if err != nil {
		return AccessRequest{}, err
	}
	r.CreatedAt = time.UnixMilli(createdAt)
	if decidedAt.Valid {
		r.DecidedAt = time.UnixMilli(decidedAt.Int64)
	}
	if r.Status, err = api.ParseAccessRequestStatus(status); err != nil {
		return AccessRequest{}, fmt.Errorf("stored access request %d: %w", r.ID, err)
	}
	if r.Capabilities, err = splitCapabilities(capabilities); err != nil {
		return AccessRequest{}, fmt.Errorf("stored access request %d: %w", r.ID, err)
	}
	if r.GrantedCapabilities, err = splitCapabilities(granted); err != nil {
		return AccessRequest{}, fmt.Errorf("stored access request %d: %w", r.ID, err)
	}
	return r, nil
}

func joinCapabilities(capabilities []api.Capability) string {
	names := make([]string, len(capabilities))
	for i, c := range capabilities {
		names[i] = string(c)
	}
	return strings.Join(names, " ")
}

func splitCapabilities(s string) ([]api.Capability, error) {
	var capabilities []api.Capability
	for _, name := range strings.Fields(s) {
		c, err := api.ParseCapability(name)
		if err != nil {
			return nil, err
		}
		capabilities = append(capabilities, c)
	}
	return capabilities, nil
}

// AccessApproval is what an administrator grants of a request.
type AccessApproval struct {
	Capabilities []api.Capability
	// DurationDays is 0 for permanent access.
	DurationDays int
	By           string
	At           time.Time
}

// ApproveAccessRequest decides a pending request and grants the approved capabilities in one
// transaction. A permanent grant replaces a timed one; a timed grant never shortens another.
func (s *Store) ApproveAccessRequest(ctx context.Context, request AccessRequest, approval AccessApproval) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		// The identity is locked before the request, in the order CreateAccessRequest takes them.
		result, err := tx.ExecContext(ctx, `UPDATE identities SET created_at = created_at WHERE name = $1`, request.Identity)
		if err := requireOneRow(result, err); err != nil {
			return err
		}
		result, err = tx.ExecContext(ctx,
			`UPDATE access_requests SET status = $1, decided_at = $2, decided_by = $3, granted_capabilities = $4, granted_duration_days = $5
			 WHERE id = $6 AND identity = $7 AND status = $8`,
			string(api.AccessApproved), approval.At.UnixMilli(), approval.By, joinCapabilities(approval.Capabilities), approval.DurationDays,
			request.ID, request.Identity, string(api.AccessPending))
		if err := requirePending(result, err); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM identity_timed_grants WHERE expires_at <= $1`, s.now().UnixMilli()); err != nil {
			return err
		}
		grants := make([]identities.Grant, 0, len(approval.Capabilities))
		for _, c := range approval.Capabilities {
			g := identities.Grant{Project: request.Project, Environment: request.Environment, Capability: c}
			if !g.Valid() || g.HasWildcard() || identities.PerService(c) {
				return fmt.Errorf("access request %d cannot grant %s", request.ID, c)
			}
			grants = append(grants, g)
		}
		if approval.DurationDays == 0 {
			for _, g := range grants {
				if _, err := tx.ExecContext(ctx, deleteTimedGrant, request.Identity, g.Project, g.Environment, string(g.Capability)); err != nil {
					return err
				}
			}
			return insertGrants(ctx, tx, request.Identity, grants)
		}
		expiresAt := approval.At.Add(time.Duration(approval.DurationDays) * 24 * time.Hour).UnixMilli()
		for _, g := range grants {
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO identity_timed_grants (identity, project, environment, capability, expires_at) VALUES ($1, $2, $3, $4, $5)
				 ON CONFLICT (identity, project, environment, capability) DO UPDATE SET expires_at = excluded.expires_at
				 WHERE identity_timed_grants.expires_at < excluded.expires_at`,
				request.Identity, g.Project, g.Environment, string(g.Capability), expiresAt); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) RefuseAccessRequest(ctx context.Context, id int64, refusal, by string, at time.Time) error {
	result, err := s.db.ExecContext(ctx,
		`UPDATE access_requests SET status = $1, decided_at = $2, decided_by = $3, refusal = $4 WHERE id = $5 AND status = $6`,
		string(api.AccessRefused), at.UnixMilli(), by, refusal, id, string(api.AccessPending))
	return requirePending(result, err)
}

func requirePending(result sql.Result, err error) error {
	err = requireOneRow(result, err)
	if errors.Is(err, identities.ErrNotFound) {
		return ErrRequestDecided
	}
	return err
}

// IsRequester reports whether the identity may see the names of the whole catalogue and request
// access. It opens nothing else and is deliberately not part of identities.Identity, so no
// authorization check can take it for a grant.
func (s *Store) IsRequester(ctx context.Context, identity string) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM identity_requesters WHERE identity = $1`, identity).Scan(&n)
	return n > 0, err
}

func (s *Store) SetRequester(ctx context.Context, identity string, requester bool) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `UPDATE identities SET created_at = created_at WHERE name = $1`, identity)
		if err := requireOneRow(result, err); err != nil {
			return err
		}
		query := `DELETE FROM identity_requesters WHERE identity = $1`
		if requester {
			query = `INSERT INTO identity_requesters (identity) VALUES ($1) ON CONFLICT DO NOTHING`
		}
		_, err = tx.ExecContext(ctx, query, identity)
		return err
	})
}

const deleteTimedGrant = `DELETE FROM identity_timed_grants WHERE identity = $1 AND project = $2 AND environment = $3 AND capability = $4`

// EndTimedGrant ends a timed grant now; identities.ErrNotFound means none lasts.
func (s *Store) EndTimedGrant(ctx context.Context, identity string, g identities.Grant) error {
	result, err := s.db.ExecContext(ctx, deleteTimedGrant+` AND expires_at > $5`, identity, g.Project, g.Environment, string(g.Capability), s.now().UnixMilli())
	return requireOneRow(result, err)
}

// timedGrants reads the timed grants that have not ended; and narrows them further, its
// arguments start at $2.
func (s *Store) timedGrants(ctx context.Context, and string, args ...any) (map[string][]identities.TimedGrant, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT identity, project, environment, capability, expires_at FROM identity_timed_grants
		 WHERE expires_at > $1 `+and+` ORDER BY project, environment, capability`,
		append([]any{s.now().UnixMilli()}, args...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	byIdentity := map[string][]identities.TimedGrant{}
	for rows.Next() {
		var identity, project, environment, capability string
		var expiresAt int64
		if err := rows.Scan(&identity, &project, &environment, &capability, &expiresAt); err != nil {
			return nil, err
		}
		parsed, err := api.ParseCapability(capability)
		if err != nil {
			return nil, fmt.Errorf("stored timed grant of identity %q: %w", identity, err)
		}
		byIdentity[identity] = append(byIdentity[identity], identities.TimedGrant{
			Grant:     identities.Grant{Project: project, Environment: environment, Capability: parsed},
			ExpiresAt: time.UnixMilli(expiresAt),
		})
	}
	return byIdentity, rows.Err()
}
