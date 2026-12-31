package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/identities"
)

var _ identities.Store = (*Store)(nil)

const identityColumns = `name, token_sha256, created_at, max_range_ms, max_log_lines, max_response_bytes,
	query_timeout_ms, concurrent_queries, requests_per_minute`

// selectIdentities reads an identity with the overrides of identity_limit_overrides; an
// identity an older Sonda created has no row there.
const selectIdentities = `SELECT ` + identityColumns + `, max_metric_points FROM identities
	LEFT JOIN identity_limit_overrides ON identity_limit_overrides.identity = identities.name`

func (s *Store) FindByTokenHash(ctx context.Context, hash [sha256.Size]byte) (identities.Identity, error) {
	return s.getIdentity(ctx, selectIdentities+` WHERE token_sha256 = $1
		OR name = (SELECT t.identity FROM `+liveTokens+` WHERE t.token_sha256 = $1)`, hash[:])
}

func (s *Store) Get(ctx context.Context, name string) (identities.Identity, error) {
	return s.getIdentity(ctx, selectIdentities+` WHERE name = $1`, name)
}

func (s *Store) getIdentity(ctx context.Context, query string, arg any) (identities.Identity, error) {
	identity, err := scanIdentity(s.db.QueryRowContext(ctx, query, arg))
	if errors.Is(err, sql.ErrNoRows) {
		return identities.Identity{}, identities.ErrNotFound
	}
	if err != nil {
		return identities.Identity{}, err
	}
	permanent, err := grants(ctx, s.db, `WHERE identity = $1`, identity.Name)
	if err != nil {
		return identities.Identity{}, err
	}
	identity.Grants = permanent[identity.Name]
	timed, err := s.timedGrants(ctx, `AND identity = $2`, identity.Name)
	identity.TimedGrants = timed[identity.Name]
	return identity, err
}

// List returns all identities sorted by name.
func (s *Store) List(ctx context.Context) ([]identities.Identity, error) {
	rows, err := s.db.QueryContext(ctx, selectIdentities+` ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []identities.Identity
	for rows.Next() {
		identity, err := scanIdentity(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, identity)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	permanent, err := grants(ctx, s.db, ``)
	if err != nil {
		return nil, err
	}
	timed, err := s.timedGrants(ctx, ``)
	if err != nil {
		return nil, err
	}
	for i := range list {
		list[i].Grants = permanent[list[i].Name]
		list[i].TimedGrants = timed[list[i].Name]
	}
	return list, nil
}

func (s *Store) Create(ctx context.Context, identity identities.Identity) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		o := identity.Limits
		_, err := tx.ExecContext(ctx,
			`INSERT INTO identities (`+identityColumns+`) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
			identity.Name, identity.TokenSHA256[:], identity.CreatedAt.UnixMilli(),
			millis(o.MaxRange), o.MaxLogLines, o.MaxResponseBytes, millis(o.QueryTimeout), o.ConcurrentQueries, o.RequestsPerMinute)
		if s.isUniqueViolation(err) {
			return identities.ErrExists
		}
		if err != nil {
			return err
		}
		if err := setLimitOverrides(ctx, tx, identity.Name, o); err != nil {
			return err
		}
		return insertGrants(ctx, tx, identity.Name, identity.Grants)
	})
}

// ChangeGrants removes the grants in remove and adds those in add in one transaction, so
// concurrent changes of other grants or of the limits are kept.
func (s *Store) ChangeGrants(ctx context.Context, name string, remove, add []identities.Grant) (identities.GrantChange, error) {
	var change identities.GrantChange
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		// Concurrent changes must not both remove the last grant.
		if err := lockIdentity(ctx, tx, name); err != nil {
			return err
		}
		before, err := grants(ctx, tx, `WHERE identity = $1`, name)
		if err != nil {
			return err
		}
		for _, g := range remove {
			if err := deleteGrant(ctx, tx, name, g); err != nil {
				return err
			}
		}
		if err := insertGrants(ctx, tx, name, add); err != nil {
			return err
		}
		var left int
		err = tx.QueryRowContext(ctx,
			`SELECT (SELECT COUNT(*) FROM identity_grants WHERE identity = $1)
				+ (SELECT COUNT(*) FROM identity_service_grants WHERE identity = $1)
				+ (SELECT COUNT(*) FROM identity_wildcard_grants WHERE identity = $1)
				+ (SELECT COUNT(*) FROM identity_server_grants WHERE identity = $1)
				+ (SELECT COUNT(*) FROM identity_dashboard_grants WHERE identity = $1)`, name).Scan(&left)
		if err != nil {
			return err
		}
		if left == 0 {
			return identities.ErrNoGrants
		}
		after, err := grants(ctx, tx, `WHERE identity = $1`, name)
		if err != nil {
			return err
		}
		change = identities.GrantChange{Removed: without(before[name], after[name]), Added: without(after[name], before[name])}
		return nil
	})
	return change, err
}

// without returns the grants that are not among the others.
func without(list, others []identities.Grant) []identities.Grant {
	return slices.DeleteFunc(slices.Clone(list), func(g identities.Grant) bool { return slices.Contains(others, g) })
}

// lockIdentity makes concurrent changes of the identity wait for this transaction.
func lockIdentity(ctx context.Context, tx *sql.Tx, name string) error {
	result, err := tx.ExecContext(ctx, `UPDATE identities SET created_at = created_at WHERE name = $1`, name)
	return requireOneRow(result, err)
}

// SetLimits replaces the limit overrides and keeps the grants.
func (s *Store) SetLimits(ctx context.Context, name string, limits identities.LimitOverrides) (before identities.LimitOverrides, err error) {
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		if err := lockIdentity(ctx, tx, name); err != nil {
			return err
		}
		stored, err := scanIdentity(tx.QueryRowContext(ctx, selectIdentities+` WHERE name = $1`, name))
		if err != nil {
			return err
		}
		before = stored.Limits
		result, err := tx.ExecContext(ctx,
			`UPDATE identities SET max_range_ms = $1, max_log_lines = $2, max_response_bytes = $3,
				query_timeout_ms = $4, concurrent_queries = $5, requests_per_minute = $6
			 WHERE name = $7`,
			millis(limits.MaxRange), limits.MaxLogLines, limits.MaxResponseBytes,
			millis(limits.QueryTimeout), limits.ConcurrentQueries, limits.RequestsPerMinute, name)
		if err := requireOneRow(result, err); err != nil {
			return err
		}
		return setLimitOverrides(ctx, tx, name, limits)
	})
	return before, err
}

// setLimitOverrides writes the overrides that live in identity_limit_overrides; NULL is no
// override.
func setLimitOverrides(ctx context.Context, tx *sql.Tx, name string, limits identities.LimitOverrides) error {
	_, err := tx.ExecContext(ctx,
		`INSERT INTO identity_limit_overrides (identity, max_metric_points) VALUES ($1, $2)
		 ON CONFLICT (identity) DO UPDATE SET max_metric_points = excluded.max_metric_points`,
		name, limits.MaxMetricPoints)
	return err
}

func (s *Store) SetTokenHash(ctx context.Context, name string, hash [sha256.Size]byte) error {
	result, err := s.db.ExecContext(ctx, `UPDATE identities SET token_sha256 = $1 WHERE name = $2`, hash[:], name)
	if s.isUniqueViolation(err) {
		return identities.ErrExists
	}
	return requireOneRow(result, err)
}

// Delete removes the identity and, through the foreign keys, its grants and limit overrides.
func (s *Store) Delete(ctx context.Context, name string) error {
	result, err := s.db.ExecContext(ctx, `DELETE FROM identities WHERE name = $1`, name)
	return requireOneRow(result, err)
}

// grants reads project, service, wildcard and server-wide grants; where filters every table the
// same way.
func grants(ctx context.Context, db queryer, where string, args ...any) (map[string][]identities.Grant, error) {
	rows, err := db.QueryContext(ctx,
		`SELECT identity, project, '' AS service, environment, capability FROM identity_grants `+where+`
		 UNION ALL
		 SELECT identity, '' AS project, service, environment, capability FROM identity_service_grants `+where+`
		 UNION ALL
		 SELECT identity, project, '' AS service, environment, capability FROM identity_wildcard_grants `+where+`
		 UNION ALL
		 SELECT identity, '' AS project, '' AS service, '' AS environment, capability FROM identity_server_grants `+where+`
		 UNION ALL
		 SELECT identity, '' AS project, '' AS service, '' AS environment, capability FROM identity_dashboard_grants `+where+`
		 ORDER BY project, service, environment, capability`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	byIdentity := map[string][]identities.Grant{}
	for rows.Next() {
		var identity, project, service, environment, capability string
		if err := rows.Scan(&identity, &project, &service, &environment, &capability); err != nil {
			return nil, err
		}
		parsed, err := identities.ParseCapability(capability)
		if err != nil {
			return nil, fmt.Errorf("stored grant of identity %q: %w", identity, err)
		}
		byIdentity[identity] = append(byIdentity[identity], identities.Grant{Project: project, Service: service, Environment: environment, Capability: parsed})
	}
	return byIdentity, rows.Err()
}

// deleteGrant deletes the grant by the columns it was read from, as grants reads them, not by
// its kind: a stored row an older Sonda wrote, which Valid now rejects, can then be removed too.
func deleteGrant(ctx context.Context, tx *sql.Tx, name string, g identities.Grant) error {
	var queries []string
	args := []any{name, g.Environment, string(g.Capability)}
	switch {
	case g.Service != "":
		queries = []string{`DELETE FROM identity_service_grants WHERE identity = $1 AND environment = $2 AND capability = $3 AND service = $4`}
		args = append(args, g.Service)
	case g.Project != "":
		queries = []string{
			`DELETE FROM identity_grants WHERE identity = $1 AND environment = $2 AND capability = $3 AND project = $4`,
			`DELETE FROM identity_wildcard_grants WHERE identity = $1 AND environment = $2 AND capability = $3 AND project = $4`,
		}
		args = append(args, g.Project)
	default:
		queries = []string{
			`DELETE FROM identity_server_grants WHERE identity = $1 AND capability = $2`,
			`DELETE FROM identity_dashboard_grants WHERE identity = $1 AND capability = $2`,
		}
		args = []any{name, string(g.Capability)}
	}
	for _, query := range queries {
		if _, err := tx.ExecContext(ctx, query, args...); err != nil {
			return err
		}
	}
	return nil
}

func insertGrants(ctx context.Context, tx *sql.Tx, name string, grants []identities.Grant) error {
	for _, g := range grants {
		if !g.Valid() {
			return fmt.Errorf("invalid grant %+v of identity %q: a %s grant names a project or a service, not both, a service grant takes no wildcard, and a server-wide grant names neither", g, name, g.Capability)
		}
		table, target := grantTable(g)
		if target == "" {
			if _, err := tx.ExecContext(ctx, `INSERT INTO `+table+` (identity, capability) VALUES ($1, $2)
			 ON CONFLICT DO NOTHING`, name, string(g.Capability)); err != nil {
				return err
			}
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO `+table+` (identity, `+target+`, environment, capability) VALUES ($1, $2, $3, $4)
			 ON CONFLICT DO NOTHING`, name, grantTarget(g), g.Environment, string(g.Capability)); err != nil {
			return err
		}
	}
	return nil
}

// grantTable names the table of a valid grant and the column of its project or service; a
// server-wide grant has no such column. Wildcard and server-wide grants have tables of their
// own, which an older Sonda does not read.
func grantTable(g identities.Grant) (table, target string) {
	switch {
	case g.Capability == api.CapabilityDashboards:
		return "identity_dashboard_grants", ""
	case identities.ServerWide(g.Capability):
		return "identity_server_grants", ""
	case identities.PerService(g.Capability):
		return "identity_service_grants", "service"
	case g.HasWildcard():
		return "identity_wildcard_grants", "project"
	default:
		return "identity_grants", "project"
	}
}

func grantTarget(g identities.Grant) string {
	if identities.PerService(g.Capability) {
		return g.Service
	}
	return g.Project
}

func (s *Store) inTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// queryer is a database or a transaction.
type queryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanIdentity(row rowScanner) (identities.Identity, error) {
	var identity identities.Identity
	var hash []byte
	var createdAt int64
	var maxRange, queryTimeout sql.NullInt64
	var maxLogLines, maxResponseBytes, concurrentQueries, requestsPerMinute, maxMetricPoints sql.Null[int]
	err := row.Scan(&identity.Name, &hash, &createdAt, &maxRange, &maxLogLines, &maxResponseBytes,
		&queryTimeout, &concurrentQueries, &requestsPerMinute, &maxMetricPoints)
	if err != nil {
		return identities.Identity{}, err
	}
	if len(hash) != sha256.Size {
		return identities.Identity{}, fmt.Errorf("stored identity %q: token hash has %d bytes", identity.Name, len(hash))
	}
	identity.TokenSHA256 = [sha256.Size]byte(hash)
	identity.CreatedAt = time.UnixMilli(createdAt)
	identity.Limits = identities.LimitOverrides{
		MaxRange:          duration(maxRange),
		MaxLogLines:       positive(maxLogLines),
		MaxResponseBytes:  positive(maxResponseBytes),
		QueryTimeout:      duration(queryTimeout),
		ConcurrentQueries: positive(concurrentQueries),
		RequestsPerMinute: positive(requestsPerMinute),
		MaxMetricPoints:   positive(maxMetricPoints),
	}
	return identity, nil
}

func millis(d *time.Duration) *int64 {
	if d == nil {
		return nil
	}
	ms := d.Milliseconds()
	return &ms
}

// duration and positive read an override; a value <= 0, which the admin UI never writes, is
// no override, so the server default applies instead of a limit of zero.
func duration(ms sql.NullInt64) *time.Duration {
	if !ms.Valid || ms.Int64 <= 0 {
		return nil
	}
	d := time.Duration(ms.Int64) * time.Millisecond
	return &d
}

func positive(v sql.Null[int]) *int {
	if !v.Valid || v.V <= 0 {
		return nil
	}
	return &v.V
}

func requireOneRow(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return identities.ErrNotFound
	}
	return nil
}
