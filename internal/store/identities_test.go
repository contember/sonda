package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/identities"
)

func TestIdentityLifecycle(t *testing.T) {
	forEachDatabase(t, testIdentityLifecycle)
}

// A stored override <= 0, which the admin UI never writes, reads as no override, so the
// server default applies instead of a limit of zero (a step check would divide by it).
func TestNonPositiveOverridesAreAbsent(t *testing.T) {
	forEachDatabase(t, func(t *testing.T, st *Store) {
		ctx := context.Background()
		agent := identities.Identity{Name: "agent", TokenSHA256: sha256.Sum256([]byte("one")), Grants: []identities.Grant{{Capability: api.CapabilityHandshake}}, CreatedAt: time.Now()}
		if err := st.Create(ctx, agent); err != nil {
			t.Fatal(err)
		}
		for _, value := range []int{0, -5} {
			if _, err := st.db.ExecContext(ctx, `UPDATE identities SET max_range_ms = $1, max_log_lines = $1, max_response_bytes = $1,
				query_timeout_ms = $1, concurrent_queries = $1, requests_per_minute = $1 WHERE name = 'agent'`, value); err != nil {
				t.Fatal(err)
			}
			if _, err := st.db.ExecContext(ctx, `UPDATE identity_limit_overrides SET max_metric_points = $1 WHERE identity = 'agent'`, value); err != nil {
				t.Fatal(err)
			}
			got, err := st.Get(ctx, "agent")
			if err != nil || got.Limits != (identities.LimitOverrides{}) {
				t.Errorf("stored %d: limits %+v, %v", value, got.Limits, err)
			}
		}
	})
}

func TestRefusesGrantsOfTheWrongKind(t *testing.T) {
	forEachDatabase(t, func(t *testing.T, st *Store) {
		for _, g := range []identities.Grant{
			{Project: "api", Environment: "production", Capability: api.CapabilityData},
			{Service: "api", Environment: "production", Capability: api.CapabilityLogs},
			{Project: "api", Service: "api", Environment: "production", Capability: api.CapabilityData},
			{Service: "*", Environment: "production", Capability: api.CapabilityData},
			{Service: "api", Environment: "*", Capability: api.CapabilityData},
			{Project: "api", Capability: api.CapabilityHandshake},
			{Project: "*", Environment: "*", Capability: api.CapabilityHandshake},
			{Environment: "production", Capability: api.CapabilityHandshake},
			{Project: "*", Environment: "*", Capability: api.CapabilityDashboards},
			{Service: "api", Environment: "production", Capability: api.CapabilityDashboards},
		} {
			id := identities.Identity{Name: "agent", TokenSHA256: sha256.Sum256([]byte("one")), Grants: []identities.Grant{g}}
			if err := st.Create(context.Background(), id); err == nil {
				t.Errorf("stored %+v", g)
			}
		}
	})
}

// A row an older Sonda wrote, which Valid now rejects, is read back and can be removed.
func TestRemovesALegacyGrant(t *testing.T) {
	forEachDatabase(t, func(t *testing.T, st *Store) {
		ctx := context.Background()
		logs := identities.Grant{Project: "api", Environment: "production", Capability: api.CapabilityLogs}
		if err := st.Create(ctx, identities.Identity{Name: "agent", TokenSHA256: sha256.Sum256([]byte("one")), Grants: []identities.Grant{logs}}); err != nil {
			t.Fatal(err)
		}
		if _, err := st.db.ExecContext(ctx, `INSERT INTO identity_grants (identity, project, environment, capability) VALUES ('agent', 'api', 'production', 'data')`); err != nil {
			t.Fatal(err)
		}
		legacy := identities.Grant{Project: "api", Environment: "production", Capability: api.CapabilityData}
		if got, _ := st.Get(ctx, "agent"); !slices.Contains(got.Grants, legacy) {
			t.Fatalf("legacy grant not read: %+v", got.Grants)
		}
		if _, err := st.ChangeGrants(ctx, "agent", []identities.Grant{legacy}, nil); err != nil {
			t.Fatal(err)
		}
		if got, _ := st.Get(ctx, "agent"); !reflect.DeepEqual(got.Grants, []identities.Grant{logs}) {
			t.Errorf("grants after removing the legacy one = %+v", got.Grants)
		}
	})
}

// The audit log relies on what a change reports, so it names only grants that came or went.
func TestChangeReportsWhatReallyChanged(t *testing.T) {
	forEachDatabase(t, func(t *testing.T, st *Store) {
		ctx := context.Background()
		logs := identities.Grant{Project: "api", Environment: "production", Capability: api.CapabilityLogs}
		metrics := identities.Grant{Project: "api", Environment: "production", Capability: api.CapabilityMetrics}
		handshake := identities.Grant{Capability: api.CapabilityHandshake}
		if err := st.Create(ctx, identities.Identity{Name: "agent", TokenSHA256: sha256.Sum256([]byte("one")), Grants: []identities.Grant{logs, handshake}}); err != nil {
			t.Fatal(err)
		}
		// The environment of a server-wide grant is ignored; logs stays, errors was never there.
		odd := identities.Grant{Environment: "production", Capability: api.CapabilityHandshake}
		absent := identities.Grant{Project: "api", Environment: "production", Capability: api.CapabilityErrors}
		got, err := st.ChangeGrants(ctx, "agent", []identities.Grant{odd, absent, logs}, []identities.Grant{logs, metrics})
		want := identities.GrantChange{Removed: []identities.Grant{handshake}, Added: []identities.Grant{metrics}}
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("change = %+v, %v, want %+v", got, err, want)
		}
	})
}

// A change that removes one of the last two grants waits for a concurrent change that removes
// the other, then finds none left and is refused: the identity keeps a grant.
func TestConcurrentChangesKeepALastGrant(t *testing.T) {
	forEachDatabase(t, func(t *testing.T, st *Store) {
		ctx := context.Background()
		a := identities.Grant{Project: "api", Environment: "production", Capability: api.CapabilityLogs}
		b := identities.Grant{Project: "api", Environment: "production", Capability: api.CapabilityErrors}
		if err := st.Create(ctx, identities.Identity{Name: "agent", TokenSHA256: sha256.Sum256([]byte("one")), Grants: []identities.Grant{a, b}}); err != nil {
			t.Fatal(err)
		}
		// The concurrent change: it holds the identity and has removed b, not yet committed.
		tx, err := st.db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		// Ends the transaction also when the test fails early; the schema cleanup waits for it.
		t.Cleanup(func() { _ = tx.Rollback() })
		if _, err := tx.ExecContext(ctx, `UPDATE identities SET created_at = created_at WHERE name = 'agent'`); err != nil {
			t.Fatal(err)
		}
		if err := deleteGrant(ctx, tx, "agent", b); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			_, err := st.ChangeGrants(ctx, "agent", []identities.Grant{a}, nil)
			done <- err
		}()
		select {
		case err := <-done:
			t.Fatalf("ChangeGrants did not wait for the concurrent change: %v", err)
		case <-time.After(300 * time.Millisecond):
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		if err := <-done; !errors.Is(err, identities.ErrNoGrants) {
			t.Errorf("removing the last grant after the concurrent change: %v", err)
		}
		if got, _ := st.Get(ctx, "agent"); !reflect.DeepEqual(got.Grants, []identities.Grant{a}) {
			t.Errorf("grants = %+v, want only %+v", got.Grants, a)
		}
	})
}

func testIdentityLifecycle(t *testing.T, st *Store) {
	ctx := context.Background()
	maxRange := 48 * time.Hour
	lines := 100
	points := 1440
	created := identities.Identity{
		Name:        "agent",
		TokenSHA256: sha256.Sum256([]byte("one")),
		Grants: []identities.Grant{
			{Project: "api", Environment: "production", Capability: api.CapabilityLogs},
			{Project: "api", Environment: "production", Capability: api.CapabilityErrors},
			{Service: "api-db", Environment: "production", Capability: api.CapabilityData},
		},
		Limits:    identities.LimitOverrides{MaxRange: &maxRange, MaxLogLines: &lines, MaxMetricPoints: &points},
		CreatedAt: time.UnixMilli(1_700_000_000_000),
	}
	if err := st.Create(ctx, created); err != nil {
		t.Fatal(err)
	}

	found, err := st.FindByTokenHash(ctx, sha256.Sum256([]byte("one")))
	if err != nil {
		t.Fatal(err)
	}
	// Grants come back sorted by project, service, environment and capability; service grants
	// have no project and come first.
	created.Grants = []identities.Grant{created.Grants[2], created.Grants[1], created.Grants[0]}
	if !reflect.DeepEqual(found, created) {
		t.Errorf("found %+v\nwant  %+v", found, created)
	}

	duplicateName := created
	duplicateName.TokenSHA256 = sha256.Sum256([]byte("two"))
	if err := st.Create(ctx, duplicateName); !errors.Is(err, identities.ErrExists) {
		t.Errorf("duplicate name: %v", err)
	}
	duplicateToken := created
	duplicateToken.Name = "other"
	if err := st.Create(ctx, duplicateToken); !errors.Is(err, identities.ErrExists) {
		t.Errorf("duplicate token: %v", err)
	}

	// ChangeGrants removes and adds grants of every kind and keeps the limits. A server-wide
	// grant names nothing and sorts first; a wildcard sorts before names. A grant both removed
	// and added stays.
	kept := created.Grants[2]
	newGrants := []identities.Grant{
		{Capability: api.CapabilityDashboards},
		{Capability: api.CapabilityHandshake},
		{Service: "billing-db", Environment: "staging", Capability: api.CapabilityData},
		{Project: identities.Wildcard, Environment: "production", Capability: api.CapabilityMetrics},
		{Project: "billing", Environment: identities.Wildcard, Capability: identities.AnyCapability},
		{Project: "billing", Environment: "staging", Capability: api.CapabilityMetrics},
	}
	if _, err := st.ChangeGrants(ctx, "agent", created.Grants, append([]identities.Grant{kept}, newGrants...)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ChangeGrants(ctx, "agent", []identities.Grant{kept}, nil); err != nil {
		t.Fatal(err)
	}
	updated, err := st.Get(ctx, "agent")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(updated.Grants, newGrants) || !reflect.DeepEqual(updated.Limits, created.Limits) {
		t.Errorf("after changing grants: grants %+v, limits %+v", updated.Grants, updated.Limits)
	}
	// SetLimits keeps the grants.
	if _, err := st.SetLimits(ctx, "agent", identities.LimitOverrides{}); err != nil {
		t.Fatal(err)
	}
	if updated, _ = st.Get(ctx, "agent"); !reflect.DeepEqual(updated.Grants, newGrants) || updated.Limits != (identities.LimitOverrides{}) {
		t.Errorf("after setting limits: grants %+v, limits %+v", updated.Grants, updated.Limits)
	}
	// max_metric_points lives in its own table, which an older Sonda does not read; an
	// identity without a row there has no override.
	finer := 11000
	if _, err := st.SetLimits(ctx, "agent", identities.LimitOverrides{MaxMetricPoints: &finer}); err != nil {
		t.Fatal(err)
	}
	if before, err := st.SetLimits(ctx, "agent", identities.LimitOverrides{MaxMetricPoints: &finer}); err != nil || before.MaxMetricPoints == nil || *before.MaxMetricPoints != finer {
		t.Errorf("limits before the change = %+v, %v", before, err)
	}
	if list, _ := st.List(ctx); len(list) != 1 || list[0].Limits.MaxMetricPoints == nil || *list[0].Limits.MaxMetricPoints != finer || list[0].Limits.MaxRange != nil {
		t.Errorf("listed limits: %+v", list)
	}
	if _, err := st.db.ExecContext(ctx, `DELETE FROM identity_limit_overrides WHERE identity = 'agent'`); err != nil {
		t.Fatal(err)
	}
	if updated, err = st.Get(ctx, "agent"); err != nil || updated.Limits != (identities.LimitOverrides{}) {
		t.Errorf("without an overrides row: %+v, %v", updated.Limits, err)
	}
	if _, err := st.SetLimits(ctx, "agent", identities.LimitOverrides{MaxMetricPoints: &finer}); err != nil {
		t.Fatal(err)
	}
	// The last grant stays: the change is refused as a whole.
	if _, err := st.ChangeGrants(ctx, "agent", newGrants, nil); !errors.Is(err, identities.ErrNoGrants) {
		t.Errorf("removing every grant: %v", err)
	}
	if updated, _ = st.Get(ctx, "agent"); !reflect.DeepEqual(updated.Grants, newGrants) {
		t.Errorf("a refused change removed grants: %+v", updated.Grants)
	}
	// Wildcard grants live in their own table, which an older Sonda does not read.
	var exact, wildcard int
	if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM identity_grants WHERE identity = 'agent'`).Scan(&exact); err != nil {
		t.Fatal(err)
	}
	if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM identity_wildcard_grants WHERE identity = 'agent'`).Scan(&wildcard); err != nil {
		t.Fatal(err)
	}
	if exact != 1 || wildcard != 2 {
		t.Errorf("rows: %d exact, %d wildcard; want 1 and 2", exact, wildcard)
	}
	// So do server-wide grants: an older Sonda must not misread one as a project grant.
	var serverWide int
	if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM identity_server_grants WHERE identity = 'agent'`).Scan(&serverWide); err != nil {
		t.Fatal(err)
	}
	if serverWide != 1 {
		t.Errorf("rows: %d server-wide, want 1", serverWide)
	}
	// Dashboards grants have a table of their own: a Sonda without the capability fails on an
	// unknown capability in identity_server_grants, but does not read this table.
	var dashboards int
	if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM identity_dashboard_grants WHERE identity = 'agent' AND capability = 'dashboards'`).Scan(&dashboards); err != nil {
		t.Fatal(err)
	}
	if dashboards != 1 {
		t.Errorf("rows: %d dashboards, want 1", dashboards)
	}

	if err := st.SetTokenHash(ctx, "agent", sha256.Sum256([]byte("two"))); err != nil {
		t.Fatal(err)
	}
	if _, err := st.FindByTokenHash(ctx, sha256.Sum256([]byte("one"))); !errors.Is(err, identities.ErrNotFound) {
		t.Errorf("old token still found: %v", err)
	}

	if err := st.Delete(ctx, "agent"); err != nil {
		t.Fatal(err)
	}
	if err := st.Delete(ctx, "agent"); !errors.Is(err, identities.ErrNotFound) {
		t.Errorf("second delete: %v", err)
	}
	var overrides int
	if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM identity_limit_overrides WHERE identity = 'agent'`).Scan(&overrides); err != nil {
		t.Fatal(err)
	}
	if overrides != 0 {
		t.Errorf("limit overrides survived delete: %d rows", overrides)
	}
	// Grants of a deleted identity must not reappear for a new identity of the same name.
	recreated := identities.Identity{Name: "agent", TokenSHA256: sha256.Sum256([]byte("three")), CreatedAt: time.Now()}
	if err := st.Create(ctx, recreated); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.Get(ctx, "agent"); len(got.Grants) != 0 || got.Limits != (identities.LimitOverrides{}) {
		t.Errorf("grants or limits survived delete: %+v, %+v", got.Grants, got.Limits)
	}
	_, grantsErr := st.ChangeGrants(ctx, "nope", nil, []identities.Grant{{Capability: api.CapabilityHandshake}})
	_, limitsErr := st.SetLimits(ctx, "nope", identities.LimitOverrides{})
	for _, err := range []error{
		grantsErr,
		limitsErr,
		st.SetTokenHash(ctx, "nope", sha256.Sum256([]byte("four"))),
	} {
		if !errors.Is(err, identities.ErrNotFound) {
			t.Errorf("unknown identity: %v", err)
		}
	}
}
