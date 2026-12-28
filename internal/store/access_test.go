package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/identities"
)

func TestAccessRequests(t *testing.T) {
	forEachDatabase(t, func(t *testing.T, st *Store) {
		ctx := context.Background()
		now := time.UnixMilli(1_800_000_000_000)
		st.now = func() time.Time { return now }
		hash := sha256.Sum256([]byte("alice"))
		logs := identities.Grant{Project: "shop", Environment: "production", Capability: api.CapabilityLogs}
		errorsGrant := identities.Grant{Project: "shop", Environment: "production", Capability: api.CapabilityErrors}
		if err := st.Create(ctx, identities.Identity{Name: "alice", TokenSHA256: hash, Grants: []identities.Grant{{Project: "other", Environment: "production", Capability: api.CapabilityLogs}}, CreatedAt: now}); err != nil {
			t.Fatal(err)
		}
		ask := func(project string) (AccessRequest, error) {
			id, err := st.CreateAccessRequest(ctx, AccessRequest{Identity: "alice", Project: project, Environment: "production",
				Capabilities: []api.Capability{api.CapabilityErrors, api.CapabilityLogs}, DurationDays: 30, Reason: "on call", ViaToken: true, CreatedAt: now}, 2)
			if err != nil {
				return AccessRequest{}, err
			}
			return st.AccessRequest(ctx, id)
		}
		approve := func(r AccessRequest, days int, capabilities ...api.Capability) error {
			return st.ApproveAccessRequest(ctx, r, AccessApproval{Capabilities: capabilities, DurationDays: days, By: "person:admin", At: now})
		}
		timed := func() []identities.TimedGrant {
			t.Helper()
			// The lookup of every query.
			identity, err := st.FindByTokenHash(ctx, hash)
			if err != nil {
				t.Fatal(err)
			}
			list, err := st.List(ctx)
			if err != nil || len(list) != 1 || !slices.Equal(list[0].TimedGrants, identity.TimedGrants) {
				t.Fatalf("list %+v, %v", list, err)
			}
			return identity.TimedGrants
		}

		first, err := ask("shop")
		if err != nil {
			t.Fatal(err)
		}
		if first.Status != api.AccessPending || !first.ViaToken || first.Reason != "on call" || !first.CreatedAt.Equal(now) || !first.DecidedAt.IsZero() || len(first.Capabilities) != 2 {
			t.Errorf("stored %+v", first)
		}
		if _, err := ask("shop"); !errors.Is(err, ErrRequestPending) {
			t.Errorf("second request for the same place: %v", err)
		}
		if _, err := ask("billing"); err != nil {
			t.Fatal(err)
		}
		if _, err := ask("third"); !errors.Is(err, ErrTooManyPending) {
			t.Errorf("request over the limit: %v", err)
		}

		if err := approve(first, 7, api.CapabilityLogs); err != nil {
			t.Fatal(err)
		}
		if err := approve(first, 7, api.CapabilityErrors); !errors.Is(err, ErrRequestDecided) {
			t.Errorf("approved twice: %v", err)
		}
		if err := st.RefuseAccessRequest(ctx, first.ID, "no", "x", now); !errors.Is(err, ErrRequestDecided) {
			t.Errorf("refused after the approval: %v", err)
		}
		week := now.Add(7 * 24 * time.Hour)
		if got := timed(); !slices.Equal(got, []identities.TimedGrant{{Grant: logs, ExpiresAt: week}}) {
			t.Errorf("timed grants %+v", got)
		}
		if got, _ := st.AccessRequest(ctx, first.ID); got.Status != api.AccessApproved || got.DecidedBy != "person:admin" || got.GrantedDurationDays != 7 || !slices.Equal(got.GrantedCapabilities, []api.Capability{api.CapabilityLogs}) {
			t.Errorf("decided %+v", got)
		}

		// A later, shorter approval does not shorten what is open; a longer one extends it.
		now = now.Add(24 * time.Hour)
		for _, step := range []struct {
			days int
			ends time.Time
		}{{1, week}, {30, now.Add(30 * 24 * time.Hour)}} {
			r, err := ask("shop")
			if err != nil {
				t.Fatal(err)
			}
			if err := approve(r, step.days, api.CapabilityLogs); err != nil {
				t.Fatal(err)
			}
			if got := timed(); len(got) != 1 || !got[0].ExpiresAt.Equal(step.ends) {
				t.Errorf("after %d days more: %+v, want an end at %s", step.days, got, step.ends)
			}
		}

		// It holds up to its end and not at it.
		started := now
		now = started.Add(30*24*time.Hour - time.Millisecond)
		if len(timed()) != 1 {
			t.Error("ended early")
		}
		now = started.Add(30 * 24 * time.Hour)
		if got := timed(); len(got) != 0 {
			t.Errorf("still open at its end: %+v", got)
		}
		if err := st.EndTimedGrant(ctx, "alice", logs); !errors.Is(err, identities.ErrNotFound) {
			t.Errorf("ending what ended by itself: %v", err)
		}

		// A permanent grant replaces a timed one.
		for _, days := range []int{7, 0} {
			r, err := ask("shop")
			if err != nil {
				t.Fatal(err)
			}
			if err := approve(r, days, api.CapabilityErrors); err != nil {
				t.Fatal(err)
			}
		}
		if got, _ := st.Get(ctx, "alice"); len(got.TimedGrants) != 0 || !slices.Contains(got.Grants, errorsGrant) || len(got.Grants) != 2 {
			t.Errorf("after a permanent approval: %+v", got)
		}

		// Data and wildcards cannot come from a request, whatever the caller checks.
		r, err := ask("shop")
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range []api.Capability{api.CapabilityData, identities.AnyCapability, api.CapabilityHandshake} {
			if err := approve(r, 7, c); err == nil {
				t.Errorf("approved %s", c)
			}
		}
		if got, _ := st.AccessRequest(ctx, r.ID); got.Status != api.AccessPending {
			t.Errorf("a failed approval decided the request: %+v", got)
		}

		// A long history does not hide what is still waiting.
		if got, err := st.AccessRequestsOf(ctx, "alice", 2); err != nil || len(got) != 2 || got[0].Project != "shop" || got[1].Project != "billing" {
			t.Errorf("shown requests %+v, %v", got, err)
		}
		pending, err := st.PendingAccessRequests(ctx)
		if err != nil || len(pending) != 2 || pending[0].Project != "billing" {
			t.Errorf("pending %+v, %v", pending, err)
		}
		if err := st.SetRequester(ctx, "alice", true); err != nil {
			t.Fatal(err)
		}
		if err := st.Delete(ctx, "alice"); err != nil {
			t.Fatal(err)
		}
		// An identity created later under the name starts with nothing.
		if err := st.Create(ctx, identities.Identity{Name: "alice", TokenSHA256: hash, Grants: []identities.Grant{logs}, CreatedAt: now}); err != nil {
			t.Fatal(err)
		}
		requester, err := st.IsRequester(ctx, "alice")
		if left, listErr := st.AccessRequestsOf(ctx, "alice", 10); err != nil || listErr != nil || requester || len(left) != 0 || len(timed()) != 0 {
			t.Errorf("inherited requester=%v, requests %+v, %v %v", requester, left, err, listErr)
		}
		if err := st.SetRequester(ctx, "nobody", true); !errors.Is(err, identities.ErrNotFound) {
			t.Errorf("role for an unknown identity: %v", err)
		}
	})
}
