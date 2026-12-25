package query

import (
	"sync"
	"time"

	"github.com/prometheus/common/model"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/config"
	"github.com/contember/sonda/internal/policy"
)

// narrowLogQuery tells how to make a refused log query pass.
const narrowLogQuery = "Use a shorter range, window or step. To cover a longer time, run consecutive short ranges one after another, " +
	"each narrowed with stream labels and a line filter before any parser"

// logReadLimits are the limits of the binding for one identity. A heavy query would hold the only
// concurrent query of an identity that has one, and so keep its light queries out: it gets none.
func logReadLimits(scope authz.LogScope, identity *authz.Identity) config.LogReadLimits {
	limits := scope.ReadLimits()
	if identity.Limits.ConcurrentQueries < 2 {
		limits.MaxRange = min(limits.MaxRange, limits.HeavyRange)
	}
	return limits
}

// logRange resolves the window of a log query. The refusal of a range over the identity's limit
// also names the smaller limit of the binding, so the client does not shorten the range twice.
func (s *Service) logRange(scope authz.LogScope, identity *authz.Identity, w api.Window) (api.TimeRange, error) {
	r, err := policy.Range(w, s.now(), identity.Limits.MaxRange, defaultSince)
	limit := logReadLimits(scope, identity).MaxRange
	if e, ok := apierr.As(err); ok && e.Code == api.CodeLimitExceeded && limit > 0 {
		return r, apierr.New(e.Code, "%s; a log query of this service may read at most %s. %s",
			e.Message, model.Duration(min(limit, identity.Limits.MaxRange)), narrowLogQuery)
	}
	return r, err
}

// logReads admits the log queries of one identity to a store that scans every line of the range.
type logReads struct {
	limits   config.LogReadLimits
	slots    *heavySlots
	identity string
}

// check refuses a query that reads more than the limit.
func (l logReads) check(span time.Duration) error {
	if span > l.limits.MaxRange {
		return apierr.New(api.CodeLimitExceeded,
			"the query reads %s of logs, more than the limit of %s per query for this service; every stream selector reads the time range, widened to whole steps in a metric query, plus its [..] window. %s",
			model.Duration(span), model.Duration(l.limits.MaxRange), narrowLogQuery)
	}
	return nil
}

// admit refuses a query that reads more than the limit, and a heavy one while another heavy one
// of the identity runs. The caller releases the place when the query ends. A second heavy query
// is refused, not queued: a waiting request would hold one of the identity's concurrent queries
// and so keep light queries out.
func (l logReads) admit(span time.Duration) (release func(), err error) {
	if err := l.check(span); err != nil {
		return nil, err
	}
	if span <= l.limits.HeavyRange {
		return func() {}, nil
	}
	if !l.slots.take(l.identity) {
		return nil, apierr.New(api.CodeRateLimited,
			"another heavy log query of this identity is running, maybe from another session; only one that reads more than %s of logs runs at a time, and this one reads %s. "+
				"Wait for it to finish, or use a shorter range, window or step",
			model.Duration(l.limits.HeavyRange), model.Duration(span))
	}
	return func() { l.slots.release(l.identity) }, nil
}

// heavySlots holds the identities with a heavy log query running, in memory of this process like
// the other limits per identity.
type heavySlots struct {
	mu   sync.Mutex
	busy map[string]bool
}

func newHeavySlots() *heavySlots { return &heavySlots{busy: map[string]bool{}} }

func (h *heavySlots) take(identity string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.busy[identity] {
		return false
	}
	h.busy[identity] = true
	return true
}

func (h *heavySlots) release(identity string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.busy, identity)
}
