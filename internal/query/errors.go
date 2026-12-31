package query

import (
	"context"
	"slices"
	"time"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/policy"
)

const (
	defaultErrorsSince = 24 * time.Hour
	defaultIssueLimit  = 25
	maxIssueLimit      = 100
	maxFrames          = 20
	maxReleases        = 10
)

var issueUntrusted = []string{"data[].title", "data[].culprit"}

func (s *Service) errorScope(identity *authz.Identity, service, env string) (authz.ErrorScope, errorBackend, error) {
	scope, err := s.authz.ErrorScope(identity, service, env)
	if err != nil {
		return authz.ErrorScope{}, nil, err
	}
	backend, err := s.errorBackend(scope)
	if err != nil {
		return authz.ErrorScope{}, nil, err
	}
	return scope, backend, nil
}

// ListErrors returns issues seen in the range, most frequent first.
func (s *Service) ListErrors(ctx context.Context, identity *authz.Identity, service string, w api.Window, query string, limit int) (_ api.Response[[]api.Issue], err error) {
	var resp api.Response[[]api.Issue]
	scope, backend, err := s.errorScope(identity, service, w.Environment)
	if err != nil {
		return resp, err
	}
	defer func() { s.recordRefused(ctx, scope.Target, query, err) }()
	r, err := policy.Range(w, s.now(), identity.Limits.MaxRange, defaultErrorsSince)
	if err != nil {
		return resp, err
	}
	if limit <= 0 {
		limit = defaultIssueLimit
	}
	list, err := backend.issues(ctx, r, query, min(limit, maxIssueLimit))
	if err != nil {
		return resp, err
	}
	resp.Data = make([]api.Issue, 0, len(list.issues))
	for _, issue := range list.issues {
		issue.New = !r.From.IsZero() && !issue.FirstSeen.Before(r.From)
		resp.Data = append(resp.Data, s.redactIssue(issue))
	}
	resp.Meta = metaFor(scope.Target, r)
	resp.Meta.Sources = []api.SourceRef{list.source}
	resp.Meta.Untrusted = issueUntrusted
	return resp, nil
}

func (s *Service) GetError(ctx context.Context, identity *authz.Identity, service, env, id string) (api.Response[api.IssueDetail], error) {
	var resp api.Response[api.IssueDetail]
	scope, backend, err := s.errorScope(identity, service, env)
	if err != nil {
		return resp, err
	}
	fetched, err := backend.issue(ctx, id)
	if err != nil {
		return resp, err
	}
	// Count and users of a single issue are totals; the range only marks "new".
	resp.Data = api.IssueDetail{Issue: s.redactIssue(fetched.issue), LatestEvent: s.redactEvent(fetched.event)}
	resp.Meta = api.Meta{Service: scope.Service(), Environment: scope.Environment()}
	resp.Meta.Sources = []api.SourceRef{fetched.source}
	resp.Meta.Untrusted = []string{"data.issue.title", "data.issue.culprit", "data.latestEvent"}
	return resp, nil
}

func (s *Service) Releases(ctx context.Context, identity *authz.Identity, service string, w api.Window) (api.Response[[]api.Release], error) {
	var resp api.Response[[]api.Release]
	scope, backend, err := s.errorScope(identity, service, w.Environment)
	if err != nil {
		return resp, err
	}
	r, err := policy.Range(w, s.now(), identity.Limits.MaxRange, defaultErrorsSince)
	if err != nil {
		return resp, err
	}
	releases, err := backend.releases(ctx, r)
	if err != nil {
		return resp, err
	}
	resp.Data = releases
	resp.Meta = metaFor(scope.Target, r)
	return resp, nil
}

func (s *Service) redactIssue(issue api.Issue) api.Issue {
	issue.Title = s.redactor.Redact(issue.Title)
	issue.Culprit = s.redactor.Redact(issue.Culprit)
	return issue
}

// redactEvent redacts what the application wrote: the message, tag values and exception values.
// Stack frames are not redacted.
func (s *Service) redactEvent(e *api.Event) *api.Event {
	if e == nil {
		return nil
	}
	e.Message = s.redactor.Redact(e.Message)
	for key, value := range e.Tags {
		e.Tags[key] = s.redactor.RedactValue(key, value)
	}
	for i := range e.Exceptions {
		e.Exceptions[i].Value = s.redactor.Redact(e.Exceptions[i].Value)
	}
	return e
}

// trimFrames takes frames oldest first and returns them newest first. When the stack has
// in-app frames, library frames are dropped to save space.
func trimFrames(raw []api.Frame) []api.Frame {
	hasInApp := slices.ContainsFunc(raw, func(f api.Frame) bool { return f.InApp })
	var out []api.Frame
	for i := len(raw) - 1; i >= 0 && len(out) < maxFrames; i-- {
		if hasInApp && !raw[i].InApp {
			continue
		}
		out = append(out, raw[i])
	}
	return out
}
