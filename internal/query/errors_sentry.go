package query

import (
	"context"
	"encoding/json"
	"strconv"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/config"
	"github.com/contember/sonda/internal/connector/sentry"
)

const defaultIssueQuery = "is:unresolved"

type sentryErrors struct {
	scope  authz.SentryErrorScope
	client *sentry.Client
}

func newSentryErrors(scope authz.SentryErrorScope, client *sentry.Client) errorBackend {
	return &sentryErrors{scope: scope, client: client}
}

func (b *sentryErrors) issues(ctx context.Context, r api.TimeRange, query string, limit int) (issueList, error) {
	if query == "" {
		query = defaultIssueQuery
	}
	recordQuery(ctx, b.scope.Target, "sentry issues: "+query)
	issues, err := b.client.ListIssues(ctx, b.scope, r, query, "freq", limit)
	if err != nil {
		return issueList{}, err
	}
	list := issueList{issues: make([]api.Issue, 0, len(issues)), source: api.SourceRef{Kind: string(config.SourceSentry), Query: query}}
	for _, issue := range issues {
		list.issues = append(list.issues, sentryIssue(issue))
	}
	return list, nil
}

func (b *sentryErrors) issue(ctx context.Context, id string) (issueFetch, error) {
	recordQuery(ctx, b.scope.Target, "sentry issue: "+id)
	issue, err := b.client.GetIssue(ctx, b.scope, id)
	if err != nil {
		return issueFetch{}, err
	}
	event, err := b.client.LatestEvent(ctx, b.scope, id)
	if err != nil {
		return issueFetch{}, err
	}
	return issueFetch{
		issue:  sentryIssue(issue),
		event:  sentryEvent(event),
		source: api.SourceRef{Kind: string(config.SourceSentry), URL: issue.Permalink},
	}, nil
}

func (b *sentryErrors) releases(ctx context.Context, r api.TimeRange) ([]api.Release, error) {
	recordQuery(ctx, b.scope.Target, "sentry releases")
	raw, err := b.client.Releases(ctx, b.scope, maxReleases)
	if err != nil {
		return nil, err
	}
	releases := []api.Release{}
	for _, rel := range raw {
		inRange := !rel.DateCreated.Before(r.From) && !rel.DateCreated.After(r.To)
		release := api.Release{Version: rel.Version, Created: rel.DateCreated}
		if rel.LastDeploy != nil {
			release.LastDeploy = &api.Deploy{Environment: rel.LastDeploy.Environment, Finished: rel.LastDeploy.DateFinished}
			inRange = inRange || !rel.LastDeploy.DateFinished.Before(r.From)
		}
		if inRange {
			releases = append(releases, release)
		}
	}
	return releases, nil
}

func sentryIssue(issue sentry.Issue) api.Issue {
	count, _ := strconv.ParseInt(issue.Count, 10, 64)
	return api.Issue{
		ID:        issue.ID,
		ShortID:   issue.ShortID,
		Title:     issue.Title,
		Culprit:   issue.Culprit,
		Level:     issue.Level,
		Count:     count,
		Users:     issue.UserCount,
		FirstSeen: issue.FirstSeen,
		LastSeen:  issue.LastSeen,
		Link:      issue.Permalink,
	}
}

func sentryEvent(e sentry.Event) *api.Event {
	event := &api.Event{
		ID:        e.EventID,
		Timestamp: e.DateCreated,
		Message:   e.Message,
		TraceID:   e.Contexts.Trace.TraceID,
		Tags:      map[string]string{},
	}
	if e.Release != nil {
		event.Release = e.Release.Version
	}
	for _, tag := range e.Tags {
		event.Tags[tag.Key] = tag.Value
	}
	for _, entry := range e.Entries {
		if entry.Type != "exception" {
			continue
		}
		var data sentry.ExceptionData
		if json.Unmarshal(entry.Data, &data) != nil {
			continue
		}
		for _, v := range data.Values {
			exception := api.Exception{Type: v.Type, Value: v.Value}
			if v.Stacktrace != nil {
				exception.Frames = sentryFrames(v.Stacktrace.Frames)
			}
			event.Exceptions = append(event.Exceptions, exception)
		}
	}
	return event
}

func sentryFrames(raw []sentry.Frame) []api.Frame {
	frames := make([]api.Frame, len(raw))
	for i, f := range raw {
		file := f.Filename
		if file == "" {
			file = f.AbsPath
		}
		frames[i] = api.Frame{File: file, Function: f.Function, Line: f.LineNo, Column: f.ColNo, InApp: f.InApp}
	}
	return trimFrames(frames)
}
