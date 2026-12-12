package query

import (
	"context"
	"maps"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/config"
	"github.com/contember/sonda/internal/connector/betterstack"
)

type betterStackErrors struct {
	scope  authz.BetterStackErrorScope
	client *betterstack.Client
}

func newBetterStackErrors(scope authz.BetterStackErrorScope, client *betterstack.Client) errorBackend {
	return &betterStackErrors{scope: scope, client: client}
}

// issues lists unresolved errors; query is Better Stack's substring filter on type or message.
func (b *betterStackErrors) issues(ctx context.Context, r api.TimeRange, query string, limit int) (issueList, error) {
	recordQuery(ctx, b.scope.Target, "betterstack errors: "+betterstack.ListParams(b.scope, r, query).Encode())
	errs, err := b.client.ListErrors(ctx, b.scope, r, query, limit)
	if err != nil {
		return issueList{}, err
	}
	list := issueList{issues: make([]api.Issue, 0, len(errs)), source: api.SourceRef{Kind: string(config.SourceBetterStack), Query: query}}
	for _, e := range errs {
		list.issues = append(list.issues, betterStackIssue(e))
	}
	return list, nil
}

func (b *betterStackErrors) issue(ctx context.Context, id string) (issueFetch, error) {
	recordQuery(ctx, b.scope.Target, "betterstack error: "+id)
	e, err := b.client.GetError(ctx, b.scope, id)
	if err != nil {
		return issueFetch{}, err
	}
	fetched := issueFetch{issue: betterStackIssue(e), source: api.SourceRef{Kind: string(config.SourceBetterStack), URL: e.URL}}
	if e.LastSeen.IsZero() {
		return fetched, nil
	}
	recordQuery(ctx, b.scope.Target, "betterstack events: "+betterstack.EventsQuery(b.scope, e))
	event, found, err := b.client.LatestEvent(ctx, b.scope, e)
	if err != nil {
		return issueFetch{}, err
	}
	if found {
		fetched.event = betterStackEvent(event)
	}
	return fetched, nil
}

func (b *betterStackErrors) releases(ctx context.Context, r api.TimeRange) ([]api.Release, error) {
	recordQuery(ctx, b.scope.Target, "betterstack releases")
	raw, err := b.client.Releases(ctx, b.scope, r, maxReleases)
	if err != nil {
		return nil, err
	}
	releases := make([]api.Release, 0, len(raw))
	for _, rel := range raw {
		releases = append(releases, api.Release{Version: rel.Version, Created: rel.FirstSeen})
	}
	return releases, nil
}

// betterStackIssue has no short ID or level: Better Stack has neither. Count and users cover
// the listed range and are 0 for a single error, which the API returns without them.
func betterStackIssue(e betterstack.Error) api.Issue {
	return api.Issue{
		ID:        e.ID,
		Title:     joinNonEmpty(e.Type, e.Message, ": "),
		Culprit:   joinNonEmpty(e.CallSiteFile, e.CallSiteFunction, " in "),
		Count:     e.Occurrences,
		Users:     e.AffectedUsers,
		FirstSeen: e.FirstSeen,
		LastSeen:  e.LastSeen,
		Link:      e.URL,
	}
}

// betterStackEvent adds the event's environment, level and server name to its tags, as Sentry
// does, unless the SDK sent a tag of that name.
func betterStackEvent(e betterstack.Event) *api.Event {
	event := &api.Event{
		ID:        e.ID,
		Timestamp: e.Time,
		Message:   e.Message,
		Release:   e.Release,
		TraceID:   e.TraceID,
		Tags:      map[string]string{},
	}
	maps.Copy(event.Tags, e.Tags)
	for key, value := range map[string]string{"environment": e.Environment, "level": e.Level, "server_name": e.ServerName} {
		if _, ok := event.Tags[key]; !ok && value != "" {
			event.Tags[key] = value
		}
	}
	for _, x := range e.Exceptions {
		frames := make([]api.Frame, len(x.Frames))
		for i, f := range x.Frames {
			file := f.Filename
			if file == "" {
				file = f.AbsPath
			}
			frames[i] = api.Frame{File: file, Function: f.Function, Line: f.LineNo, Column: f.ColNo, InApp: f.InApp}
		}
		event.Exceptions = append(event.Exceptions, api.Exception{Type: x.Type, Value: x.Value, Frames: trimFrames(frames)})
	}
	return event
}

func joinNonEmpty(a, b, sep string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	}
	return a + sep + b
}
