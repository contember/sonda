// Package betterstack reads Better Stack error tracking: error groups and releases from the
// Errors API, and the events of a group from the Telemetry query API. The application is a
// path or body parameter on every call; the environment is a parameter where the API has one
// and is checked on everything returned.
package betterstack

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/config"
	"github.com/contember/sonda/internal/connector/upstream"
)

const (
	// maxPerPage is the most items the Errors API returns per page.
	maxPerPage = 250
	// maxPages bounds the paging of one list; a page can hold fewer items than asked for.
	maxPages = 5
	// eventRows is how many of the newest exceptions of the application are read to find a
	// group's latest event.
	eventRows = 100
	// eventWindow is how far before a group's last occurrence its latest event is looked for.
	eventWindow = 24 * time.Hour
	// unresolved lists open errors, including unhandled and reoccurred ones.
	unresolved = "unresolved"
)

// eventsSQL is the only Telemetry query Sonda runs. No request text enters it: the range is
// passed through Better Stack's placeholders, and the application is the request's source_id.
// Only start_time is sent, as in a request verified against the API; {{end_time}} is then now.
const eventsSQL = "SELECT dt, raw FROM {{source}} WHERE dt >= {{start_time}} AND dt < {{end_time}} ORDER BY dt DESC"

var errorID = regexp.MustCompile(`^[0-9A-Za-z]{1,64}$`)

type Client struct {
	source *config.Source
	http   *http.Client
}

func New(src *config.Source, client *http.Client) *Client {
	return &Client{source: src, http: client}
}

// Error is an error group ("error pattern") of an application.
type Error struct {
	ID               string
	ApplicationID    string
	Type             string
	Message          string
	CallSiteFunction string
	CallSiteFile     string
	Environments     []string
	State            string
	FirstSeen        time.Time
	LastSeen         time.Time
	// Occurrences and AffectedUsers cover the listed range; a single error has neither.
	Occurrences   int64
	AffectedUsers int64
	URL           string
}

type Release struct {
	Version   string
	FirstSeen time.Time
}

// Event is one occurrence in the Sentry protocol, as the SDK sent it.
type Event struct {
	ID          string
	Time        time.Time
	Level       string
	Environment string
	Release     string
	ServerName  string
	Message     string
	TraceID     string
	Tags        map[string]string
	// Exceptions are in protocol order: the outermost exception is the last.
	Exceptions []Exception
}

type Exception struct {
	Type   string
	Value  string
	Module string
	// Frames are oldest first, as in the protocol.
	Frames []Frame
}

type Frame struct {
	Function string
	Filename string
	AbsPath  string
	Module   string
	LineNo   int
	ColNo    int
	InApp    bool
}

// jsonID is an ID the API sends as a string on one endpoint and as a number on another.
type jsonID string

func (id *jsonID) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		*id = jsonID(s)
		return nil
	}
	var n json.Number
	if err := json.Unmarshal(data, &n); err != nil {
		return err
	}
	*id = jsonID(n.String())
	return nil
}

type errorResource struct {
	ID         string `json:"id"`
	Attributes struct {
		ApplicationID    jsonID     `json:"application_id"`
		Type             string     `json:"type"`
		Message          string     `json:"message"`
		CallSiteFunction *string    `json:"call_site_function"`
		CallSiteFile     *string    `json:"call_site_file"`
		Environments     []string   `json:"environments"`
		State            string     `json:"state"`
		FirstSeenAt      *time.Time `json:"first_seen_at"`
		LastSeenAt       *time.Time `json:"last_seen_at"`
		Occurrences      *int64     `json:"occurrences"`
		AffectedUsers    *int64     `json:"affected_users"`
		URL              string     `json:"url"`
	} `json:"attributes"`
}

func (r errorResource) parse() Error {
	a := r.Attributes
	return Error{
		ID:               r.ID,
		ApplicationID:    string(a.ApplicationID),
		Type:             a.Type,
		Message:          a.Message,
		CallSiteFunction: deref(a.CallSiteFunction),
		CallSiteFile:     deref(a.CallSiteFile),
		Environments:     a.Environments,
		State:            a.State,
		FirstSeen:        derefTime(a.FirstSeenAt),
		LastSeen:         derefTime(a.LastSeenAt),
		Occurrences:      deref(a.Occurrences),
		AffectedUsers:    deref(a.AffectedUsers),
		URL:              a.URL,
	}
}

type releaseResource struct {
	Attributes struct {
		Version       string    `json:"version"`
		ApplicationID jsonID    `json:"application_id"`
		Environments  []string  `json:"environments"`
		FirstSeenAt   time.Time `json:"first_seen_at"`
	} `json:"attributes"`
}

type pagination struct {
	Next *string `json:"next"`
}

type errorList struct {
	Data       []errorResource `json:"data"`
	Pagination pagination      `json:"pagination"`
}

type releaseList struct {
	Data       []releaseResource `json:"data"`
	Pagination pagination        `json:"pagination"`
}

// ListErrors returns the unresolved errors of the scope's application seen in its environment
// in the range, most occurrences first, at most limit. query is Better Stack's substring
// filter on the type or message; empty for none.
func (c *Client) ListErrors(ctx context.Context, scope authz.BetterStackErrorScope, r api.TimeRange, query string, limit int) ([]Error, error) {
	params := ListParams(scope, r, query)
	params.Set("per_page", strconv.Itoa(min(limit, maxPerPage)))
	var errs []Error
	for page := 1; page <= maxPages && len(errs) < limit; page++ {
		params.Set("page", strconv.Itoa(page))
		var resp errorList
		if err := c.fetch(ctx, c.errorsPath(scope, ""), params, &resp); err != nil {
			return nil, c.listError(err)
		}
		for _, res := range resp.Data {
			e := res.parse()
			// Defense in depth: the path names the application and the parameter the environment.
			if inScope(scope, e) && len(errs) < limit {
				errs = append(errs, e)
			}
		}
		if resp.Pagination.Next == nil {
			break
		}
	}
	return errs, nil
}

// ListParams are the list parameters without paging, also recorded for the audit log.
func ListParams(scope authz.BetterStackErrorScope, r api.TimeRange, query string) url.Values {
	params := url.Values{
		"state":       {unresolved},
		"from":        {timestamp(r.From)},
		"to":          {timestamp(r.To)},
		"environment": {scope.BetterStackEnvironment()},
		"order_by":    {"exceptions_count"},
	}
	if query != "" {
		params.Set("query", query)
	}
	if scope.TeamID() != "" {
		params.Set("team_id", scope.TeamID())
	}
	return params
}

// GetError returns not_found for an error of another application or one never seen in the
// scope's environment, so IDs cannot be probed.
func (c *Client) GetError(ctx context.Context, scope authz.BetterStackErrorScope, id string) (Error, error) {
	if !errorID.MatchString(id) {
		return Error{}, apierr.InvalidRequest("error id must be letters and digits, got %q", id)
	}
	params := url.Values{}
	if scope.TeamID() != "" {
		params.Set("team_id", scope.TeamID())
	}
	var resp struct {
		Data errorResource `json:"data"`
	}
	err := c.fetch(ctx, c.errorsPath(scope, "/"+url.PathEscape(id)), params, &resp)
	if upstream.IsNotFound(err) || (err == nil && !inScope(scope, resp.Data.parse())) {
		return Error{}, apierr.NotFound("error %s not found in %s/%s", id, scope.Service(), scope.Environment())
	}
	if err != nil {
		return Error{}, upstream.Wrap(c.source.Name, err)
	}
	return resp.Data.parse(), nil
}

// Releases returns the releases of the scope's application deployed to its environment and
// first seen in the range, newest first, at most limit.
func (c *Client) Releases(ctx context.Context, scope authz.BetterStackErrorScope, r api.TimeRange, limit int) ([]Release, error) {
	params := url.Values{
		"application_id": {scope.Application()},
		"environment[]":  {scope.BetterStackEnvironment()},
		"from":           {timestamp(r.From)},
		"to":             {timestamp(r.To)},
		"per_page":       {strconv.Itoa(min(limit, maxPerPage))},
	}
	var releases []Release
	for page := 1; page <= maxPages && len(releases) < limit; page++ {
		params.Set("page", strconv.Itoa(page))
		var resp releaseList
		if err := c.fetch(ctx, "/api/v2/releases", params, &resp); err != nil {
			return nil, upstream.Wrap(c.source.Name, err)
		}
		for _, res := range resp.Data {
			a := res.Attributes
			if string(a.ApplicationID) == scope.Application() && slices.Contains(a.Environments, scope.BetterStackEnvironment()) && len(releases) < limit {
				releases = append(releases, Release{Version: a.Version, FirstSeen: a.FirstSeenAt})
			}
		}
		if resp.Pagination.Next == nil {
			break
		}
	}
	return releases, nil
}

type queryRequest struct {
	SourceID   string `json:"source_id"`
	SourceType string `json:"source_type"`
	Query      string `json:"query"`
	StartTime  string `json:"start_time"`
	Limit      int    `json:"limit"`
}

type queryResponse struct {
	Data struct {
		Attributes struct {
			Rows []json.RawMessage `json:"rows"`
		} `json:"attributes"`
	} `json:"data"`
}

// EventsQuery describes the Telemetry query of LatestEvent for the audit log.
func EventsQuery(scope authz.BetterStackErrorScope, e Error) string {
	return eventsSQL + " [source " + scope.Application() + " exceptions, from " + timestamp(eventStart(e)) + ", limit " + strconv.Itoa(eventRows) + "]"
}

// LatestEvent returns the newest event of the error in the scope's environment. The Telemetry
// API cannot filter by error group, so it reads the newest exceptions of the application since
// shortly before the error's last occurrence and matches them to the error here. false means
// none matched.
func (c *Client) LatestEvent(ctx context.Context, scope authz.BetterStackErrorScope, e Error) (Event, bool, error) {
	if e.LastSeen.IsZero() {
		return Event{}, false, nil
	}
	target := strings.TrimRight(c.source.BetterStackTelemetryURL, "/") + "/api/v3/query"
	if scope.TeamID() != "" {
		target += "?" + url.Values{"team_id": {scope.TeamID()}}.Encode()
	}
	body := queryRequest{
		SourceID:   scope.Application(),
		SourceType: "exceptions",
		Query:      eventsSQL,
		StartTime:  timestamp(eventStart(e)),
		Limit:      eventRows,
	}
	status, data, err := upstream.PostJSON(ctx, c.http, c.source.Name, target, body, 0)
	if err != nil {
		return Event{}, false, upstream.Wrap(c.source.Name, err)
	}
	if status < 200 || status >= 300 {
		return Event{}, false, upstream.Wrap(c.source.Name, upstream.NewStatusError(c.source.Name, status, data))
	}
	var resp queryResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return Event{}, false, apierr.Upstream("source %s returned invalid JSON: %v", c.source.Name, err)
	}
	for _, row := range resp.Data.Attributes.Rows {
		event, ok := parseRow(row)
		if ok && event.Environment == scope.BetterStackEnvironment() && matches(e, event) {
			return event, true, nil
		}
	}
	return Event{}, false, nil
}

func eventStart(e Error) time.Time {
	return e.LastSeen.Add(-eventWindow)
}

func inScope(scope authz.BetterStackErrorScope, e Error) bool {
	return e.ApplicationID == scope.Application() && slices.Contains(e.Environments, scope.BetterStackEnvironment())
}

// matches reports whether the event belongs to the error. Events carry no group ID, so the
// match is strict, and no event is better than one of another error: the outermost exception
// has the error's type and message, and, when the error has a call site, its raise frame has
// the call site's function and file.
func matches(e Error, event Event) bool {
	if len(event.Exceptions) == 0 {
		return false
	}
	outer := event.Exceptions[len(event.Exceptions)-1]
	if outer.Type != e.Type || outer.Value != e.Message {
		return false
	}
	if e.CallSiteFunction == "" && e.CallSiteFile == "" {
		return true
	}
	frame, ok := raiseFrame(outer.Frames)
	if !ok {
		return false
	}
	// The call site may name the frame's relative or its absolute path.
	return (e.CallSiteFunction == "" || frame.Function == e.CallSiteFunction) &&
		(e.CallSiteFile == "" || frame.Filename == e.CallSiteFile || frame.AbsPath == e.CallSiteFile)
}

// raiseFrame is the frame that raised the exception: the newest in-app frame, else the newest.
// Frames are oldest first.
func raiseFrame(frames []Frame) (Frame, bool) {
	for i := len(frames) - 1; i >= 0; i-- {
		if frames[i].InApp {
			return frames[i], true
		}
	}
	if len(frames) == 0 {
		return Frame{}, false
	}
	return frames[len(frames)-1], true
}

func (c *Client) errorsPath(scope authz.BetterStackErrorScope, suffix string) string {
	return "/api/v6/applications/" + url.PathEscape(scope.Application()) + "/errors" + suffix
}

// listError reports HTTP 400 and 422 of the list, where the agent's search text goes, as a
// query error; Better Stack answers 422 to a parameter it cannot read.
func (c *Client) listError(err error) error {
	var se *upstream.StatusError
	if errors.As(err, &se) && (se.Status == http.StatusUnprocessableEntity || se.Status == http.StatusBadRequest) {
		return apierr.InvalidQuery("source %s rejected the query: %s", c.source.Name, se.Body)
	}
	return upstream.Wrap(c.source.Name, err)
}

// fetch returns 404 as an upstream.StatusError, so callers can turn it into not_found.
func (c *Client) fetch(ctx context.Context, path string, params url.Values, out any) error {
	target := strings.TrimRight(c.source.URL, "/") + path
	if len(params) > 0 {
		target += "?" + params.Encode()
	}
	return upstream.GetJSON(ctx, c.http, c.source.Name, target, out)
}

func timestamp(t time.Time) string {
	return t.UTC().Format(time.RFC3339)
}

func deref[T any](p *T) T {
	var zero T
	if p == nil {
		return zero
	}
	return *p
}

func derefTime(t *time.Time) time.Time {
	if t == nil {
		return time.Time{}
	}
	return t.UTC()
}
