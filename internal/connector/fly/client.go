// Package fly reads the Machines of one Fly.io app through the Machines API.
package fly

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/config"
	"github.com/contember/sonda/internal/connector/upstream"
)

// maxMachines bounds the Machines of one app that are shaped; the API returns them in one page.
const maxMachines = 500

// machineID is the form of a Machine ID, e.g. 3d8d413b29d089.
var machineID = regexp.MustCompile(`^[a-z0-9]{1,32}$`)

// Machine holds only the fields Sonda shows. The API also returns the Machine's config with its
// environment variables, files and secrets; they are never decoded.
type Machine struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	State     string    `json:"state"`
	Region    string    `json:"region"`
	ImageRef  ImageRef  `json:"image_ref"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	Config    struct {
		Metadata struct {
			ProcessGroup string `json:"fly_process_group"`
		} `json:"metadata"`
	} `json:"config"`
	Events []Event `json:"events"`
	Checks []Check `json:"checks"`
}

// ImageRef is the image a Machine runs, as the registry resolved it.
type ImageRef struct {
	Registry   string `json:"registry"`
	Repository string `json:"repository"`
	Tag        string `json:"tag"`
	Digest     string `json:"digest"`
}

// Event is a lifecycle event of a Machine. Of its request only the exit details are decoded; a
// launch or update request carries the whole config.
type Event struct {
	Type      string `json:"type"`
	Status    string `json:"status"`
	Source    string `json:"source"`
	Timestamp int64  `json:"timestamp"` // milliseconds since the epoch
	Request   struct {
		ExitEvent    *ExitEvent `json:"exit_event"`
		MonitorEvent struct {
			ExitEvent *ExitEvent `json:"exit_event"`
		} `json:"MonitorEvent"`
	} `json:"request"`
}

// Crash reports whether Fly judged the end of the Machine a crash. A refused start is one too,
// with exit code 0.
func (e Event) Crash() bool { return e.Type == "crash" }

// Ended reports whether the event is an end of the Machine: an exit or a crash.
func (e Event) Ended() bool { return e.Crash() || e.Type == "exit" && e.Exit() != nil }

// Time returns the event's timestamp.
func (e Event) Time() time.Time { return time.UnixMilli(e.Timestamp).UTC() }

// Exit returns the exit details of the event, or nil. Fly reports them under MonitorEvent or
// at the top of the request; its own client prefers MonitorEvent.
func (e Event) Exit() *ExitEvent {
	return cmp.Or(e.Request.MonitorEvent.ExitEvent, e.Request.ExitEvent)
}

type ExitEvent struct {
	ExitCode      int  `json:"exit_code"`
	OOMKilled     bool `json:"oom_killed"`
	RequestedStop bool `json:"requested_stop"`
	// Error and GuestError are free text: why Fly refused a start, what the guest reported.
	Error      string `json:"error"`
	GuestError string `json:"guest_error"`
}

// Check is the state of one health check of a Machine: passing, warning or critical.
type Check struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Output string `json:"output"`
}

type Client struct {
	source *config.Source
	http   *http.Client
}

// New refuses redirects: the token covers every app of the organization, so a redirect to
// another app's path would read outside the scope.
func New(src *config.Source, client *http.Client) *Client {
	noRedirects := *client
	noRedirects.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Client{source: src, http: &noRedirects}
}

// Machines returns the Machines of the scope's app, up to maxMachines, and whether more exist.
// Destroyed Machines are left out by the API.
func (c *Client) Machines(ctx context.Context, scope authz.FlyScope) ([]Machine, bool, error) {
	target := strings.TrimRight(c.source.URL, "/") + "/v1/apps/" + url.PathEscape(scope.App()) + "/machines"
	var machines []Machine
	if err := upstream.GetJSON(ctx, c.http, c.source.Name, target, &machines); err != nil {
		if upstream.IsNotFound(err) {
			return nil, false, apierr.NotFound("app %s is not on source %s", scope.App(), c.source.Name)
		}
		// The body of an error may echo the request or a Machine's config: keep only the status.
		var status *upstream.StatusError
		if errors.As(err, &status) {
			return nil, false, apierr.Upstream("source %s answered HTTP %d", c.source.Name, status.Status)
		}
		return nil, false, upstream.Wrap(c.source.Name, err)
	}
	// The response names no app: the path is the scope. An ID of another form means the
	// response is not a Machine list.
	for _, m := range machines {
		if !machineID.MatchString(m.ID) {
			return nil, false, apierr.Upstream("source %s returned a Machine with an invalid ID", c.source.Name)
		}
	}
	if len(machines) > maxMachines {
		return machines[:maxMachines], true, nil
	}
	return machines, false, nil
}
