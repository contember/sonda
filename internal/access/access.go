// Package access lets a requester see the names of everything Sonda can open and ask for it.
// It grants nothing by itself: only an administrator's approval in the admin UI does.
package access

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/config"
	"github.com/contember/sonda/internal/identities"
	"github.com/contember/sonda/internal/store"
)

const (
	maxReason = 1000
	// maxPending bounds what one identity can put in front of the administrators, and the
	// notices it can cause.
	maxPending     = 10
	shownRequests  = 20
	permanent      = 0
	maxRefusalSize = 1000
)

// Durations are the offered lengths of access in days, 0 for permanent.
var Durations = []int{permanent, 7, 30, 90}

// ErrNoLongerOffered refuses to approve a capability no service configures any more.
var ErrNoLongerOffered = errors.New("no service of the project configures this any more")

type Service struct {
	cfg    *config.Config
	store  *store.Store
	notice *notifier
	log    *slog.Logger
	now    func() time.Time
}

func New(cfg *config.Config, st *store.Store, log *slog.Logger) *Service {
	return &Service{cfg: cfg, store: st, notice: newNotifier(cfg.Admin, log), log: log, now: time.Now}
}

// Target is one environment of a project, the unit access is granted in.
type Target struct {
	Project     string
	Environment string
	// Services are those of the project configured in the environment.
	Services []ServiceNames
	// Capabilities are all those of Services.
	Capabilities []api.Capability
	// Granted are open now in at least one service.
	Granted []api.Capability
	// Requestable are configured and not covered by a permanent grant.
	Requestable []api.Capability
}

// ServiceNames is a service with the capabilities it configures. Names only: the requester role
// must not open descriptions, sources or scopes.
type ServiceNames struct {
	Name         string
	Capabilities []api.Capability
}

// Requestable reports whether the capability can be asked for. Data is granted per service after
// an approval of its own, and server-wide capabilities belong to no project.
func Requestable(c api.Capability) bool {
	return slices.Contains(api.Capabilities, c) && !identities.PerService(c) && !identities.ServerWide(c)
}

// Targets lists the whole catalogue for a requester, and only what is granted for anyone else.
func (s *Service) Targets(grants []identities.Grant, permanentGrants []identities.Grant, requester bool) []Target {
	var targets []Target
	for _, projectName := range slices.Sorted(maps.Keys(s.cfg.Projects)) {
		project := s.cfg.Projects[projectName]
		for _, env := range environments(project) {
			target := Target{Project: projectName, Environment: env}
			for _, name := range slices.Sorted(maps.Keys(project.Services)) {
				environment, ok := project.Services[name].Environments[env]
				if !ok {
					continue
				}
				service := ServiceNames{Name: name}
				for _, c := range environment.Capabilities() {
					granted := covered(grants, projectName, name, env, c)
					if granted {
						target.Granted = add(target.Granted, c)
					}
					if !granted && !requester {
						continue
					}
					service.Capabilities = append(service.Capabilities, c)
					target.Capabilities = add(target.Capabilities, c)
					if requester && Requestable(c) && !covered(permanentGrants, projectName, name, env, c) {
						target.Requestable = add(target.Requestable, c)
					}
				}
				if len(service.Capabilities) > 0 {
					target.Services = append(target.Services, service)
				}
			}
			if len(target.Services) > 0 {
				sortCapabilities(target.Capabilities)
				sortCapabilities(target.Granted)
				sortCapabilities(target.Requestable)
				targets = append(targets, target)
			}
		}
	}
	return targets
}

func environments(project *config.Project) []string {
	names := map[string]struct{}{}
	for _, svc := range project.Services {
		for env := range svc.Environments {
			names[env] = struct{}{}
		}
	}
	return slices.Sorted(maps.Keys(names))
}

func covered(grants []identities.Grant, project, service, env string, c api.Capability) bool {
	return slices.ContainsFunc(grants, func(g identities.Grant) bool { return g.Covers(project, service, env, c) })
}

func add(list []api.Capability, c api.Capability) []api.Capability {
	if slices.Contains(list, c) {
		return list
	}
	return append(list, c)
}

func sortCapabilities(list []api.Capability) {
	slices.SortFunc(list, func(a, b api.Capability) int {
		return slices.Index(api.Capabilities, a) - slices.Index(api.Capabilities, b)
	})
}

// Standing is an identity's role and its requests, the pending ones first.
type Standing struct {
	Requester bool
	Requests  []store.AccessRequest
}

func (s *Service) Standing(ctx context.Context, name string) (Standing, error) {
	requester, err := s.store.IsRequester(ctx, name)
	if err != nil {
		return Standing{}, err
	}
	requests, err := s.store.AccessRequestsOf(ctx, name, shownRequests)
	return Standing{Requester: requester, Requests: requests}, err
}

// Overview is what an identity sees about its access.
type Overview struct {
	Standing
	Targets []Target
}

func (s *Service) Overview(ctx context.Context, name string) (Overview, error) {
	identity, err := s.store.Get(ctx, name)
	if err != nil {
		return Overview{}, err
	}
	standing, err := s.Standing(ctx, name)
	if err != nil {
		return Overview{}, err
	}
	return Overview{Standing: standing, Targets: s.Targets(identity.ActiveGrants(), identity.Grants, standing.Requester)}, nil
}

// Request files a request of the identity and tells the administrators. Every refusal to an
// identity without the role is the same, whether or not what it names exists.
func (s *Service) Request(ctx context.Context, name string, r api.CreateAccessRequest, viaToken bool) (store.AccessRequest, error) {
	overview, err := s.Overview(ctx, name)
	if err != nil {
		return store.AccessRequest{}, err
	}
	if !overview.Requester {
		return store.AccessRequest{}, apierr.NotFound("your identity may not request access here; ask a Sonda administrator")
	}
	i := slices.IndexFunc(overview.Targets, func(t Target) bool { return t.Project == r.Project && t.Environment == r.Environment })
	if i < 0 {
		return store.AccessRequest{}, apierr.NotFound("project %q has no environment %q", r.Project, r.Environment)
	}
	target := overview.Targets[i]
	request := store.AccessRequest{
		Identity:     name,
		Project:      target.Project,
		Environment:  target.Environment,
		DurationDays: r.Days,
		Reason:       cleanText(r.Reason),
		ViaToken:     viaToken,
		CreatedAt:    s.now(),
		Status:       api.AccessPending,
	}
	for _, c := range r.Capabilities {
		switch {
		case c == api.CapabilityData:
			return store.AccessRequest{}, apierr.InvalidRequest("data cannot be requested here; ask a Sonda administrator")
		case !Requestable(c):
			return store.AccessRequest{}, apierr.InvalidRequest("%q is not a capability that can be requested", c)
		case !slices.Contains(target.Requestable, c) && slices.Contains(target.Granted, c):
			return store.AccessRequest{}, apierr.InvalidRequest("you already have %s of %s in %s", c, target.Project, target.Environment)
		case !slices.Contains(target.Requestable, c):
			return store.AccessRequest{}, apierr.NotFound("no service of %s has %s in %s", target.Project, c, target.Environment)
		}
		request.Capabilities = add(request.Capabilities, c)
	}
	sortCapabilities(request.Capabilities)
	switch {
	case len(request.Capabilities) == 0:
		return store.AccessRequest{}, apierr.InvalidRequest("choose at least one capability")
	case !slices.Contains(Durations, r.Days):
		return store.AccessRequest{}, apierr.InvalidRequest("days must be 7, 30 or 90, or 0 for permanent access")
	case request.Reason == "":
		return store.AccessRequest{}, apierr.InvalidRequest("a reason is required")
	case !validText(request.Reason, maxReason):
		return store.AccessRequest{}, apierr.InvalidRequest("the reason must be plain text of at most %d characters", maxReason)
	}
	request.ID, err = s.store.CreateAccessRequest(ctx, request, maxPending)
	switch {
	case errors.Is(err, store.ErrRequestPending):
		return store.AccessRequest{}, apierr.InvalidRequest("your request for %s in %s is already waiting for a decision", target.Project, target.Environment)
	case errors.Is(err, store.ErrTooManyPending):
		return store.AccessRequest{}, apierr.New(api.CodeLimitExceeded, "you have %d requests waiting for a decision, which is the most allowed", maxPending)
	case err != nil:
		return store.AccessRequest{}, err
	}
	s.log.Info("access requested", "request", request.ID, "identity", name, "via_token", viaToken)
	s.notice.send(request.ID)
	return request, nil
}

// cleanText turns the line breaks of a form into the single character its maxlength counts.
func cleanText(text string) string {
	return strings.TrimSpace(strings.ReplaceAll(text, "\r\n", "\n"))
}

// validText refuses characters that change how the text around them is shown: control characters
// in a terminal, bidirectional ones anywhere.
func validText(text string, limit int) bool {
	return utf8.ValidString(text) && utf8.RuneCountInString(text) <= limit &&
		!strings.ContainsFunc(text, func(r rune) bool {
			return unicode.Is(unicode.Bidi_Control, r) || (unicode.IsControl(r) && r != '\n' && r != '\t')
		})
}

// Approve grants what an administrator chose of a pending request, which may be less than was
// asked for but never more.
func (s *Service) Approve(ctx context.Context, request store.AccessRequest, capabilities []api.Capability, days int, by string) error {
	if len(capabilities) == 0 {
		return apierr.InvalidRequest("choose at least one capability, or refuse the request")
	}
	project, ok := s.cfg.Projects[request.Project]
	if !ok {
		return ErrNoLongerOffered
	}
	for _, c := range capabilities {
		if !slices.Contains(request.Capabilities, c) || !Requestable(c) {
			return apierr.InvalidRequest("%s was not requested", c)
		}
		if !project.Offers(request.Environment, c) {
			return ErrNoLongerOffered
		}
	}
	if !slices.Contains(ShorterDurations(request.DurationDays), days) {
		return apierr.InvalidRequest("the access may be shorter than requested, not longer")
	}
	return s.store.ApproveAccessRequest(ctx, request, store.AccessApproval{Capabilities: capabilities, DurationDays: days, By: by, At: s.now()})
}

// ShorterDurations are the offered durations up to the requested one.
func ShorterDurations(requested int) []int {
	if requested == permanent {
		return Durations
	}
	return slices.DeleteFunc(slices.Clone(Durations), func(d int) bool { return d == permanent || d > requested })
}

func (s *Service) Refuse(ctx context.Context, id int64, reason, by string) error {
	reason = cleanText(reason)
	if reason == "" {
		return apierr.InvalidRequest("a reason is required, the person sees it")
	}
	if !validText(reason, maxRefusalSize) {
		return apierr.InvalidRequest("the reason must be plain text of at most %d characters", maxRefusalSize)
	}
	return s.store.RefuseAccessRequest(ctx, id, reason, by, s.now())
}

// Describe names the request for the audit log, without its free text.
func Describe(r store.AccessRequest) string {
	return fmt.Sprintf("access request %d: %s of %s in %s, %s", r.ID, capabilityNames(r.Capabilities), r.Project, r.Environment, DurationLabel(r.DurationDays))
}

// DurationLabel is "permanent" or a number of days.
func DurationLabel(days int) string {
	if days == permanent {
		return "permanent"
	}
	return fmt.Sprintf("%d days", days)
}

func capabilityNames(capabilities []api.Capability) string {
	names := make([]string, len(capabilities))
	for i, c := range capabilities {
		names[i] = string(c)
	}
	return strings.Join(names, ", ")
}
