package admin

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/access"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/identities"
	"github.com/contember/sonda/internal/store"
)

const decidedRequestsShown = 50

// cataloguePage lists everything a requester can ask for, by name only.
type cataloguePage struct {
	Filter  string
	Targets []catalogueRow
}

type catalogueRow struct {
	access.Target
	// URL is the request form, empty when nothing is left to ask for.
	URL     string
	Pending bool
	// Missing are configured and not granted.
	Missing []api.Capability
}

// requestForm is the form that asks for one project environment.
type requestForm struct {
	Project      string
	Environment  string
	Capabilities []requestOption
	Durations    []durationOption
	Reason       string
}

// requestOption is a capability with the services it would open today.
type requestOption struct {
	Value    string
	Label    string
	Services []string
	Checked  bool
	// Gone is set when no service configures the capability any more, so it cannot be granted.
	Gone bool
}

type durationOption struct {
	Days    int
	Label   string
	Checked bool
}

// requesterOverview loads the signed-in person's own access. Anyone without an identity or the
// requester role goes back to their usual page.
func (h *Handler) requesterOverview(w http.ResponseWriter, r *http.Request) (access.Overview, bool) {
	a := actorFrom(r.Context())
	if a.person.Identity == "" {
		redirect(w, r, "/admin/")
		return access.Overview{}, false
	}
	overview, err := h.access.Overview(r.Context(), a.person.Identity)
	if err != nil {
		h.serverError(w, err)
		return access.Overview{}, false
	}
	if !overview.Requester {
		redirect(w, r, "/admin/me")
		return access.Overview{}, false
	}
	return overview, true
}

func (h *Handler) catalogue(w http.ResponseWriter, r *http.Request) {
	overview, ok := h.requesterOverview(w, r)
	if !ok {
		return
	}
	page := cataloguePage{Filter: strings.TrimSpace(r.URL.Query().Get("q"))}
	for _, target := range overview.Targets {
		if !matchesFilter(target, page.Filter) {
			continue
		}
		row := catalogueRow{Target: target}
		for _, c := range target.Capabilities {
			if !slices.Contains(target.Granted, c) {
				row.Missing = append(row.Missing, c)
			}
		}
		row.Pending = slices.ContainsFunc(overview.Requests, func(q store.AccessRequest) bool {
			return q.Status == api.AccessPending && q.Project == target.Project && q.Environment == target.Environment
		})
		if len(target.Requestable) > 0 && !row.Pending {
			row.URL = "/admin/me/access/request?" + url.Values{"project": {target.Project}, "environment": {target.Environment}}.Encode()
		}
		page.Targets = append(page.Targets, row)
	}
	h.render(w, r, http.StatusOK, "catalogue", view{Title: "Request access", Lead: "Everything Sonda knows, by name. An administrator decides about each request.", Back: "/admin/me", Nav: "me", Data: page})
}

func matchesFilter(target access.Target, filter string) bool {
	filter = strings.ToLower(filter)
	return strings.Contains(strings.ToLower(target.Project), filter) ||
		slices.ContainsFunc(target.Services, func(s access.ServiceNames) bool { return strings.Contains(strings.ToLower(s.Name), filter) })
}

func (h *Handler) newAccessRequest(w http.ResponseWriter, r *http.Request) {
	overview, ok := h.requesterOverview(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	h.renderRequestForm(w, r, http.StatusOK, overview, api.CreateAccessRequest{Project: q.Get("project"), Environment: q.Get("environment")}, "")
}

func (h *Handler) createAccessRequest(w http.ResponseWriter, r *http.Request) {
	overview, ok := h.requesterOverview(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	days, err := strconv.Atoi(r.PostFormValue("days"))
	if err != nil {
		http.Error(w, "days must be a number", http.StatusBadRequest)
		return
	}
	asked := api.CreateAccessRequest{
		Project:      r.PostFormValue("project"),
		Environment:  r.PostFormValue("environment"),
		Capabilities: formCapabilities(r.PostForm),
		Days:         days,
		Reason:       r.PostFormValue("reason"),
	}
	// The identity comes from the session only, never from the form.
	request, err := h.access.Request(r.Context(), actorFrom(r.Context()).person.Identity, asked, false)
	if refused, ok := apierr.As(err); ok {
		h.renderRequestForm(w, r, http.StatusUnprocessableEntity, overview, asked, refused.Message)
		return
	}
	if err != nil {
		h.serverError(w, err)
		return
	}
	noteDetail(r, access.Describe(request))
	redirect(w, r, "/admin/me")
}

func formCapabilities(form url.Values) []api.Capability {
	var capabilities []api.Capability
	for _, value := range form["capability"] {
		if c := api.Capability(value); !slices.Contains(capabilities, c) {
			capabilities = append(capabilities, c)
		}
	}
	return capabilities
}

func (h *Handler) renderRequestForm(w http.ResponseWriter, r *http.Request, status int, overview access.Overview, asked api.CreateAccessRequest, message string) {
	i := slices.IndexFunc(overview.Targets, func(t access.Target) bool { return t.Project == asked.Project && t.Environment == asked.Environment })
	if i < 0 {
		redirect(w, r, "/admin/me/access")
		return
	}
	target := overview.Targets[i]
	form := requestForm{Project: target.Project, Environment: target.Environment, Reason: asked.Reason, Durations: durationOptions(access.Durations, asked.Days)}
	for _, c := range target.Requestable {
		form.Capabilities = append(form.Capabilities, requestOption{Value: string(c), Label: capabilityLabel(c), Services: opens(target, c), Checked: slices.Contains(asked.Capabilities, c)})
	}
	h.render(w, r, status, "request-form", view{Title: "Request " + target.Project + " in " + target.Environment, Lead: "An administrator reads your reason and decides.", Back: "/admin/me/access", Nav: "me", Error: message, Data: form})
}

// opens lists the services of the target that configure the capability.
func opens(target access.Target, c api.Capability) []string {
	var services []string
	for _, svc := range target.Services {
		if slices.Contains(svc.Capabilities, c) {
			services = append(services, svc.Name)
		}
	}
	return services
}

func durationOptions(days []int, checked int) []durationOption {
	options := make([]durationOption, len(days))
	for i, d := range days {
		options[i] = durationOption{Days: d, Label: access.DurationLabel(d), Checked: d == checked}
	}
	return options
}

type requestsPage struct {
	Pending []store.AccessRequest
	Decided []store.AccessRequest
}

func (h *Handler) listRequests(w http.ResponseWriter, r *http.Request) {
	pending, err := h.store.PendingAccessRequests(r.Context())
	if err != nil {
		h.serverError(w, err)
		return
	}
	decided, err := h.store.DecidedAccessRequests(r.Context(), decidedRequestsShown)
	if err != nil {
		h.serverError(w, err)
		return
	}
	h.render(w, r, http.StatusOK, "requests", view{Title: "Requests", Lead: "Access people asked for. Approving grants it at once.", Nav: "requests", Data: requestsPage{Pending: pending, Decided: decided}})
}

// requestPage is one request with the forms that decide it.
type requestPage struct {
	store.AccessRequest
	Pending      bool
	Capabilities []requestOption
	Durations    []durationOption
	Refusal      string
}

// getRequest loads the request named in the path, or answers the request itself.
func (h *Handler) getRequest(w http.ResponseWriter, r *http.Request) (store.AccessRequest, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return store.AccessRequest{}, false
	}
	request, err := h.store.AccessRequest(r.Context(), id)
	if errors.Is(err, store.ErrRequestNotFound) {
		http.NotFound(w, r)
		return store.AccessRequest{}, false
	}
	if err != nil {
		h.serverError(w, err)
		return store.AccessRequest{}, false
	}
	return request, true
}

func (h *Handler) showRequest(w http.ResponseWriter, r *http.Request) {
	request, ok := h.getRequest(w, r)
	if !ok {
		return
	}
	h.renderRequest(w, r, http.StatusOK, request, request.Capabilities, request.DurationDays, "")
}

func (h *Handler) renderRequest(w http.ResponseWriter, r *http.Request, status int, request store.AccessRequest, checked []api.Capability, days int, message string) {
	page := requestPage{
		AccessRequest: request,
		Pending:       request.Status == api.AccessPending,
		Durations:     durationOptions(access.ShorterDurations(request.DurationDays), days),
		Refusal:       request.Refusal,
	}
	if page.Pending {
		page.Refusal = r.PostFormValue("refusal")
	}
	target := access.Target{}
	for _, t := range h.access.Targets(nil, nil, true) {
		if t.Project == request.Project && t.Environment == request.Environment {
			target = t
		}
	}
	for _, c := range request.Capabilities {
		services := opens(target, c)
		page.Capabilities = append(page.Capabilities, requestOption{
			Value: string(c), Label: capabilityLabel(c), Services: services,
			Checked: len(services) > 0 && slices.Contains(checked, c), Gone: len(services) == 0,
		})
	}
	title := request.Project + " in " + request.Environment + " for " + request.Identity
	h.render(w, r, status, "request", view{Title: title, Back: "/admin/requests", Nav: "requests", Error: message, Data: page})
}

func (h *Handler) approveRequest(w http.ResponseWriter, r *http.Request) {
	request, ok := h.getRequest(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	days, err := strconv.Atoi(r.PostFormValue("days"))
	if err != nil {
		http.Error(w, "days must be a number", http.StatusBadRequest)
		return
	}
	capabilities := formCapabilities(r.PostForm)
	err = h.access.Approve(r.Context(), request, capabilities, days, actorFrom(r.Context()).auditIdentity())
	if err == nil {
		approved := request
		approved.Capabilities, approved.DurationDays = capabilities, days
		noteDetail(r, "approved for "+request.Identity+": "+access.Describe(approved))
		h.log.Info("access request approved", "request", request.ID, "identity", request.Identity)
	}
	h.decided(w, r, request.ID, capabilities, days, err)
}

func (h *Handler) refuseRequest(w http.ResponseWriter, r *http.Request) {
	request, ok := h.getRequest(w, r)
	if !ok {
		return
	}
	err := h.access.Refuse(r.Context(), request.ID, r.PostFormValue("refusal"), actorFrom(r.Context()).auditIdentity())
	if err == nil {
		noteDetail(r, "refused for "+request.Identity+": "+access.Describe(request))
		h.log.Info("access request refused", "request", request.ID, "identity", request.Identity)
	}
	h.decided(w, r, request.ID, request.Capabilities, request.DurationDays, err)
}

// decided goes back to the list, or shows the request again with what stopped the decision.
func (h *Handler) decided(w http.ResponseWriter, r *http.Request, id int64, checked []api.Capability, days int, err error) {
	if err == nil {
		redirect(w, r, "/admin/requests")
		return
	}
	var message string
	refused, isRefused := apierr.As(err)
	switch {
	case isRefused:
		message = refused.Message
	case errors.Is(err, store.ErrRequestDecided):
		message = "Somebody already decided this request."
	case errors.Is(err, access.ErrNoLongerOffered):
		message = "No service of the project configures one of the chosen capabilities any more. Leave it out, or refuse the request."
	case errors.Is(err, identities.ErrNotFound):
		http.NotFound(w, r)
		return
	default:
		h.serverError(w, err)
		return
	}
	// Read again: another administrator may have decided it meanwhile.
	request, getErr := h.store.AccessRequest(r.Context(), id)
	if getErr != nil {
		h.serverError(w, getErr)
		return
	}
	h.renderRequest(w, r, http.StatusUnprocessableEntity, request, checked, days, message)
}

// setRequester gives or takes the role that sees the names of the whole catalogue.
func (h *Handler) setRequester(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	requester := r.PostFormValue("requester") == "on"
	err := h.store.SetRequester(r.Context(), name, requester)
	if errors.Is(err, identities.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		h.serverError(w, err)
		return
	}
	if requester {
		noteDetail(r, "requester role given to "+name)
	} else {
		noteDetail(r, "requester role taken from "+name)
	}
	h.log.Info("identity requester role changed", "identity", name, "requester", requester)
	redirect(w, r, "/admin/identities/"+name)
}

func (h *Handler) endTimedGrant(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	g, err := parseGrantValue(r.PostFormValue("grant"))
	if err != nil {
		http.Error(w, "invalid grant", http.StatusBadRequest)
		return
	}
	err = h.store.EndTimedGrant(r.Context(), name, g)
	if errors.Is(err, identities.ErrNotFound) {
		// It ended since the page was shown.
		redirect(w, r, "/admin/identities/"+name)
		return
	}
	if err != nil {
		h.serverError(w, err)
		return
	}
	noteDetail(r, "ended "+grantName(g)+" for "+name)
	h.log.Info("identity timed grant ended", "identity", name)
	redirect(w, r, "/admin/identities/"+name)
}

// timedGrant is a timed grant as the pages show it.
type timedGrant struct {
	Name   string
	Value  string
	EndsAt string
}

func timedGrants(identity identities.Identity) []timedGrant {
	list := make([]timedGrant, 0, len(identity.TimedGrants))
	for _, g := range identity.TimedGrants {
		list = append(list, timedGrant{Name: string(g.Capability) + " of " + g.Project + " in " + g.Environment, Value: grantValue(g.Grant), EndsAt: g.ExpiresAt.UTC().Format("2006-01-02 15:04") + " UTC"})
	}
	return list
}
