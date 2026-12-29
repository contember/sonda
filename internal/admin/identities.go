package admin

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/prometheus/common/model"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/config"
	"github.com/contember/sonda/internal/identities"
	"github.com/contember/sonda/internal/store"
	"github.com/contember/sonda/internal/token"
)

type identityRow struct {
	Name string
	// Person is set when a person signs in as the identity.
	Person    *store.Person
	CreatedAt time.Time
	Access    accessSummary
	Limits    []string
}

// grantSummary is the capabilities an identity has in one target, e.g. a service environment.
type grantSummary struct {
	Target       string
	Capabilities []string
}

func (h *Handler) listIdentities(w http.ResponseWriter, r *http.Request) {
	list, err := h.identities.List(r.Context())
	if err != nil {
		h.serverError(w, err)
		return
	}
	people, err := h.people(r)
	if err != nil {
		h.serverError(w, err)
		return
	}
	rows := make([]identityRow, 0, len(list))
	for _, identity := range list {
		rows = append(rows, identityRow{
			Name:      identity.Name,
			Person:    people[identity.Name],
			CreatedAt: identity.CreatedAt,
			Access:    h.accessSummary(identity.ActiveGrants()),
			Limits:    summarizeLimits(identity.Limits),
		})
	}
	h.render(w, r, http.StatusOK, "identities", view{Title: "Identities", Lead: "Agents and the services they may query. Changes apply to the next request.", Nav: "identities", Data: rows})
}

// identityPage is the model of the create page and of an identity's page.
type identityPage struct {
	IsNew bool
	Name  string
	// NameError is shown at the name field of the create page.
	NameError string
	// Fields add a project grant; on the create page they are the first grant.
	Fields      ruleFields
	FieldsError string
	Grants      grantsView
	// Access is what all grants open today, by service environment.
	Access []grantSummary
	// DataOptions are the service environments whose data can still be granted.
	DataOptions []dataGrant
	Handshake   string
	// Dashboards is the dashboards grant's value, empty when no grafana source is configured.
	Dashboards  string
	Limits      []limitField
	LimitsError string
	// SignIn is set when people sign in through admin.oauth and can be linked to an identity.
	SignIn bool
	// Person is the person linked to the identity, if any.
	Person *store.Person
	// Tokens are those the person approved for the command line tool.
	Tokens tokenList
	// Requester is the role that sees the names of the whole catalogue and may request access.
	Requester bool
	// Timed are the grants that end by themselves.
	Timed []timedGrant
	// SignInAgainURL is set when the sign-in is too old to create a token or link a person.
	SignInAgainURL string
}

// ruleFields are the project, environment and capabilities of a grant being added.
type ruleFields struct {
	// URL is the page requested again with the chosen values, to offer what they allow.
	URL          string
	Projects     []string
	Project      string
	Environments []string
	Environment  string
	Capabilities []capabilityOption
	// Reach lists the service environments the chosen project and environment reach today.
	Reach []string
}

// ShownReach are the first service environments of Reach.
func (f ruleFields) ShownReach() []string {
	return f.Reach[:min(len(f.Reach), shownProjects)]
}

// OtherReach counts the service environments ShownReach leaves out.
func (f ruleFields) OtherReach() int {
	return max(len(f.Reach)-shownProjects, 0)
}

type capabilityOption struct {
	Value   string
	Label   string
	Offered bool
	Checked bool
}

// ruleEdit is the model of the page that edits one grant rule.
type ruleEdit struct {
	Identity     string
	Rule         grantRule
	Projects     []projectOption
	Capabilities []capabilityOption
}

// OtherProjects are the offered projects the rule does not name.
func (e ruleEdit) OtherProjects() []projectOption {
	return slices.DeleteFunc(slices.Clone(e.Projects), func(p projectOption) bool { return p.Checked })
}

type projectOption struct {
	Name    string
	Checked bool
}

type limitField struct {
	Name    string
	Label   string
	Value   string
	Default string
}

func (h *Handler) newIdentity(w http.ResponseWriter, r *http.Request) {
	page := identityPage{IsNew: true, Fields: h.ruleFields("/admin/identities/new", r.URL.Query()), SignInAgainURL: h.signInAgainURL(actorFrom(r.Context()))}
	h.render(w, r, http.StatusOK, "identity", view{Title: "New identity", Back: "/admin/identities", Nav: "identities", Data: page})
}

func (h *Handler) createIdentity(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	name := strings.TrimSpace(r.PostFormValue("name"))
	page := identityPage{IsNew: true, Name: name, Fields: h.ruleFields("/admin/identities/new", r.PostForm), SignInAgainURL: h.signInAgainURL(actorFrom(r.Context()))}
	if page.SignInAgainURL != "" {
		h.render(w, r, http.StatusUnprocessableEntity, "identity", view{Title: "New identity", Back: "/admin/identities", Nav: "identities", Error: signInTooOld, Data: page})
		return
	}
	grants, err := h.parseGrants(r.PostForm)
	if err == nil && len(grants) == 0 {
		err = errNoGrant
	}
	if err != nil {
		page.FieldsError = err.Error()
	}
	if err := identities.ValidateName(name); err != nil {
		page.NameError = err.Error()
	}
	if page.FieldsError != "" || page.NameError != "" {
		h.render(w, r, http.StatusUnprocessableEntity, "identity", view{Title: "New identity", Back: "/admin/identities", Nav: "identities", Data: page})
		return
	}
	secret, hash := token.New()
	err = h.identities.Create(r.Context(), identities.Identity{
		Name:        name,
		TokenSHA256: hash,
		Grants:      grants,
		CreatedAt:   h.now(),
	})
	if errors.Is(err, identities.ErrExists) {
		page.NameError = fmt.Sprintf("identity %q already exists", name)
		h.render(w, r, http.StatusUnprocessableEntity, "identity", view{Title: "New identity", Back: "/admin/identities", Nav: "identities", Data: page})
		return
	}
	if err != nil {
		h.serverError(w, err)
		return
	}
	noteDetail(r, "created "+name+"\n"+grantChanges(nil, nil, grants))
	h.log.Info("identity created", "identity", name)
	h.renderToken(w, r, name, secret, false)
}

var errNoGrant = errors.New("choose a project, an environment and at least one capability")

func (h *Handler) editIdentity(w http.ResponseWriter, r *http.Request) {
	identity, ok := h.getIdentity(w, r)
	if !ok {
		return
	}
	page, err := h.identityPage(r, identity, r.URL.Query())
	if err != nil {
		h.serverError(w, err)
		return
	}
	h.renderIdentity(w, r, http.StatusOK, page, "")
}

// getIdentity loads the identity named in the path, or answers the request itself.
func (h *Handler) getIdentity(w http.ResponseWriter, r *http.Request) (identities.Identity, bool) {
	identity, err := h.identities.Get(r.Context(), r.PathValue("name"))
	if errors.Is(err, identities.ErrNotFound) {
		http.NotFound(w, r)
		return identity, false
	}
	if err != nil {
		h.serverError(w, err)
		return identity, false
	}
	return identity, true
}

// identityPage builds the page of an existing identity; fields prefill the add form.
func (h *Handler) identityPage(r *http.Request, identity identities.Identity, fields url.Values) (identityPage, error) {
	page := identityPage{
		Name:           identity.Name,
		Fields:         h.ruleFields("/admin/identities/"+identity.Name, fields),
		Grants:         h.grantsView(identity.Grants),
		Access:         h.coverage(identity.ActiveGrants()),
		Limits:         h.limitFields(identity.Limits),
		SignIn:         h.signin != nil,
		Timed:          timedGrants(identity),
		SignInAgainURL: h.signInAgainURL(actorFrom(r.Context())),
	}
	var err error
	if page.Requester, err = h.store.IsRequester(r.Context(), identity.Name); err != nil {
		return page, err
	}
	for i := range page.Grants.Rules {
		page.Grants.Rules[i].EditURL = "/admin/identities/" + identity.Name + "/grants/edit?" + page.Grants.Rules[i].EditQuery()
	}
	page.Handshake = grantValue(identities.Grant{Capability: api.CapabilityHandshake})
	if dashboards := (identities.Grant{Capability: api.CapabilityDashboards}); h.configured(dashboards) {
		page.Dashboards = grantValue(dashboards)
	}
	for _, svcName := range sortedKeys(h.cfg.Services) {
		svc := h.cfg.Services[svcName]
		for _, envName := range sortedKeys(svc.Environments) {
			g := identities.Grant{Service: svcName, Environment: envName, Capability: api.CapabilityData}
			if slices.Contains(svc.Environments[envName].Capabilities(), api.CapabilityData) && !slices.Contains(identity.Grants, g) {
				page.DataOptions = append(page.DataOptions, dataGrant{Project: svc.Project.Name, Service: svcName, Environment: envName, Value: grantValue(g)})
			}
		}
	}
	// Shown without admin.oauth too: the tokens keep working when it is removed.
	page.Tokens.EndURL = "/admin/identities/" + identity.Name + "/tokens/end"
	if page.Tokens.Tokens, err = h.store.Tokens(r.Context(), identity.Name); err != nil {
		return page, err
	}
	if h.signin == nil {
		return page, nil
	}
	person, err := h.store.PersonByIdentity(r.Context(), identity.Name)
	if errors.Is(err, store.ErrPersonNotFound) {
		return page, nil
	}
	page.Person = &person
	return page, err
}

func (h *Handler) renderIdentity(w http.ResponseWriter, r *http.Request, status int, page identityPage, message string) {
	lead := fmt.Sprintf("Opens %d service %s today.", len(page.Access), plural(len(page.Access), "environment", "environments"))
	h.render(w, r, status, "identity", view{Title: page.Name, Lead: lead, Back: "/admin/identities", Nav: "identities", Error: message, Data: page})
}

// changeGrants removes the posted grants of an identity and adds the posted ones, so one form
// adds, edits or removes a rule. The store applies both at once and keeps every other grant.
func (h *Handler) changeGrants(w http.ResponseWriter, r *http.Request) {
	identity, ok := h.getIdentity(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	added, err := h.parseGrants(r.PostForm)
	var removed []identities.Grant
	for _, value := range r.PostForm["remove"] {
		g, parseErr := parseGrantValue(value)
		if parseErr != nil {
			err = errors.Join(err, fmt.Errorf("invalid grant %q", value))
			continue
		}
		removed = append(removed, g)
	}
	if err == nil && len(added) == 0 && len(removed) == 0 {
		err = errNoGrant
	}
	var before []identities.Grant
	if err == nil {
		before, err = h.identities.ChangeGrants(r.Context(), identity.Name, removed, added)
		if errors.Is(err, identities.ErrNotFound) {
			http.NotFound(w, r)
			return
		}
		if err != nil && !errors.Is(err, identities.ErrNoGrants) {
			h.serverError(w, err)
			return
		}
	}
	if err != nil {
		h.renderGrantsError(w, r, identity, err)
		return
	}
	noteDetail(r, grantChanges(before, removed, added))
	h.log.Info("identity grants changed", "identity", identity.Name, "added", len(added), "removed", len(removed))
	redirect(w, r, "/admin/identities/"+identity.Name)
}

// renderGrantsError shows the error at the form that was posted, with what was posted.
func (h *Handler) renderGrantsError(w http.ResponseWriter, r *http.Request, identity identities.Identity, err error) {
	if r.PostFormValue("form") == "edit" {
		if rule, ok := postedRule(r.PostForm); ok {
			h.renderRuleEdit(w, r, http.StatusUnprocessableEntity, identity.Name, rule, r.PostForm, err.Error())
			return
		}
	}
	fields := url.Values{}
	if r.PostFormValue("form") == "add" {
		fields = r.PostForm
	}
	page, pageErr := h.identityPage(r, identity, fields)
	if pageErr != nil {
		h.serverError(w, pageErr)
		return
	}
	if r.PostFormValue("form") == "add" {
		page.FieldsError = err.Error()
		h.renderIdentity(w, r, http.StatusUnprocessableEntity, page, "")
		return
	}
	h.renderIdentity(w, r, http.StatusUnprocessableEntity, page, err.Error())
}

func (h *Handler) editRule(w http.ResponseWriter, r *http.Request) {
	identity, ok := h.getIdentity(w, r)
	if !ok {
		return
	}
	rule, ok := findRule(h.grantsView(identity.Grants), r.URL.RawQuery)
	if !ok {
		// The rule changed since the page that links here was shown.
		redirect(w, r, "/admin/identities/"+identity.Name)
		return
	}
	h.renderRuleEdit(w, r, http.StatusOK, identity.Name, rule, nil, "")
}

// renderRuleEdit shows the rule's projects and capabilities, checked as posted or, without a
// post, as stored.
func (h *Handler) renderRuleEdit(w http.ResponseWriter, r *http.Request, status int, name string, rule grantRule, posted url.Values, message string) {
	checkedProjects, checkedCaps := rule.Projects, make([]string, 0, len(rule.Capabilities))
	for _, c := range rule.Capabilities {
		checkedCaps = append(checkedCaps, string(c))
	}
	if posted != nil {
		checkedProjects, checkedCaps = posted["project"], posted["capability"]
	}
	page := ruleEdit{Identity: name, Rule: rule}
	if !rule.AnyProject {
		for _, p := range sortedKeys(h.cfg.Projects) {
			if rule.Environment == identities.Wildcard || slices.Contains(h.environments(p), rule.Environment) || slices.Contains(rule.Projects, p) {
				page.Projects = append(page.Projects, projectOption{Name: p, Checked: slices.Contains(checkedProjects, p)})
			}
		}
	}
	for _, c := range projectCapabilities() {
		page.Capabilities = append(page.Capabilities, capabilityOption{Value: string(c), Label: capabilityLabel(c), Offered: true, Checked: slices.Contains(checkedCaps, string(c))})
	}
	h.render(w, r, status, "grant-edit", view{Title: "Edit grant", Lead: "Of " + name + ": " + rule.Description() + ".", Back: "/admin/identities/" + name, Nav: "identities", Error: message, Data: page})
}

// postedRule is the rule an edit form was opened for, read from the grants it posts to remove.
// The stored rule may have gained projects since; showing those would make the next save remove
// grants the editor never saw.
func postedRule(form url.Values) (grantRule, bool) {
	rule := grantRule{Environment: form.Get("environment"), Values: form["remove"]}
	for _, value := range rule.Values {
		g, err := parseGrantValue(value)
		if err != nil || g.Service != "" || identities.ServerWide(g.Capability) || g.Environment != rule.Environment {
			return grantRule{}, false
		}
		if g.Project == identities.Wildcard {
			rule.AnyProject = true
		} else if !slices.Contains(rule.Projects, g.Project) {
			rule.Projects = append(rule.Projects, g.Project)
		}
		if !slices.Contains(rule.Capabilities, g.Capability) {
			rule.Capabilities = append(rule.Capabilities, g.Capability)
		}
	}
	sort.Strings(rule.Projects)
	sortCapabilities(rule.Capabilities)
	return rule, len(rule.Values) > 0 && rule.AnyProject != (len(rule.Projects) > 0)
}

// findRule finds the rule that grantRule.EditQuery identifies.
func findRule(v grantsView, query string) (grantRule, bool) {
	q, err := url.ParseQuery(query)
	if err != nil {
		return grantRule{}, false
	}
	caps := make([]api.Capability, 0, len(q["c"]))
	for _, c := range q["c"] {
		caps = append(caps, api.Capability(c))
	}
	sortCapabilities(caps)
	i := slices.IndexFunc(v.Rules, func(r grantRule) bool { return r.matches(q.Get("p") == identities.Wildcard, q.Get("e"), caps) })
	if i < 0 {
		return grantRule{}, false
	}
	return v.Rules[i], true
}

func (h *Handler) updateLimits(w http.ResponseWriter, r *http.Request) {
	identity, ok := h.getIdentity(w, r)
	if !ok {
		return
	}
	limits, err := parseLimits(r)
	if err != nil {
		page, pageErr := h.identityPage(r, identity, nil)
		if pageErr != nil {
			h.serverError(w, pageErr)
			return
		}
		page.Limits = h.limitFields(limits)
		page.LimitsError = err.Error()
		h.renderIdentity(w, r, http.StatusUnprocessableEntity, page, "")
		return
	}
	before, err := h.identities.SetLimits(r.Context(), identity.Name, limits)
	if errors.Is(err, identities.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		h.serverError(w, err)
		return
	}
	noteDetail(r, "limits: "+describeLimits(before)+" → "+describeLimits(limits))
	h.log.Info("identity limits changed", "identity", identity.Name)
	redirect(w, r, "/admin/identities/"+identity.Name)
}

func (h *Handler) rotateToken(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !h.signedInRecently(actorFrom(r.Context())) {
		h.renderIdentityError(w, r, name, errors.New(signInTooOld))
		return
	}
	h.replaceToken(w, r, name, false)
}

// replaceToken ends the identity's token and shows the new one; own when a person did it for
// their own identity.
func (h *Handler) replaceToken(w http.ResponseWriter, r *http.Request, name string, own bool) {
	secret, hash := token.New()
	err := h.identities.SetTokenHash(r.Context(), name, hash)
	if errors.Is(err, identities.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		h.serverError(w, err)
		return
	}
	h.log.Info("identity token rotated", "identity", name, "own", own)
	h.renderToken(w, r, name, secret, own)
}

func (h *Handler) deleteIdentity(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	err := h.identities.Delete(r.Context(), name)
	if err != nil && !errors.Is(err, identities.ErrNotFound) {
		h.serverError(w, err)
		return
	}
	h.log.Info("identity deleted", "identity", name)
	redirect(w, r, "/admin/identities")
}

type tokenPage struct {
	Name  string
	Token string
	URL   string
	// Own is set when the reader created the token for themselves.
	Own bool
}

// renderToken shows the token once; only its hash is stored.
func (h *Handler) renderToken(w http.ResponseWriter, r *http.Request, name, secret string, own bool) {
	scheme := "http"
	if isHTTPS(r) {
		scheme = "https"
	}
	page := tokenPage{Name: name, Token: secret, URL: scheme + "://" + r.Host, Own: own}
	// Keep the form's URL; the POST-only action URL would fail on reload.
	w.Header().Set("HX-Push-Url", "false")
	v := view{Title: "Token for " + name, Back: "/admin/identities", Nav: "identities", Data: page}
	if own {
		v.Title, v.Back, v.Nav = "Your token", "/admin/me", "me"
	}
	h.render(w, r, http.StatusOK, "token", v)
}

// people maps identity names to the people linked to them.
func (h *Handler) people(r *http.Request) (map[string]*store.Person, error) {
	list, err := h.store.People(r.Context())
	people := map[string]*store.Person{}
	for i := range list {
		people[list[i].Identity] = &list[i]
	}
	return people, err
}

// ruleFields offers the projects, the environments of the chosen project and the capabilities
// it configures there. A wildcard can always be chosen: it also covers what is added later.
func (h *Handler) ruleFields(pageURL string, chosen url.Values) ruleFields {
	f := ruleFields{URL: pageURL, Projects: sortedKeys(h.cfg.Projects)}
	if p := chosen.Get("project"); p == identities.Wildcard || h.cfg.Projects[p] != nil {
		f.Project = p
	}
	f.Environments = h.environments(f.Project)
	if env := chosen.Get("environment"); env == identities.Wildcard || slices.Contains(f.Environments, env) {
		f.Environment = env
	}
	if f.Environment == "" && f.Project != "" && f.Project != identities.Wildcard && len(f.Environments) == 1 {
		f.Environment = f.Environments[0]
	}
	exact := f.Project != "" && f.Project != identities.Wildcard && f.Environment != "" && f.Environment != identities.Wildcard
	for _, c := range projectCapabilities() {
		offered := !exact || c == identities.AnyCapability || h.cfg.Projects[f.Project].Offers(f.Environment, c)
		f.Capabilities = append(f.Capabilities, capabilityOption{Value: string(c), Label: capabilityLabel(c), Offered: offered, Checked: offered && slices.Contains(chosen["capability"], string(c))})
	}
	if f.Project != "" && f.Environment != "" {
		for _, svcName := range sortedKeys(h.cfg.Services) {
			svc := h.cfg.Services[svcName]
			if f.Project != identities.Wildcard && svc.Project.Name != f.Project {
				continue
			}
			for _, envName := range sortedKeys(svc.Environments) {
				if f.Environment == identities.Wildcard || envName == f.Environment {
					f.Reach = append(f.Reach, svcName+" / "+envName)
				}
			}
		}
	}
	return f
}

// environments lists the environments of the project's services, or of all services for no
// project or the * project.
func (h *Handler) environments(project string) []string {
	envs := map[string]bool{}
	for _, svc := range h.cfg.Services {
		if project == "" || project == identities.Wildcard || svc.Project.Name == project {
			for env := range svc.Environments {
				envs[env] = true
			}
		}
	}
	return sortedKeys(envs)
}

// projectCapabilities are the capabilities a project grant may name, the wildcard last.
func projectCapabilities() []api.Capability {
	var caps []api.Capability
	for _, c := range api.Capabilities {
		if !identities.PerService(c) {
			caps = append(caps, c)
		}
	}
	return append(caps, identities.AnyCapability)
}

func capabilityLabel(c api.Capability) string {
	if c == identities.AnyCapability {
		return "* every capability except data, audit and costs"
	}
	return string(c)
}

// parseGrants reads the grants a form adds: a project grant rule, whose project, environment
// and capabilities expand to one grant per project and capability, and encoded grants.
func (h *Handler) parseGrants(form url.Values) ([]identities.Grant, error) {
	var errs []error
	var grants []identities.Grant
	add := func(g identities.Grant) {
		if !slices.Contains(grants, g) {
			grants = append(grants, g)
		}
	}
	projects := slices.DeleteFunc(slices.Clone(form["project"]), func(p string) bool { return p == "" })
	env := form.Get("environment")
	if len(projects) > 0 || env != "" || len(form["capability"]) > 0 {
		var caps []api.Capability
		for _, raw := range form["capability"] {
			c, err := identities.ParseCapability(raw)
			if err != nil || identities.PerService(c) || identities.ServerWide(c) {
				errs = append(errs, fmt.Errorf("invalid capability %q", raw))
				continue
			}
			caps = append(caps, c)
		}
		switch {
		case len(projects) == 0:
			errs = append(errs, errors.New("choose a project"))
		case env == "":
			errs = append(errs, errors.New("choose an environment"))
		case len(caps) == 0 && len(errs) == 0:
			errs = append(errs, errors.New("tick at least one capability"))
		}
		unconfigured := map[api.Capability][]string{}
		for _, p := range projects {
			if p != identities.Wildcard && h.cfg.Projects[p] == nil {
				errs = append(errs, fmt.Errorf("unknown project %q", p))
				continue
			}
			if env == "" {
				continue
			}
			for _, c := range caps {
				g := identities.Grant{Project: p, Environment: env, Capability: c}
				if !h.configured(g) {
					unconfigured[c] = append(unconfigured[c], p)
					continue
				}
				add(g)
			}
		}
		for _, c := range caps {
			if ps := unconfigured[c]; len(ps) > 0 {
				errs = append(errs, fmt.Errorf("%s is not configured in %s of %s", capabilityWords(c), env, strings.Join(ps, ", ")))
			}
		}
	}
	for _, value := range form["grant"] {
		g, err := parseGrantValue(value)
		if err != nil || !h.configured(g) {
			errs = append(errs, fmt.Errorf("invalid grant %q", value))
			continue
		}
		add(g)
	}
	return grants, errors.Join(errs...)
}

func parseLimits(r *http.Request) (identities.LimitOverrides, error) {
	if err := r.ParseForm(); err != nil {
		return identities.LimitOverrides{}, err
	}
	var errs []error
	limits := identities.LimitOverrides{
		MaxRange:          parseDuration(r, "max_range", &errs),
		MaxLogLines:       parsePositive(r, "max_log_lines", &errs),
		MaxResponseBytes:  parsePositive(r, "max_response_bytes", &errs),
		QueryTimeout:      parseDuration(r, "query_timeout", &errs),
		ConcurrentQueries: parsePositive(r, "concurrent_queries", &errs),
		RequestsPerMinute: parsePositive(r, "requests_per_minute", &errs),
		MaxMetricPoints:   parsePositive(r, "max_metric_points", &errs),
	}
	if p := limits.MaxMetricPoints; p != nil && *p > config.MetricPointsCeiling {
		errs = append(errs, fmt.Errorf("max_metric_points: must be at most %d, the most points per series Prometheus and Loki answer", config.MetricPointsCeiling))
		limits.MaxMetricPoints = nil
	}
	return limits, errors.Join(errs...)
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// configured reports whether the grant points at a configured capability. Grants for
// anything else would have no effect. A wildcard grant must name configured values in its
// other positions; what it matches may be configured later.
func (h *Handler) configured(g identities.Grant) bool {
	if !g.Valid() {
		return false
	}
	if g.Capability == api.CapabilityDashboards {
		for _, src := range h.cfg.Sources {
			if src.Type == config.SourceGrafana {
				return true
			}
		}
		return false
	}
	if identities.ServerWide(g.Capability) {
		return true
	}
	if identities.PerService(g.Capability) {
		svc, ok := h.cfg.Services[g.Service]
		if !ok {
			return false
		}
		env, ok := svc.Environments[g.Environment]
		return ok && slices.Contains(env.Capabilities(), g.Capability)
	}
	if !g.HasWildcard() {
		project, ok := h.cfg.Projects[g.Project]
		return ok && project.Offers(g.Environment, g.Capability)
	}
	if _, ok := h.cfg.Projects[g.Project]; !ok && g.Project != identities.Wildcard {
		return false
	}
	if g.Environment == identities.Wildcard {
		return true
	}
	for _, svc := range h.cfg.Services {
		if _, ok := svc.Environments[g.Environment]; ok && (g.Project == identities.Wildcard || svc.Project.Name == g.Project) {
			return true
		}
	}
	return false
}

// grantTarget names what a grant covers: its project, its service for a per-service grant, or
// public hosts or Grafana dashboards for a server-wide grant.
func grantTarget(g identities.Grant) string {
	if g.Capability == api.CapabilityDashboards {
		return "Grafana dashboards"
	}
	if identities.ServerWide(g.Capability) {
		return "public hosts"
	}
	if g.Service != "" {
		return "service " + g.Service
	}
	return g.Project
}

// grantName shows a grant as target / environment / capability, e.g. "shop / * / metrics".
func grantName(g identities.Grant) string {
	if identities.ServerWide(g.Capability) {
		return grantTarget(g) + " / " + string(g.Capability)
	}
	return grantTarget(g) + " / " + g.Environment + " / " + string(g.Capability)
}

// grantChanges says for the audit log what removing and then adding grants changed in before; an
// edit posts the whole rule in both lists.
func grantChanges(before, removed, added []identities.Grant) string {
	after := slices.DeleteFunc(slices.Clone(before), func(g identities.Grant) bool { return slices.Contains(removed, g) })
	for _, g := range added {
		if !slices.Contains(after, g) {
			after = append(after, g)
		}
	}
	var changes []string
	for _, g := range before {
		if !slices.Contains(after, g) {
			changes = append(changes, "removed "+grantName(g))
		}
	}
	for _, g := range after {
		if !slices.Contains(before, g) {
			changes = append(changes, "added "+grantName(g))
		}
	}
	if len(changes) == 0 {
		return "no grant changed"
	}
	return strings.Join(changes, "\n")
}

// grantValue encodes a grant as a checkbox value. Names come from the config and may contain
// any character, so they are URL-encoded.
func grantValue(g identities.Grant) string {
	if identities.ServerWide(g.Capability) {
		return url.Values{"c": {string(g.Capability)}}.Encode()
	}
	v := url.Values{"e": {g.Environment}, "c": {string(g.Capability)}}
	if g.Service != "" {
		v.Set("s", g.Service)
	} else {
		v.Set("p", g.Project)
	}
	return v.Encode()
}

func parseGrantValue(value string) (identities.Grant, error) {
	q, err := url.ParseQuery(value)
	if err != nil {
		return identities.Grant{}, err
	}
	capability, err := identities.ParseCapability(q.Get("c"))
	if err != nil {
		return identities.Grant{}, err
	}
	return identities.Grant{Project: q.Get("p"), Service: q.Get("s"), Environment: q.Get("e"), Capability: capability}, nil
}

func (h *Handler) limitFields(o identities.LimitOverrides) []limitField {
	d := h.cfg.Limits
	return []limitField{
		{Name: "max_range", Label: "Max time range", Value: formatDuration(o.MaxRange), Default: model.Duration(d.MaxRange).String()},
		{Name: "max_log_lines", Label: "Max log lines", Value: formatInt(o.MaxLogLines), Default: strconv.Itoa(d.MaxLogLines)},
		{Name: "max_response_bytes", Label: "Max response bytes", Value: formatInt(o.MaxResponseBytes), Default: strconv.Itoa(d.MaxResponseBytes)},
		{Name: "query_timeout", Label: "Query timeout", Value: formatDuration(o.QueryTimeout), Default: model.Duration(d.QueryTimeout).String()},
		{Name: "concurrent_queries", Label: "Concurrent queries", Value: formatInt(o.ConcurrentQueries), Default: strconv.Itoa(d.ConcurrentQueries)},
		{Name: "requests_per_minute", Label: "Requests per minute", Value: formatInt(o.RequestsPerMinute), Default: strconv.Itoa(d.RequestsPerMinute)},
		{Name: "max_metric_points", Label: "Max points per series", Value: formatInt(o.MaxMetricPoints), Default: strconv.Itoa(d.MaxMetricPoints)},
	}
}

func parseDuration(r *http.Request, field string, errs *[]error) *time.Duration {
	raw := strings.TrimSpace(r.PostFormValue(field))
	if raw == "" {
		return nil
	}
	d, err := model.ParseDuration(raw)
	if err != nil || d <= 0 {
		*errs = append(*errs, fmt.Errorf("%s: invalid duration %q, e.g. 30s, 6h or 7d", field, raw))
		return nil
	}
	value := time.Duration(d)
	return &value
}

func parsePositive(r *http.Request, field string, errs *[]error) *int {
	raw := strings.TrimSpace(r.PostFormValue(field))
	if raw == "" {
		return nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		*errs = append(*errs, fmt.Errorf("%s: must be a positive integer, got %q", field, raw))
		return nil
	}
	return &n
}

func formatDuration(d *time.Duration) string {
	if d == nil {
		return ""
	}
	return model.Duration(*d).String()
}

func formatInt(n *int) string {
	if n == nil {
		return ""
	}
	return strconv.Itoa(*n)
}

// summarizeGrants groups grants by target, e.g. "shop / production" with errors and logs.
func (h *Handler) summarizeGrants(grants []identities.Grant) []grantSummary {
	byTarget := map[string][]string{}
	for _, g := range grants {
		target := grantTarget(g)
		if !identities.ServerWide(g.Capability) {
			target += " / " + g.Environment
		}
		byTarget[target] = append(byTarget[target], string(g.Capability))
	}
	summary := make([]grantSummary, 0, len(byTarget))
	for _, target := range sortedKeys(byTarget) {
		summary = append(summary, grantSummary{Target: target, Capabilities: byTarget[target]})
	}
	return summary
}

func describeLimits(o identities.LimitOverrides) string {
	if summary := summarizeLimits(o); len(summary) > 0 {
		return strings.Join(summary, ", ")
	}
	return "defaults"
}

func summarizeLimits(o identities.LimitOverrides) []string {
	var summary []string
	add := func(name, value string) {
		if value != "" {
			summary = append(summary, name+" "+value)
		}
	}
	add("max_range", formatDuration(o.MaxRange))
	add("max_log_lines", formatInt(o.MaxLogLines))
	add("max_response_bytes", formatInt(o.MaxResponseBytes))
	add("query_timeout", formatDuration(o.QueryTimeout))
	add("concurrent_queries", formatInt(o.ConcurrentQueries))
	add("requests_per_minute", formatInt(o.RequestsPerMinute))
	add("max_metric_points", formatInt(o.MaxMetricPoints))
	return summary
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
