package admin

import (
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/identities"
)

// shownProjects is how many project names a collapsed list shows before "and N others".
const shownProjects = 3

// grantsView is an identity's stored grants as the admin UI shows them.
type grantsView struct {
	// Rules are the project grants, grouped so that one row stands for many grants.
	Rules      []grantRule
	Data       []dataGrant
	Handshake  bool
	Dashboards bool
	// Stale are stored grants for projects, services or capabilities that are no longer
	// configured. They have no effect.
	Stale []staleGrant
	// Covers counts the service environments all grants open today.
	Covers int
}

// grantRule is the project grants that share a project wildcard, an environment and a set of
// capabilities: logs and metrics in production of 98 named projects is one rule. A rule of
// the * project never merges with named projects, so a wildcard stays visibly a wildcard.
type grantRule struct {
	AnyProject   bool
	Projects     []string
	Environment  string
	Capabilities []api.Capability
	// Values are the encoded grants of the rule, posted to remove or replace it.
	Values []string
	// Covers counts the service environments the rule opens today.
	Covers int
	// CoveredBy names the wildcard grants that already open every grant of the rule.
	CoveredBy []string
	// EditURL is the rule's edit page, set where the identity is known.
	EditURL string
}

type dataGrant struct {
	Project     string
	Service     string
	Environment string
	Value       string
}

type staleGrant struct {
	Name  string
	Value string
}

// ShownProjects are the first project names of a collapsed list.
func (r grantRule) ShownProjects() []string {
	return r.Projects[:min(len(r.Projects), shownProjects)]
}

// OtherProjects counts the project names a collapsed list hides.
func (r grantRule) OtherProjects() int {
	return max(len(r.Projects)-shownProjects, 0)
}

// EditQuery identifies the rule on its edit page.
func (r grantRule) EditQuery() string {
	q := url.Values{"e": {r.Environment}}
	for _, c := range r.Capabilities {
		q.Add("c", string(c))
	}
	if r.AnyProject {
		q.Set("p", identities.Wildcard)
	}
	return q.Encode()
}

// Description names the rule in confirmations and labels, e.g. "logs, metrics in production
// of 98 projects".
func (r grantRule) Description() string {
	caps := make([]string, 0, len(r.Capabilities))
	for _, c := range r.Capabilities {
		caps = append(caps, capabilityWords(c))
	}
	of := "every project"
	switch {
	case r.AnyProject:
	case len(r.Projects) == 1:
		of = r.Projects[0]
	default:
		of = strconv.Itoa(len(r.Projects)) + " projects"
	}
	in := r.Environment
	if in == identities.Wildcard {
		in = "every environment"
	}
	return strings.Join(caps, ", ") + " in " + in + " of " + of
}

func capabilityWords(c api.Capability) string {
	if c == identities.AnyCapability {
		return "every capability"
	}
	return string(c)
}

func (r grantRule) matches(anyProject bool, env string, caps []api.Capability) bool {
	return r.AnyProject == anyProject && r.Environment == env && slices.Equal(r.Capabilities, caps)
}

// grantsView groups the grants. Project grants are first collected per project environment,
// then project environments with the same capabilities form one rule.
func (h *Handler) grantsView(grants []identities.Grant) grantsView {
	var v grantsView
	type target struct{ project, env string }
	capsOf := map[target][]api.Capability{}
	for _, g := range grants {
		switch {
		case !h.configured(g):
			v.Stale = append(v.Stale, staleGrant{Name: grantName(g), Value: grantValue(g)})
		case g.Capability == api.CapabilityDashboards:
			v.Dashboards = true
		case identities.ServerWide(g.Capability):
			v.Handshake = true
		case identities.PerService(g.Capability):
			v.Data = append(v.Data, dataGrant{Project: h.cfg.Services[g.Service].Project.Name, Service: g.Service, Environment: g.Environment, Value: grantValue(g)})
		default:
			t := target{g.Project, g.Environment}
			if !slices.Contains(capsOf[t], g.Capability) {
				capsOf[t] = append(capsOf[t], g.Capability)
			}
		}
	}
	type ruleKey struct {
		anyProject bool
		env, caps  string
	}
	rules := map[ruleKey]*grantRule{}
	var order []ruleKey
	for t, caps := range capsOf {
		sortCapabilities(caps)
		names := make([]string, len(caps))
		for i, c := range caps {
			names[i] = string(c)
		}
		key := ruleKey{t.project == identities.Wildcard, t.env, strings.Join(names, ",")}
		rule, ok := rules[key]
		if !ok {
			rule = &grantRule{AnyProject: key.anyProject, Environment: t.env, Capabilities: caps}
			rules[key] = rule
			order = append(order, key)
		}
		if !rule.AnyProject {
			rule.Projects = append(rule.Projects, t.project)
		}
	}
	for _, key := range order {
		rule := rules[key]
		sort.Strings(rule.Projects)
		projects := rule.Projects
		if rule.AnyProject {
			projects = []string{identities.Wildcard}
		}
		var ruleGrants []identities.Grant
		for _, p := range projects {
			for _, c := range rule.Capabilities {
				g := identities.Grant{Project: p, Environment: rule.Environment, Capability: c}
				ruleGrants = append(ruleGrants, g)
				rule.Values = append(rule.Values, grantValue(g))
			}
		}
		rule.Covers = len(h.coverage(ruleGrants))
		rule.CoveredBy = coveredBy(ruleGrants, grants)
		v.Rules = append(v.Rules, *rule)
	}
	sort.Slice(v.Rules, func(i, j int) bool {
		a, b := v.Rules[i], v.Rules[j]
		if a.AnyProject != b.AnyProject {
			return a.AnyProject
		}
		if (a.Environment == identities.Wildcard) != (b.Environment == identities.Wildcard) {
			return a.Environment == identities.Wildcard
		}
		if len(a.Projects) != len(b.Projects) {
			return len(a.Projects) > len(b.Projects)
		}
		if a.Environment != b.Environment {
			return a.Environment < b.Environment
		}
		return a.Description() < b.Description()
	})
	v.Covers = len(h.coverage(grants))
	return v
}

// coveredBy names the wildcard grants outside the rule that already open every grant of it,
// or nothing when some grant of the rule opens more than they do.
func coveredBy(rule, all []identities.Grant) []string {
	var names []string
	for _, g := range rule {
		// A grant of the rule itself goes with the rule, so it cannot cover it.
		i := slices.IndexFunc(all, func(w identities.Grant) bool { return !slices.Contains(rule, w) && w.HasWildcard() && subsumes(w, g) })
		if i < 0 {
			return nil
		}
		if name := grantName(all[i]); !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return names
}

// subsumes reports whether project grant w opens everything project grant g opens, now and
// after configuration changes: each position of w is a wildcard or equals g's.
func subsumes(w, g identities.Grant) bool {
	return w.Service == "" && g.Service == "" &&
		(w.Project == identities.Wildcard || w.Project == g.Project) &&
		(w.Environment == identities.Wildcard || w.Environment == g.Environment) &&
		((w.Capability == identities.AnyCapability && !identities.NamedOnly(g.Capability)) || w.Capability == g.Capability)
}

// sortCapabilities orders capabilities as api.Capabilities does, with the wildcard last.
func sortCapabilities(caps []api.Capability) {
	rank := func(c api.Capability) int {
		if i := slices.Index(api.Capabilities, c); i >= 0 {
			return i
		}
		return len(api.Capabilities)
	}
	slices.SortFunc(caps, func(a, b api.Capability) int { return rank(a) - rank(b) })
}

// accessSummary is an identity's grants on the overview: a short line of what they reach, and
// the rules behind a disclosure.
type accessSummary struct {
	grantsView
	// Shown are the first targets: the * project, named projects, data services, public hosts,
	// Grafana dashboards.
	Shown  []summaryTarget
	Others int
}

type summaryTarget struct {
	Name     string
	Wildcard bool
}

func (h *Handler) accessSummary(grants []identities.Grant) accessSummary {
	s := accessSummary{grantsView: h.grantsView(grants)}
	var targets []summaryTarget
	var projects []string
	for _, rule := range s.Rules {
		if rule.AnyProject {
			if !slices.Contains(targets, summaryTarget{Name: "every project", Wildcard: true}) {
				targets = append(targets, summaryTarget{Name: "every project", Wildcard: true})
			}
			continue
		}
		for _, p := range rule.Projects {
			if !slices.Contains(projects, p) {
				projects = append(projects, p)
			}
		}
	}
	sort.Strings(projects)
	for _, p := range projects {
		targets = append(targets, summaryTarget{Name: p})
	}
	for _, d := range s.Data {
		if t := (summaryTarget{Name: "data of " + d.Service}); !slices.Contains(targets, t) {
			targets = append(targets, t)
		}
	}
	if s.Handshake {
		targets = append(targets, summaryTarget{Name: "public hosts"})
	}
	if s.Dashboards {
		targets = append(targets, summaryTarget{Name: "Grafana dashboards"})
	}
	s.Shown = targets[:min(len(targets), shownProjects)]
	s.Others = len(targets) - len(s.Shown)
	return s
}
