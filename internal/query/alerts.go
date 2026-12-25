package query

import (
	"context"
	"maps"
	"slices"
	"sort"
	"strings"

	"github.com/prometheus/prometheus/model/labels"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/connector/alerting"
)

const maxAlerts = 100

var alertsUntrusted = []string{"data[].labels", "data[].annotations", "data[].value"}

// alertStates maps the lowercased state to the reported one; states not listed (normal,
// inactive) mean the alert is not active.
var alertStates = map[string]string{
	"firing":     "firing",
	"alerting":   "firing",
	"pending":    "pending",
	"recovering": "recovering",
	"nodata":     "nodata",
	"error":      "error",
}

// alertOrder puts the alerts that need attention first.
var alertOrder = map[string]int{"firing": 0, "error": 1, "nodata": 2, "pending": 3, "recovering": 4}

// Alerts returns the service's active alerts from every ruler of its binding. Alerts have no
// history in this API, so they show the current state regardless of a range. A ruler that
// fails fails the request: the alerts of the others alone could pass for all of them.
func (s *Service) Alerts(ctx context.Context, identity *authz.Identity, service, env string) (api.Response[[]api.Alert], error) {
	scope, err := s.authz.AlertScope(identity, service, env)
	if err != nil {
		return api.Response[[]api.Alert]{}, err
	}
	recordQuery(ctx, scope.Target, scope.Selector())
	var alerts []alerting.Alert
	for _, ruler := range scope.Rulers() {
		found, err := s.connectors.Alerting[ruler.Name].Alerts(ctx)
		if err != nil {
			return api.Response[[]api.Alert]{}, err
		}
		alerts = append(alerts, found...)
	}
	result := s.scopeAlerts(scope.Matchers(), alerts)
	meta := api.Meta{
		Service:     service,
		Environment: scope.Environment(),
		Sources:     rulerSources(scope),
		Untrusted:   alertsUntrusted,
		Truncated:   len(result) > maxAlerts,
	}
	return api.Response[[]api.Alert]{Data: result[:min(len(result), maxAlerts)], Meta: meta}, nil
}

func rulerSources(scope authz.AlertScope) []api.SourceRef {
	rulers := scope.Rulers()
	sources := make([]api.SourceRef, len(rulers))
	for i, ruler := range rulers {
		sources[i] = api.SourceRef{Kind: string(ruler.Type), Query: scope.Selector()}
	}
	return sources
}

// matchesAll reports whether the labels match every matcher of the scope; a missing label
// matches as the empty value. The rulers return the alerts and rules of all services, so this
// filter is the scope itself.
func matchesAll(matchers []*labels.Matcher, set map[string]string) bool {
	return !slices.ContainsFunc(matchers, func(m *labels.Matcher) bool { return !m.Matches(set[m.Name]) })
}

// scopeAlerts keeps the active alerts whose labels match every matcher of the scope.
func (s *Service) scopeAlerts(matchers []*labels.Matcher, alerts []alerting.Alert) []api.Alert {
	result := []api.Alert{}
	for _, a := range alerts {
		if matchesAll(matchers, a.Labels) {
			if alert, ok := s.shapeAlert(a); ok {
				result = append(result, alert)
			}
		}
	}
	sort.SliceStable(result, func(i, j int) bool {
		a, b := result[i], result[j]
		if alertOrder[a.State] != alertOrder[b.State] {
			return alertOrder[a.State] < alertOrder[b.State]
		}
		if a.ActiveAt != nil && b.ActiveAt != nil && !a.ActiveAt.Equal(*b.ActiveAt) {
			return a.ActiveAt.After(*b.ActiveAt)
		}
		return a.Name < b.Name
	})
	return result
}

// activeState returns the reported state of an alert instance and Grafana's reason, and false
// when the instance is not active.
func activeState(raw string) (state, reason string, ok bool) {
	state, reason, _ = strings.Cut(raw, " ")
	state, ok = alertStates[strings.ToLower(state)]
	return state, strings.Trim(reason, "()"), ok
}

func (s *Service) shapeAlert(a alerting.Alert) (api.Alert, bool) {
	state, reason, ok := activeState(a.State)
	if !ok {
		return api.Alert{}, false
	}
	alert := api.Alert{
		Name:        a.Labels["alertname"],
		State:       state,
		StateReason: reason,
		ActiveAt:    a.ActiveAt,
		Value:       a.Value,
		Labels:      maps.Clone(a.Labels),
		Annotations: s.annotations(a.Annotations),
	}
	if alert.Labels == nil {
		alert.Labels = map[string]string{}
	}
	return alert, true
}

// annotations redacts the values and drops the names Grafana keeps internal values in, such
// as __dashboardUid__. It returns nil when none are left.
func (s *Service) annotations(raw map[string]string) map[string]string {
	var result map[string]string
	for name, value := range raw {
		if strings.HasPrefix(name, "__") {
			continue
		}
		if result == nil {
			result = map[string]string{}
		}
		result[name] = s.redactor.RedactValue(name, value)
	}
	return result
}
