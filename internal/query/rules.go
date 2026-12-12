package query

import (
	"context"
	"maps"
	"time"

	"github.com/prometheus/common/model"
	"github.com/prometheus/prometheus/model/labels"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/config"
	"github.com/contember/sonda/internal/connector/alerting"
)

const maxRules = 200

var rulesUntrusted = []string{
	"data[].name", "data[].file", "data[].rules[].name", "data[].rules[].query",
	"data[].rules[].labels", "data[].rules[].annotations", "data[].rules[].lastError",
}

// Rules returns the service's alerting and recording rules from every ruler of its alerts
// binding, groups in the rulers' order. As for alerts, a ruler that fails fails the request.
func (s *Service) Rules(ctx context.Context, identity *authz.Identity, service, env string) (api.Response[[]api.RuleGroup], error) {
	scope, err := s.authz.AlertScope(identity, service, env)
	if err != nil {
		return api.Response[[]api.RuleGroup]{}, err
	}
	recordQuery(ctx, scope.Target, scope.Selector())
	matchers := scope.Matchers()
	groups := []api.RuleGroup{}
	left := maxRules
	truncated := false
	for _, ruler := range scope.Rulers() {
		found, err := s.connectors.Alerting[ruler.Name].Rules(ctx)
		if err != nil {
			return api.Response[[]api.RuleGroup]{}, err
		}
		for _, group := range found {
			shaped := s.scopeRuleGroup(matchers, ruler, group)
			if len(shaped.Rules) == 0 {
				continue
			}
			if len(shaped.Rules) > left {
				shaped.Rules, truncated = shaped.Rules[:left], true
			}
			left -= len(shaped.Rules)
			if len(shaped.Rules) > 0 {
				groups = append(groups, shaped)
			}
		}
	}
	meta := api.Meta{
		Service:     service,
		Environment: scope.Environment(),
		Sources:     rulerSources(scope),
		Untrusted:   rulesUntrusted,
		Truncated:   truncated,
	}
	return api.Response[[]api.RuleGroup]{Data: groups, Meta: meta}, nil
}

// scopeRuleGroup keeps the rules of the service: those whose own labels match every matcher of
// the scope, and alerting rules with an active alert instance that matches. Rules usually
// carry only static labels, so the instances, which add the labels of the evaluated series,
// often decide.
func (s *Service) scopeRuleGroup(matchers []*labels.Matcher, ruler *config.Source, group alerting.RuleGroup) api.RuleGroup {
	shaped := api.RuleGroup{
		Source:         string(ruler.Type),
		Name:           group.Name,
		File:           group.File,
		Interval:       promDuration(group.Interval),
		EvaluationTime: evaluationTime(group.EvaluationTime),
		LastEvaluation: evaluated(group.LastEvaluation),
	}
	for _, rule := range group.Rules {
		var active []string
		if rule.Type == alerting.RuleAlerting {
			for _, a := range rule.Alerts {
				if state, _, ok := activeState(a.State); ok && matchesAll(matchers, a.Labels) {
					active = append(active, state)
				}
			}
		}
		if !matchesAll(matchers, rule.Labels) && len(active) == 0 {
			continue
		}
		shaped.Rules = append(shaped.Rules, s.shapeRule(rule, active))
	}
	return shaped
}

// shapeRule reports an alerting rule's state over the service's active instances only, so the
// instances of other services neither show nor count.
func (s *Service) shapeRule(rule alerting.Rule, active []string) api.Rule {
	shaped := api.Rule{
		Type:        string(rule.Type),
		Name:        rule.Name,
		Query:       rule.Query,
		Labels:      maps.Clone(rule.Labels),
		Annotations: s.annotations(rule.Annotations),
		Health:      rule.Health,
		LastError:   s.redactor.Redact(rule.LastError),
	}
	if rule.Type != alerting.RuleAlerting {
		return shaped
	}
	shaped.For = promDuration(rule.Duration)
	shaped.KeepFiringFor = promDuration(rule.KeepFiringFor)
	shaped.ActiveAlerts = len(active)
	shaped.State = "inactive"
	for _, state := range active {
		if shaped.State == "inactive" || alertOrder[state] < alertOrder[shaped.State] {
			shaped.State = state
		}
	}
	return shaped
}

// promDuration formats seconds as a Prometheus duration, e.g. 5m; empty for zero.
func promDuration(seconds float64) string {
	if seconds <= 0 {
		return ""
	}
	return model.Duration(time.Duration(seconds * float64(time.Second))).String()
}

func evaluationTime(seconds float64) string {
	if seconds <= 0 {
		return ""
	}
	return time.Duration(seconds * float64(time.Second)).Round(time.Microsecond).String()
}

// evaluated drops the zero time Prometheus reports for a group or rule not evaluated yet.
func evaluated(t *time.Time) *time.Time {
	if t == nil || t.IsZero() {
		return nil
	}
	return t
}
