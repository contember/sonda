package query

import (
	"context"
	"encoding/json"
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
	"data[].rules[].labels", "data[].rules[].annotations", "data[].rules[].health", "data[].rules[].lastError",
}

// Rules returns the service's alerting and recording rules from every ruler of its alerts
// binding, groups in the rulers' order. As for alerts, a ruler that fails fails the request.
// Rules stop at maxRules or at 3/4 of max_response_bytes, as log lines do.
func (s *Service) Rules(ctx context.Context, identity *authz.Identity, service, env string) (api.Response[[]api.RuleGroup], error) {
	scope, err := s.authz.AlertScope(identity, service, env)
	if err != nil {
		return api.Response[[]api.RuleGroup]{}, err
	}
	recordQuery(ctx, scope.Target, scope.Selector())
	matchers := scope.Matchers()
	groups := []api.RuleGroup{}
	left, budget := maxRules, s.lineBudget(identity)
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
			kept := fitRules(shaped.Rules, left, &budget)
			left -= kept
			if kept < len(shaped.Rules) {
				// Stop at the first rule that does not fit, so no later one is shown after a gap.
				truncated, left = true, 0
			}
			shaped.Rules = shaped.Rules[:kept]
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

// fitRules returns how many of the rules fit within left rules and budget bytes of JSON, and
// takes their size from budget.
func fitRules(rules []api.Rule, left int, budget *int) int {
	for i, rule := range rules {
		encoded, err := json.Marshal(rule)
		if i == left || err != nil || len(encoded) > *budget {
			return i
		}
		*budget -= len(encoded)
	}
	return len(rules)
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
		own := matchesAll(matchers, rule.Labels)
		if !own && len(active) == 0 {
			continue
		}
		shaped.Rules = append(shaped.Rules, s.shapeRule(rule, own, active))
	}
	return shaped
}

// shapeRule reports an alerting rule's state over the service's active instances only, so the
// instances of other services neither show nor count. Health and the last error are of the
// whole rule, so only a rule whose own labels match (own) reports them: the evaluation error
// of a rule shared by services can quote another service's series.
func (s *Service) shapeRule(rule alerting.Rule, own bool, active []string) api.Rule {
	shaped := api.Rule{
		Type:        string(rule.Type),
		Name:        rule.Name,
		Query:       rule.Query,
		Labels:      maps.Clone(rule.Labels),
		Annotations: s.annotations(rule.Annotations),
	}
	if own {
		shaped.Health, shaped.LastError = rule.Health, s.redactor.Redact(rule.LastError)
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
