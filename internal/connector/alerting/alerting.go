// Package alerting reads active alerts and alerting and recording rules from a
// Prometheus-compatible rules API: Prometheus, Mimir, Thanos Ruler, the Loki ruler, or
// Grafana-managed alerting.
package alerting

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/config"
	"github.com/contember/sonda/internal/connector/upstream"
)

type Client struct {
	source *config.Source
	http   *http.Client
}

func New(src *config.Source, client *http.Client) *Client {
	return &Client{source: src, http: client}
}

// Alert is one alert instance. Prometheus reports state firing or pending; Grafana reports
// Alerting, Pending, Recovering, NoData, Error or Normal, optionally followed by " (Reason)".
type Alert struct {
	Labels      map[string]string `json:"labels"`
	Annotations map[string]string `json:"annotations"`
	State       string            `json:"state"`
	ActiveAt    *time.Time        `json:"activeAt"`
	Value       string            `json:"value"`
}

// RuleType is alerting or recording; the connector refuses any other.
type RuleType string

const (
	RuleAlerting  RuleType = "alerting"
	RuleRecording RuleType = "recording"
)

// RuleGroup is a group of rules evaluated together. Durations are seconds.
type RuleGroup struct {
	Name           string     `json:"name"`
	File           string     `json:"file"`
	Interval       float64    `json:"interval"`
	EvaluationTime float64    `json:"evaluationTime"`
	LastEvaluation *time.Time `json:"lastEvaluation"`
	Rules          []Rule     `json:"rules"`
}

// Rule is an alerting or recording rule. Alerts, State, Duration and KeepFiringFor are set for
// alerting rules only. Durations are seconds.
type Rule struct {
	Type          RuleType          `json:"type"`
	Name          string            `json:"name"`
	Query         string            `json:"query"`
	Duration      float64           `json:"duration"`
	KeepFiringFor float64           `json:"keepFiringFor"`
	Labels        map[string]string `json:"labels"`
	Annotations   map[string]string `json:"annotations"`
	Alerts        []Alert           `json:"alerts"`
	Health        string            `json:"health"`
	LastError     string            `json:"lastError"`
	State         string            `json:"state"`
}

// ruleHealth holds the health values Prometheus and Loki (ok, err, unknown) and Grafana-managed
// rules (ok, error, nodata) report; others are reported as unknown.
var ruleHealth = []string{"ok", "err", "error", "nodata", "unknown", ""}

type response[T any] struct {
	Status string `json:"status"`
	Error  string `json:"error"`
	Data   T      `json:"data"`
}

// Alerts returns every alert of the ruler. The API has no label filter, so the caller scopes
// the result.
func (c *Client) Alerts(ctx context.Context) ([]Alert, error) {
	data, err := get[struct {
		Alerts []Alert `json:"alerts"`
	}](ctx, c, "alerts")
	return data.Alerts, err
}

// Rules returns every rule group of the ruler, each rule with its active alerts. As for
// alerts, the caller scopes the result.
func (c *Client) Rules(ctx context.Context) ([]RuleGroup, error) {
	data, err := get[struct {
		Groups []RuleGroup `json:"groups"`
	}](ctx, c, "rules")
	if err != nil {
		return nil, err
	}
	for _, group := range data.Groups {
		for i, rule := range group.Rules {
			// The rule may belong to another service, so the error names none of it.
			if rule.Type != RuleAlerting && rule.Type != RuleRecording {
				return nil, apierr.Upstream("source %s returned a rule of unknown type", c.source.Name)
			}
			if !slices.Contains(ruleHealth, rule.Health) {
				group.Rules[i].Health = "unknown"
			}
		}
	}
	return data.Groups, nil
}

// get reads the data of a Prometheus-compatible endpoint, e.g. "alerts", of the source's ruler.
func get[T any](ctx context.Context, c *Client, endpoint string) (T, error) {
	var resp response[T]
	url := strings.TrimRight(c.source.URL, "/") + c.prefix() + endpoint
	if err := upstream.GetJSON(ctx, c.http, c.source.Name, url, &resp); err != nil {
		return resp.Data, upstream.Wrap(c.source.Name, err)
	}
	if resp.Status != "success" {
		return resp.Data, apierr.Upstream("source %s returned status %q: %s", c.source.Name, resp.Status, upstream.Truncate(resp.Error, 300))
	}
	return resp.Data, nil
}

// prefix is where the source serves the Prometheus-compatible ruler API. For Mimir the source
// url already includes its /prometheus prefix.
func (c *Client) prefix() string {
	switch c.source.Type {
	case config.SourceGrafana:
		return "/api/prometheus/grafana/api/v1/"
	case config.SourceLoki:
		return "/prometheus/api/v1/"
	default:
		return "/api/v1/"
	}
}
