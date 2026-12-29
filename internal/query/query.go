// Package query implements the API use cases. Every method authorizes through authz
// before touching a source.
package query

import (
	"context"
	"encoding/json"
	"slices"
	"sort"
	"time"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/audit"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/config"
	"github.com/contember/sonda/internal/shape"
	"github.com/contember/sonda/internal/store"
)

type Service struct {
	cfg        *config.Config
	authz      *authz.Authorizer
	connectors Connectors
	store      *store.Store
	redactor   *shape.Redactor
	schemas    *schemaCache
	// heavyLogs is shared by every log source, so an identity runs one heavy query in all.
	heavyLogs *heavySlots
	now       func() time.Time
}

func New(cfg *config.Config, authorizer *authz.Authorizer, connectors Connectors, st *store.Store) (*Service, error) {
	redactor, err := shape.NewRedactor(cfg.Redact)
	if err != nil {
		return nil, err
	}
	return &Service{cfg: cfg, authz: authorizer, connectors: connectors, store: st, redactor: redactor, schemas: newSchemaCache(time.Now), heavyLogs: newHeavySlots(), now: time.Now}, nil
}

// Redact applies the redaction rules to a text. An error message can quote the source's response.
func (s *Service) Redact(text string) string { return s.redactor.Redact(text) }

func recordQuery(ctx context.Context, target authz.Target, query string) {
	if record := audit.FromContext(ctx); record != nil {
		record.AddQuery(target.Service(), target.Environment(), query)
	}
}

// maxRefusedText bounds the text of a refused query in the audit log.
const maxRefusedText = 1000

// recordRefused records the agent's own text of a query Sonda refused, so the audit log tells an
// attempt to leave the scope from a typo. A query that passed the scope check is recorded already.
// The text is redacted: unlike a scoped query it can be anything, a pasted token included.
func (s *Service) recordRefused(ctx context.Context, target authz.Target, text string, err error) {
	e, ok := apierr.As(err)
	if !ok || (e.Code != api.CodeInvalidQuery && e.Code != api.CodeInvalidRequest && e.Code != api.CodeLimitExceeded) {
		return
	}
	if record := audit.FromContext(ctx); record != nil && text != "" && !record.HasQueries() {
		text, _ = cutBytes(s.redactor.Redact(text), maxRefusedText)
		recordQuery(ctx, target, "refused: "+text)
	}
}

// requestText is a search request as JSON; its conditions come in several fields.
func requestText[T api.LogSearchRequest | api.TraceSearchRequest](req T) string {
	text, _ := json.Marshal(req)
	return string(text)
}

func (s *Service) ListServices(identity *authz.Identity) api.Response[[]api.ServiceSummary] {
	services := s.authz.Services(identity)
	summaries := make([]api.ServiceSummary, 0, len(services))
	for _, svc := range services {
		summary := api.ServiceSummary{Name: svc.Name, Project: svc.Project.Name, Description: svc.Description}
		for _, env := range s.authz.Environments(identity, svc) {
			summary.Environments = append(summary.Environments, env.Name)
			for _, capability := range env.Capabilities {
				summary.Capabilities = addSource(summary.Capabilities, capability, env.Backends[capability].Source)
			}
		}
		slices.SortFunc(summary.Capabilities, func(a, b api.CapabilitySummary) int {
			return slices.Index(api.Capabilities, a.Name) - slices.Index(api.Capabilities, b.Name)
		})
		summaries = append(summaries, summary)
	}
	return api.Response[[]api.ServiceSummary]{Data: summaries}
}

func addSource(summaries []api.CapabilitySummary, capability api.Capability, source string) []api.CapabilitySummary {
	i := slices.IndexFunc(summaries, func(c api.CapabilitySummary) bool { return c.Name == capability })
	if i < 0 {
		return append(summaries, api.CapabilitySummary{Name: capability, Sources: []string{source}})
	}
	if !slices.Contains(summaries[i].Sources, source) {
		summaries[i].Sources = append(summaries[i].Sources, source)
	}
	return summaries
}

func (s *Service) DescribeService(identity *authz.Identity, name string) (api.Response[api.ServiceDetail], error) {
	svc, err := s.authz.Service(identity, name)
	if err != nil {
		return api.Response[api.ServiceDetail]{}, err
	}
	detail := api.ServiceDetail{
		Name:         svc.Name,
		Project:      svc.Project.Name,
		Description:  svc.Description,
		Repository:   svc.Repository,
		Environments: s.authz.Environments(identity, svc),
	}
	hasMetrics := slices.ContainsFunc(detail.Environments, func(env api.EnvironmentDetail) bool {
		return slices.Contains(env.Capabilities, api.CapabilityMetrics)
	})
	if hasMetrics {
		for signal := range svc.Signals {
			detail.Signals = append(detail.Signals, signal)
		}
		sort.Strings(detail.Signals)
	}
	return api.Response[api.ServiceDetail]{Data: detail, Meta: api.Meta{Service: svc.Name}}, nil
}
