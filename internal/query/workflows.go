package query

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"golang.org/x/sync/errgroup"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/connector/cloudflare"
	"github.com/contember/sonda/internal/policy"
)

const (
	defaultWorkflowsSince    = 24 * time.Hour
	defaultWorkflowInstances = 20
	// maxWorkflowErrorReads bounds the errored instances whose error a listing reads, one call each.
	maxWorkflowErrorReads = 20
	workflowErrorReaders  = 4
	// maxWorkflowValueBytes caps params, outputs and step outputs; they are halved, down to
	// minWorkflowValueBytes, while the instance does not fit the response.
	maxWorkflowValueBytes = 2048
	minWorkflowValueBytes = 128
	maxWorkflowErrorBytes = 500
	maxWorkflowStepName   = 200
	maxWorkflowSteps      = 200
)

var (
	workflowInstancesUntrusted = []string{"data[].id", "data[].error.name", "data[].error.message"}
	workflowInstanceUntrusted  = []string{
		"data.id", "data.params", "data.output", "data.error.name", "data.error.message",
		"data.steps[].name", "data.steps[].output", "data.steps[].error.name", "data.steps[].error.message",
	}
)

func (s *Service) workflowScope(identity *authz.Identity, service, env string) (authz.CloudflareScope, *cloudflare.Client, error) {
	scope, err := s.authz.WorkflowScope(identity, service, env)
	if err != nil {
		return authz.CloudflareScope{}, nil, err
	}
	client, ok := s.connectors.Cloudflare[scope.Source().Name]
	if !ok {
		return authz.CloudflareScope{}, nil, unsupported("workflows", scope.Source())
	}
	return scope, client, nil
}

// Workflows lists the workflows of the service's Worker script with their instance counts.
func (s *Service) Workflows(ctx context.Context, identity *authz.Identity, service, env string) (api.Response[[]api.Workflow], error) {
	var resp api.Response[[]api.Workflow]
	scope, client, err := s.workflowScope(identity, service, env)
	if err != nil {
		return resp, err
	}
	query := "workflows script=" + scope.Script()
	recordQuery(ctx, scope.Target, query)
	workflows, err := client.Workflows(ctx, scope)
	if err != nil {
		return resp, err
	}
	resp.Data = make([]api.Workflow, 0, len(workflows))
	for _, w := range workflows {
		resp.Data = append(resp.Data, api.Workflow{Name: w.Name, ClassName: w.ClassName, CreatedOn: w.CreatedOn, ModifiedOn: w.ModifiedOn, TriggeredOn: w.TriggeredOn, Instances: w.Instances})
	}
	slices.SortFunc(resp.Data, func(a, b api.Workflow) int { return strings.Compare(a.Name, b.Name) })
	resp.Meta = api.Meta{Service: service, Environment: scope.Environment(), Sources: []api.SourceRef{{Kind: string(scope.Source().Type), Query: query}}}
	return resp, nil
}

// WorkflowInstances lists the newest instances of one of the service's workflows created in
// the range, with the error of the errored ones.
func (s *Service) WorkflowInstances(ctx context.Context, identity *authz.Identity, service, workflow string, req api.WorkflowInstancesRequest) (api.Response[[]api.WorkflowInstance], error) {
	var resp api.Response[[]api.WorkflowInstance]
	scope, client, err := s.workflowScope(identity, service, req.Environment)
	if err != nil {
		return resp, err
	}
	name, err := policy.ParseWorkflowName(workflow)
	if err != nil {
		return resp, err
	}
	status, err := policy.ParseWorkflowStatus(req.Status)
	if err != nil {
		return resp, err
	}
	r, err := policy.Range(req.Window, s.now(), identity.Limits.MaxRange, defaultWorkflowsSince)
	if err != nil {
		return resp, err
	}
	limit := capLimit(req.Limit, defaultWorkflowInstances, cloudflare.MaxWorkflowInstances)
	query := "workflow " + name.String() + " instances"
	if status != "" {
		query += " status=" + status
	}
	recordQuery(ctx, scope.Target, query)
	owned, err := client.OwnedWorkflow(ctx, scope, name)
	if err != nil {
		return resp, err
	}
	instances, more, err := client.WorkflowInstances(ctx, owned, status, r, limit)
	if err != nil {
		return resp, err
	}
	slices.SortStableFunc(instances, func(a, b cloudflare.WorkflowInstance) int { return b.CreatedOn.Compare(a.CreatedOn) })
	resp.Data = make([]api.WorkflowInstance, len(instances))
	for i, in := range instances {
		resp.Data[i] = api.WorkflowInstance{ID: in.ID, Status: in.Status, Created: in.CreatedOn, Started: in.StartedOn, Ended: in.EndedOn, Trigger: in.Trigger, Version: in.VersionID}
	}
	unread, err := s.instanceErrors(ctx, scope, client, owned, resp.Data)
	if err != nil {
		return resp, err
	}
	resp.Meta = metaFor(scope.Target, r)
	resp.Meta.Sources = []api.SourceRef{{Kind: string(scope.Source().Type), Query: query}}
	resp.Meta.Truncated = more || unread
	resp.Meta.Untrusted = workflowInstancesUntrusted
	return resp, nil
}

// instanceErrors reads the error of the first maxWorkflowErrorReads errored instances; the
// listing does not carry it. unread reports an errored instance whose error was left out:
// past the cap, or its read failed. Only a cancelled or timed out request fails the listing.
func (s *Service) instanceErrors(ctx context.Context, scope authz.CloudflareScope, client *cloudflare.Client, workflow cloudflare.OwnedWorkflow, instances []api.WorkflowInstance) (unread bool, err error) {
	g, ctx := errgroup.WithContext(ctx)
	g.SetLimit(workflowErrorReaders)
	var failed atomic.Bool
	reads := 0
	for i := range instances {
		if instances[i].Status != "errored" {
			continue
		}
		if reads == maxWorkflowErrorReads {
			unread = true
			continue
		}
		reads++
		id, err := policy.ParseWorkflowInstanceID(instances[i].ID)
		if err != nil {
			unread = true
			continue // an ID Sonda would refuse from an agent is not read either
		}
		recordQuery(ctx, scope.Target, "workflow "+workflow.Name().String()+" instance "+id.String()+" simple")
		g.Go(func() error {
			detail, err := client.WorkflowInstance(ctx, workflow, id, true)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err != nil {
				failed.Store(true)
				return nil
			}
			instances[i].Error = s.workflowError(detail.Error)
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return false, err
	}
	return unread || failed.Load(), nil
}

// WorkflowInstance reads one instance of one of the service's workflows with its steps.
func (s *Service) WorkflowInstance(ctx context.Context, identity *authz.Identity, service, workflow, instance, env string) (api.Response[api.WorkflowInstanceDetail], error) {
	var resp api.Response[api.WorkflowInstanceDetail]
	scope, client, err := s.workflowScope(identity, service, env)
	if err != nil {
		return resp, err
	}
	name, err := policy.ParseWorkflowName(workflow)
	if err != nil {
		return resp, err
	}
	id, err := policy.ParseWorkflowInstanceID(instance)
	if err != nil {
		return resp, err
	}
	query := "workflow " + name.String() + " instance " + id.String()
	recordQuery(ctx, scope.Target, query)
	owned, err := client.OwnedWorkflow(ctx, scope, name)
	if err != nil {
		return resp, err
	}
	detail, err := client.WorkflowInstance(ctx, owned, id, false)
	if err != nil {
		return resp, err
	}
	budget := s.lineBudget(identity)
	fits := func(d api.WorkflowInstanceDetail) (bool, error) {
		encoded, err := json.Marshal(d)
		return len(encoded) <= budget, err
	}
	var ok bool
	for limit := maxWorkflowValueBytes; ; limit /= 2 {
		resp.Data, resp.Meta.Truncated = s.instanceDetail(name, id, detail, limit)
		if ok, err = fits(resp.Data); err != nil {
			return resp, err
		}
		if ok || limit/2 < minWorkflowValueBytes {
			break
		}
	}
	if !ok {
		// Still too large at the smallest cap: drop the outputs, then steps from the end.
		resp.Meta.Truncated = true
		resp.Data.Output, resp.Data.OutputCut = "", resp.Data.OutputCut || resp.Data.Output != ""
		for i := range resp.Data.Steps {
			step := &resp.Data.Steps[i]
			step.Output, step.OutputCut = "", step.OutputCut || step.Output != ""
		}
		for len(resp.Data.Steps) > 0 {
			if ok, err = fits(resp.Data); err != nil || ok {
				break
			}
			resp.Data.Steps = resp.Data.Steps[:len(resp.Data.Steps)-1]
		}
		if err != nil {
			return resp, err
		}
	}
	resp.Meta.Service, resp.Meta.Environment = service, scope.Environment()
	resp.Meta.Sources = []api.SourceRef{{Kind: string(scope.Source().Type), Query: query}}
	resp.Meta.Untrusted = workflowInstanceUntrusted
	return resp, nil
}

// instanceDetail shapes an instance with application values cut to limit bytes; truncated
// reports a cut value or steps left out.
func (s *Service) instanceDetail(name policy.WorkflowName, id policy.WorkflowInstanceID, d cloudflare.WorkflowInstanceDetail, limit int) (api.WorkflowInstanceDetail, bool) {
	out := api.WorkflowInstanceDetail{
		Workflow:  name.String(),
		ID:        id.String(),
		Status:    d.Status,
		Trigger:   d.Trigger,
		Version:   d.VersionID,
		Queued:    d.Queued,
		Start:     d.Start,
		End:       d.End,
		Success:   d.Success,
		Error:     s.workflowError(d.Error),
		StepCount: d.StepCount,
		Steps:     []api.WorkflowStep{},
	}
	out.Params, out.ParamsCut = s.workflowValue(d.Params, limit)
	out.Output, out.OutputCut = s.workflowValue(d.Output, limit)
	truncated := out.ParamsCut || out.OutputCut || len(d.Steps) > maxWorkflowSteps
	for _, step := range d.Steps[:min(len(d.Steps), maxWorkflowSteps)] {
		stepName := step.Name
		if step.Type == "termination" && stepName == "" {
			stepName = "terminated by " + step.Trigger
		}
		// A step name can be built from application data at run time.
		stepName, nameCut := cutBytes(s.redactor.Redact(stepName), maxWorkflowStepName)
		shaped := api.WorkflowStep{Name: stepName, Type: step.Type, Status: stepStatus(step), Start: step.Start, End: step.End, Attempts: len(step.Attempts)}
		if step.Start != nil && step.End != nil {
			ms := step.End.Sub(*step.Start).Milliseconds()
			shaped.DurationMs = &ms
		}
		shaped.Error = s.workflowError(stepError(step))
		shaped.Output, shaped.OutputCut = s.workflowValue(step.Output, limit)
		truncated = truncated || nameCut || shaped.OutputCut
		out.Steps = append(out.Steps, shaped)
	}
	return out, truncated
}

// stepStatus derives a status from what Cloudflare reports per kind of entry.
func stepStatus(step cloudflare.WorkflowStep) string {
	finished := step.Finished != nil && *step.Finished
	switch step.Type {
	case "step", "rollback":
		switch {
		case step.Success != nil && *step.Success:
			return "success"
		case step.Success != nil:
			return "failed"
		case step.End == nil:
			return "running"
		}
	case "sleep":
		if finished {
			return "complete"
		}
		return "sleeping"
	case "waitForEvent":
		switch {
		case step.Error != nil:
			return "failed"
		case finished:
			return "complete"
		}
		return "waiting"
	case "termination":
		return "terminated"
	}
	return "unknown"
}

// stepError is the error of a waitForEvent entry, or the error of the last failed attempt.
func stepError(step cloudflare.WorkflowStep) *cloudflare.WorkflowError {
	if step.Error != nil {
		return step.Error
	}
	for _, attempt := range slices.Backward(step.Attempts) {
		if attempt.Error != nil {
			return attempt.Error
		}
	}
	return nil
}

func (s *Service) workflowError(e *cloudflare.WorkflowError) *api.WorkflowError {
	if e == nil {
		return nil
	}
	name, _ := cutBytes(s.redactor.Redact(e.Name), maxWorkflowErrorBytes)
	message, _ := cutBytes(s.redactor.Redact(e.Message), maxWorkflowErrorBytes)
	return &api.WorkflowError{Name: name, Message: message}
}

// workflowValue renders application JSON as text: a JSON string as its value (Cloudflare
// returns step outputs as strings), anything else compacted; then redacted and cut.
func (s *Service) workflowValue(raw json.RawMessage, limit int) (string, bool) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || string(raw) == "null" {
		return "", false
	}
	var text string
	if json.Unmarshal(raw, &text) != nil {
		var compact bytes.Buffer
		if json.Compact(&compact, raw) != nil {
			return "", false
		}
		text = compact.String()
	}
	return cutBytes(s.redactor.Redact(text), limit)
}

// cutBytes cuts text to at most limit bytes at a rune boundary, marked with "…".
func cutBytes(text string, limit int) (string, bool) {
	if len(text) <= limit {
		return text, false
	}
	end := limit
	for end > 0 && !utf8.RuneStart(text[end]) {
		end--
	}
	return text[:end] + "…", true
}
