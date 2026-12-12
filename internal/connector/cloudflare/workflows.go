package cloudflare

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/connector/upstream"
	"github.com/contember/sonda/internal/policy"
)

const (
	workflowsPerPage = 100
	// maxWorkflowPages bounds the account's workflows read, 1000.
	maxWorkflowPages = 10
	// workflowListTTL is how long the account's workflow list decides which workflows a script
	// owns; a listing of the service's workflows always reads it anew.
	workflowListTTL = time.Minute
	// MaxWorkflowInstances is the most instances one listing returns.
	MaxWorkflowInstances = 100
	// maxInstancePages bounds the cursor pages one instance listing follows.
	maxInstancePages = 5
)

// Workflow is a workflow of the account; ScriptName is the Worker script that runs it.
type Workflow struct {
	Name        string
	ClassName   string
	ScriptName  string
	CreatedOn   time.Time
	ModifiedOn  time.Time
	TriggeredOn *time.Time
	Instances   map[string]int
}

// WorkflowInstance is one instance as the instance listing reports it.
type WorkflowInstance struct {
	ID        string
	Status    string
	Trigger   string
	VersionID string
	CreatedOn time.Time
	StartedOn *time.Time
	EndedOn   *time.Time
}

// WorkflowError is an error a workflow or a step threw; both parts are application text.
type WorkflowError struct {
	Name    string
	Message string
}

// WorkflowInstanceDetail is one instance with its steps. Params, Output and step outputs are
// the application's raw JSON.
type WorkflowInstanceDetail struct {
	Status    string
	Trigger   string
	VersionID string
	Queued    *time.Time
	Start     *time.Time
	End       *time.Time
	Success   *bool
	Error     *WorkflowError
	Params    json.RawMessage
	Output    json.RawMessage
	StepCount int
	Steps     []WorkflowStep
}

// WorkflowStep is a step, rollback, sleep, waitForEvent or termination entry of an instance.
type WorkflowStep struct {
	Name     string
	Type     string
	Start    *time.Time
	End      *time.Time
	Success  *bool
	Finished *bool
	Attempts []WorkflowAttempt
	Error    *WorkflowError
	Output   json.RawMessage
	// Trigger is what terminated the instance, for a termination entry.
	Trigger string
}

type WorkflowAttempt struct {
	Start   *time.Time
	End     *time.Time
	Success *bool
	Error   *WorkflowError
}

type workflowJSON struct {
	Name        string         `json:"name"`
	ClassName   string         `json:"class_name"`
	ScriptName  string         `json:"script_name"`
	CreatedOn   *string        `json:"created_on"`
	ModifiedOn  *string        `json:"modified_on"`
	TriggeredOn *string        `json:"triggered_on"`
	Instances   map[string]int `json:"instances"`
}

type instanceJSON struct {
	ID            string  `json:"id"`
	Status        string  `json:"status"`
	TriggerSource string  `json:"trigger_source"`
	VersionID     string  `json:"version_id"`
	CreatedOn     *string `json:"created_on"`
	StartedOn     *string `json:"started_on"`
	EndedOn       *string `json:"ended_on"`
}

type errorJSON struct {
	Name    string `json:"name"`
	Message string `json:"message"`
}

type triggerJSON struct {
	Source string `json:"source"`
}

type instanceDetailJSON struct {
	Status    string          `json:"status"`
	Trigger   triggerJSON     `json:"trigger"`
	VersionID string          `json:"versionId"`
	Queued    *string         `json:"queued"`
	Start     *string         `json:"start"`
	End       *string         `json:"end"`
	Success   *bool           `json:"success"`
	Error     *errorJSON      `json:"error"`
	Params    json.RawMessage `json:"params"`
	Output    json.RawMessage `json:"output"`
	StepCount int             `json:"step_count"`
	Steps     []stepJSON      `json:"steps"`
}

type stepJSON struct {
	Name     string          `json:"name"`
	Type     string          `json:"type"`
	Start    *string         `json:"start"`
	End      *string         `json:"end"`
	Success  *bool           `json:"success"`
	Finished *bool           `json:"finished"`
	Attempts []attemptJSON   `json:"attempts"`
	Error    *errorJSON      `json:"error"`
	Output   json.RawMessage `json:"output"`
	Trigger  *triggerJSON    `json:"trigger"`
}

type attemptJSON struct {
	Start   *string    `json:"start"`
	End     *string    `json:"end"`
	Success *bool      `json:"success"`
	Error   *errorJSON `json:"error"`
}

// workflowCache keeps the account's workflows, so a read of a workflow's instances need not
// list them every time.
type workflowCache struct {
	now  func() time.Time
	mu   sync.Mutex
	at   time.Time
	list []Workflow
}

// Workflows lists the workflows of the scope's script. It reads the account's list anew.
func (c *Client) Workflows(ctx context.Context, scope authz.CloudflareScope) ([]Workflow, error) {
	all, err := c.accountWorkflows(ctx)
	if err != nil {
		return nil, err
	}
	return ofScript(all, scope.Script()), nil
}

// workflowOf checks that the workflow belongs to the scope's script, by the account's list
// read at most workflowListTTL ago. Another script's workflow is not found, as an unknown one.
func (c *Client) workflowOf(ctx context.Context, scope authz.CloudflareScope, name policy.WorkflowName) error {
	c.workflows.mu.Lock()
	list, fresh := c.workflows.list, c.workflows.now().Sub(c.workflows.at) < workflowListTTL
	c.workflows.mu.Unlock()
	if !fresh {
		var err error
		if list, err = c.accountWorkflows(ctx); err != nil {
			return err
		}
	}
	for _, w := range ofScript(list, scope.Script()) {
		if w.Name == name.String() {
			return nil
		}
	}
	return apierr.NotFound("workflow %q not found for service %q", name.String(), scope.Service())
}

func ofScript(all []Workflow, script string) []Workflow {
	var result []Workflow
	for _, w := range all {
		if w.ScriptName == script {
			result = append(result, w)
		}
	}
	return result
}

func (c *Client) accountWorkflows(ctx context.Context) ([]Workflow, error) {
	var all []Workflow
	for page := 1; ; page++ {
		params := url.Values{"per_page": {strconv.Itoa(workflowsPerPage)}, "page": {strconv.Itoa(page)}}
		resp, err := get[[]workflowJSON](ctx, c, "/workflows", params, "workflows not found")
		if err != nil {
			return nil, err
		}
		for _, raw := range resp.Result {
			w := Workflow{Name: raw.Name, ClassName: raw.ClassName, ScriptName: raw.ScriptName, Instances: raw.Instances}
			if w.CreatedOn, err = c.requiredTime(raw.CreatedOn); err != nil {
				return nil, err
			}
			if w.ModifiedOn, err = c.requiredTime(raw.ModifiedOn); err != nil {
				return nil, err
			}
			if w.TriggeredOn, err = c.optionalTime(raw.TriggeredOn); err != nil {
				return nil, err
			}
			all = append(all, w)
		}
		if len(resp.Result) < workflowsPerPage || page >= resp.ResultInfo.TotalPages {
			break
		}
		if page == maxWorkflowPages {
			return nil, apierr.New(api.CodeLimitExceeded, "the account has more than %d workflows", maxWorkflowPages*workflowsPerPage)
		}
	}
	c.workflows.mu.Lock()
	c.workflows.list, c.workflows.at = all, c.workflows.now()
	c.workflows.mu.Unlock()
	return all, nil
}

// WorkflowInstances lists the newest instances of a workflow of the scope's script created in
// r, at most limit of them; more reports that there are others.
func (c *Client) WorkflowInstances(ctx context.Context, scope authz.CloudflareScope, name policy.WorkflowName, status string, r api.TimeRange, limit int) ([]WorkflowInstance, bool, error) {
	if err := c.workflowOf(ctx, scope, name); err != nil {
		return nil, false, err
	}
	limit = min(max(limit, 1), MaxWorkflowInstances)
	params := url.Values{
		"per_page":   {strconv.Itoa(limit)},
		"direction":  {"desc"},
		"date_start": {r.From.UTC().Format(time.RFC3339)},
		"date_end":   {r.To.UTC().Format(time.RFC3339)},
	}
	if status != "" {
		params.Set("status", status)
	}
	path := "/workflows/" + url.PathEscape(name.String()) + "/instances"
	var instances []WorkflowInstance
	for range maxInstancePages {
		resp, err := get[[]instanceJSON](ctx, c, path, params, "workflow "+strconv.Quote(name.String())+" not found")
		if err != nil {
			return nil, false, err
		}
		for _, raw := range resp.Result {
			instance := WorkflowInstance{ID: raw.ID, Status: raw.Status, Trigger: raw.TriggerSource, VersionID: raw.VersionID}
			if instance.CreatedOn, err = c.requiredTime(raw.CreatedOn); err != nil {
				return nil, false, err
			}
			if instance.StartedOn, err = c.optionalTime(raw.StartedOn); err != nil {
				return nil, false, err
			}
			if instance.EndedOn, err = c.optionalTime(raw.EndedOn); err != nil {
				return nil, false, err
			}
			instances = append(instances, instance)
		}
		cursor := resp.ResultInfo.Cursor
		if len(instances) >= limit {
			return instances[:limit], len(instances) > limit || cursor != "", nil
		}
		if cursor == "" || len(resp.Result) == 0 {
			return instances, false, nil
		}
		params.Set("cursor", cursor)
	}
	return instances, true, nil
}

// WorkflowInstance reads one instance of a workflow of the scope's script. simple leaves out
// the steps.
func (c *Client) WorkflowInstance(ctx context.Context, scope authz.CloudflareScope, name policy.WorkflowName, id policy.WorkflowInstanceID, simple bool) (WorkflowInstanceDetail, error) {
	if err := c.workflowOf(ctx, scope, name); err != nil {
		return WorkflowInstanceDetail{}, err
	}
	path := "/workflows/" + url.PathEscape(name.String()) + "/instances/" + url.PathEscape(id.String())
	params := url.Values{}
	if simple {
		params.Set("simple", "true")
	}
	resp, err := get[instanceDetailJSON](ctx, c, path, params, "workflow instance "+strconv.Quote(id.String())+" not found in workflow "+strconv.Quote(name.String()))
	if err != nil {
		return WorkflowInstanceDetail{}, err
	}
	return c.instanceDetail(resp.Result)
}

func (c *Client) instanceDetail(raw instanceDetailJSON) (WorkflowInstanceDetail, error) {
	d := WorkflowInstanceDetail{
		Status:    raw.Status,
		Trigger:   raw.Trigger.Source,
		VersionID: raw.VersionID,
		Success:   raw.Success,
		Error:     workflowError(raw.Error),
		Params:    raw.Params,
		Output:    raw.Output,
		StepCount: raw.StepCount,
	}
	var err error
	if d.Queued, err = c.optionalTime(raw.Queued); err != nil {
		return d, err
	}
	if d.Start, err = c.optionalTime(raw.Start); err != nil {
		return d, err
	}
	if d.End, err = c.optionalTime(raw.End); err != nil {
		return d, err
	}
	for _, rs := range raw.Steps {
		step := WorkflowStep{Name: rs.Name, Type: rs.Type, Success: rs.Success, Finished: rs.Finished, Error: workflowError(rs.Error), Output: rs.Output}
		if rs.Trigger != nil {
			step.Trigger = rs.Trigger.Source
		}
		if step.Start, err = c.optionalTime(rs.Start); err != nil {
			return d, err
		}
		if step.End, err = c.optionalTime(rs.End); err != nil {
			return d, err
		}
		for _, ra := range rs.Attempts {
			attempt := WorkflowAttempt{Success: ra.Success, Error: workflowError(ra.Error)}
			if attempt.Start, err = c.optionalTime(ra.Start); err != nil {
				return d, err
			}
			if attempt.End, err = c.optionalTime(ra.End); err != nil {
				return d, err
			}
			step.Attempts = append(step.Attempts, attempt)
		}
		d.Steps = append(d.Steps, step)
	}
	return d, nil
}

func workflowError(e *errorJSON) *WorkflowError {
	if e == nil {
		return nil
	}
	return &WorkflowError{Name: e.Name, Message: e.Message}
}

func (c *Client) requiredTime(raw *string) (time.Time, error) {
	t, err := c.optionalTime(raw)
	if err != nil {
		return time.Time{}, err
	}
	if t == nil {
		return time.Time{}, apierr.Upstream("source %s returned a workflow without a time", c.source.Name)
	}
	return *t, nil
}

// optionalTime reads an RFC 3339 time; null or empty is none.
func (c *Client) optionalTime(raw *string) (*time.Time, error) {
	if raw == nil || *raw == "" {
		return nil, nil
	}
	t, err := time.Parse(time.RFC3339Nano, *raw)
	if err != nil {
		return nil, apierr.Upstream("source %s returned an invalid time %q", c.source.Name, *raw)
	}
	return &t, nil
}

// get reads an account endpoint. 404 is notFound, 400 is Cloudflare refusing the parameters.
func get[T any](ctx context.Context, c *Client, path string, params url.Values, notFound string) (envelope[T], error) {
	var resp envelope[T]
	target := strings.TrimRight(c.source.URL, "/") + "/accounts/" + url.PathEscape(c.source.CloudflareAccountID) + path
	if len(params) > 0 {
		target += "?" + params.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return resp, err
	}
	req.Header.Set("Accept", "application/json")
	httpResp, err := c.http.Do(req)
	if err != nil {
		return resp, upstream.Wrap(c.source.Name, err)
	}
	defer httpResp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(httpResp.Body, maxBodyBytes))
	if err != nil {
		return resp, upstream.Wrap(c.source.Name, err)
	}
	switch {
	case httpResp.StatusCode == http.StatusNotFound:
		return resp, apierr.NotFound("%s", notFound)
	case httpResp.StatusCode == http.StatusBadRequest:
		return resp, apierr.InvalidRequest("source %s rejected the request: %s", c.source.Name, responseError(data))
	case httpResp.StatusCode < 200 || httpResp.StatusCode >= 300:
		return resp, upstream.Wrap(c.source.Name, &upstream.StatusError{Source: c.source.Name, Status: httpResp.StatusCode, Body: responseError(data)})
	}
	if err := json.Unmarshal(data, &resp); err != nil {
		return resp, apierr.Upstream("source %s returned invalid JSON: %v", c.source.Name, err)
	}
	if !resp.Success {
		return resp, apierr.Upstream("source %s failed: %s", c.source.Name, errorMessage(resp.Errors, "no error message"))
	}
	return resp, nil
}
