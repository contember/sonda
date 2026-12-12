package policy

import (
	"regexp"
	"slices"
	"strings"

	"github.com/contember/sonda/internal/apierr"
)

// workflowName is the form Cloudflare requires of a workflow name.
var workflowName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]{0,63}$`)

// workflowInstanceID allows user-chosen IDs (^[A-Za-z0-9_][A-Za-z0-9_-]*$, at most 100) and the
// longer IDs Cloudflare derives for cron triggers (at most 271). The first character is never a
// dot and "/", "\", "?", "#" and "%" are refused, so the ID is always one path segment.
var workflowInstanceID = regexp.MustCompile(`^[A-Za-z0-9_][!"$&'()*+,\-.0-9:;<=>@A-Z\[\]^_` + "`" + `a-z{|}~]{0,270}$`)

// WorkflowStatuses are the instance statuses Cloudflare filters by.
var WorkflowStatuses = []string{"queued", "running", "paused", "errored", "terminated", "complete", "waitingForPause", "waiting", "rollingBack"}

// WorkflowName names a workflow in an upstream path. It only has the form of a name: the
// connector checks that the workflow belongs to the scope's script.
type WorkflowName struct {
	name string
}

func (n WorkflowName) String() string { return n.name }

func ParseWorkflowName(name string) (WorkflowName, error) {
	if !workflowName.MatchString(name) {
		return WorkflowName{}, apierr.InvalidRequest("workflow %q must be a workflow name: letters, digits, _ and -, at most 64 characters", name)
	}
	return WorkflowName{name: name}, nil
}

// WorkflowInstanceID names one instance of a workflow in an upstream path.
type WorkflowInstanceID struct {
	id string
}

func (id WorkflowInstanceID) String() string { return id.id }

func ParseWorkflowInstanceID(id string) (WorkflowInstanceID, error) {
	if !workflowInstanceID.MatchString(id) {
		return WorkflowInstanceID{}, apierr.InvalidRequest("instance %q must be a workflow instance ID: at most 271 printable characters without spaces, / \\ ? # or %%, starting with a letter, digit or _", id)
	}
	return WorkflowInstanceID{id: id}, nil
}

// ParseWorkflowStatus returns a status filter; empty means every status.
func ParseWorkflowStatus(status string) (string, error) {
	if status != "" && !slices.Contains(WorkflowStatuses, status) {
		return "", apierr.InvalidRequest("unknown instance status %q, expected one of %s", status, strings.Join(WorkflowStatuses, ", "))
	}
	return status, nil
}
