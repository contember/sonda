package query

import (
	"cmp"
	"context"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/connector/fly"
	"github.com/contember/sonda/internal/connector/upstream"
	"github.com/contember/sonda/internal/shape"
)

const (
	// maxCheckOutput bounds the output of a failing health check shown in a container's message.
	maxCheckOutput = 300
	// maxExitError bounds the error of an exit shown in a termination and an event.
	maxExitError = 300
)

// flyWorkloads reads the Machines of one Fly.io app as pods, the images they run as rollouts and
// their lifecycle events as events.
type flyWorkloads struct {
	redactor *shape.Redactor
	scope    authz.FlyScope
	client   *fly.Client
}

func (b flyWorkloads) workloads(ctx context.Context, r api.TimeRange) (workloadState, error) {
	query := fmt.Sprintf("app=%s machines", b.scope.App())
	recordQuery(ctx, b.scope.Target, query)
	machines, truncated, err := b.client.Machines(ctx, b.scope)
	if err != nil {
		return workloadState{}, err
	}
	pods := make([]api.Pod, 0, len(machines))
	var events []api.WorkloadEvent
	for _, m := range machines {
		pods = append(pods, b.shapeMachine(m))
		events = append(events, b.flyEvents(m, r)...)
	}
	slices.SortFunc(pods, func(a, b api.Pod) int { return cmp.Compare(a.Name, b.Name) })
	slices.SortFunc(events, func(a, b api.WorkloadEvent) int {
		return cmp.Or(b.LastSeen.Compare(a.LastSeen), cmp.Compare(a.Object, b.Object), cmp.Compare(a.Reason, b.Reason), cmp.Compare(a.Message, b.Message))
	})
	if events == nil {
		events = []api.WorkloadEvent{}
	}
	return workloadState{
		data:      api.Workloads{Pods: pods, Rollouts: flyRollouts(machines, pods), Events: events},
		truncated: truncated,
		source: api.SourceRef{
			Kind:  "fly",
			Query: query,
			URL:   "https://fly.io/apps/" + url.PathEscape(b.scope.App()) + "/machines",
		},
	}, nil
}

// objects has nothing to show: a Machine's config holds its environment, which Sonda never reads.
func (b flyWorkloads) objects(context.Context) (objectState, error) {
	return objectState{}, apierr.InvalidRequest("service %s runs on Fly.io Machines, which have no objects in Sonda; use workloads", b.scope.Service())
}

// shapeMachine returns the Machine as a pod with one container. It is ready when it is started
// and every health check passes; the failing checks are its reason.
func (b flyWorkloads) shapeMachine(m fly.Machine) api.Pod {
	pod := api.Pod{
		Name:  cmp.Or(m.Name, m.ID),
		Phase: m.State,
		Node:  m.Region,
	}
	if group := m.Config.Metadata.ProcessGroup; group != "" {
		pod.Owner = "ProcessGroup/" + group
	}
	var failing, outputs []string
	for _, check := range m.Checks {
		if check.Status != "passing" {
			failing = append(failing, check.Name+" "+check.Status)
			if output := strings.TrimSpace(check.Output); output != "" {
				outputs = append(outputs, check.Name+": "+output)
			}
		}
	}
	pod.Ready = m.State == "started" && len(failing) == 0
	container := api.Container{
		Name:   cmp.Or(m.Config.Metadata.ProcessGroup, "app"),
		Image:  flyImage(m.ImageRef),
		Digest: m.ImageRef.Digest,
		Ready:  pod.Ready,
	}
	if len(failing) > 0 {
		pod.Reason = b.redactor.Redact("checks " + strings.Join(failing, ", "))
		container.Reason = pod.Reason
		// Redacted before the cut, which could split a secret past what a pattern recognizes.
		container.Message = upstream.Truncate(b.redactor.Redact(strings.Join(outputs, "; ")), maxCheckOutput)
	}
	switch m.State {
	case "started":
		container.State = "running"
	case "stopped", "suspended", "destroyed", "failed":
		container.State = "terminated"
	default:
		// created, starting, stopping, replacing, destroying: transitions with no reason to flag.
		container.State = "waiting"
	}
	for _, e := range m.Events {
		switch {
		case e.Type == "start" && e.Status == "started" && (pod.Started == nil || e.Time().After(*pod.Started)):
			started := e.Time()
			pod.Started = &started
		case e.Ended() && (container.LastTermination == nil || e.Time().After(container.LastTermination.Finished)):
			container.LastTermination = b.flyTermination(e)
		}
	}
	pod.Containers = []api.Container{container}
	return pod
}

func (b flyWorkloads) flyTermination(e fly.Event) *api.Termination {
	exit := e.Exit()
	if exit == nil {
		return &api.Termination{Reason: "Error", Finished: e.Time(), Message: "crash without exit details"}
	}
	reason := "Error"
	switch {
	case exit.OOMKilled:
		reason = "OOMKilled"
	case !e.Crash() && (exit.RequestedStop || exit.ExitCode == 0):
		// A stop Fly asked for (autostop, a deploy) is a normal end, not a crash.
		reason = "Completed"
	}
	return &api.Termination{Reason: reason, ExitCode: exit.ExitCode, Finished: e.Time(), Message: b.exitError(exit)}
}

// exitError returns the free text of an exit, e.g. why Fly refused a start, redacted before
// the cut.
func (b flyWorkloads) exitError(exit *fly.ExitEvent) string {
	texts := slices.DeleteFunc([]string{strings.TrimSpace(exit.Error), strings.TrimSpace(exit.GuestError)}, func(s string) bool { return s == "" })
	return upstream.Truncate(b.redactor.Redact(strings.Join(texts, "; ")), maxExitError)
}

// flyImage names the image as registry/repository:tag, or @digest without a tag.
func flyImage(ref fly.ImageRef) string {
	name := ref.Repository
	if ref.Registry != "" {
		name = ref.Registry + "/" + name
	}
	switch {
	case ref.Tag != "":
		return name + ":" + ref.Tag
	case ref.Digest != "":
		return name + "@" + ref.Digest
	}
	return name
}

// flyRollouts groups the Machines by the image they run, newest first. Fly has no deployment
// object; a group is created when its first Machine was last updated, an approximation of when
// the image was deployed.
func flyRollouts(machines []fly.Machine, pods []api.Pod) []api.Rollout {
	ready := map[string]bool{}
	for _, pod := range pods {
		ready[pod.Name] = pod.Ready
	}
	rollouts := []api.Rollout{}
	index := map[string]int{}
	for _, m := range machines {
		image := flyImage(m.ImageRef)
		key := cmp.Or(m.ImageRef.Digest, image)
		i, ok := index[key]
		if !ok {
			i = len(rollouts)
			index[key] = i
			rollouts = append(rollouts, api.Rollout{Name: key, Images: []string{image}, Created: m.UpdatedAt})
		}
		rollout := &rollouts[i]
		rollout.Replicas++
		if ready[cmp.Or(m.Name, m.ID)] {
			rollout.ReadyReplicas++
		}
		if m.UpdatedAt.Before(rollout.Created) {
			rollout.Created = m.UpdatedAt
		}
	}
	slices.SortStableFunc(rollouts, func(a, b api.Rollout) int { return b.Created.Compare(a.Created) })
	return rollouts
}

// flyEvents returns the Machine's lifecycle events in the range. A crash is a Warning, and so is
// an exit that Fly did not ask for with a non-zero code or an OOM kill.
func (b flyWorkloads) flyEvents(m fly.Machine, r api.TimeRange) []api.WorkloadEvent {
	var events []api.WorkloadEvent
	for _, e := range m.Events {
		at := e.Time()
		if at.Before(r.From) || at.After(r.To) {
			continue
		}
		event := api.WorkloadEvent{
			Type:      "Normal",
			Reason:    b.redactor.Redact(e.Type),
			Object:    "Machine/" + m.ID,
			Message:   b.redactor.Redact(strings.TrimSpace(e.Status + " (" + e.Source + ")")),
			Count:     1,
			FirstSeen: at,
			LastSeen:  at,
		}
		if e.Crash() {
			event.Type = "Warning"
		}
		if exit := e.Exit(); e.Ended() && exit != nil {
			event.Message += fmt.Sprintf(", exit code %d", exit.ExitCode)
			if exit.OOMKilled {
				event.Message += ", OOM killed"
			}
			if text := b.exitError(exit); text != "" {
				event.Message += ": " + text
			}
			if !exit.RequestedStop && (exit.ExitCode != 0 || exit.OOMKilled) {
				event.Type = "Warning"
			}
		}
		events = append(events, event)
	}
	return events
}
