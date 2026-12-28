package httpapi

import (
	"net/http"
	"slices"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/access"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/audit"
	"github.com/contember/sonda/internal/store"
)

// listAccess answers for the token's own identity only.
func (s *Server) listAccess(r *http.Request) (any, error) {
	overview, err := s.access.Overview(r.Context(), identityFrom(r.Context()).Name)
	if err != nil {
		return nil, err
	}
	result := api.Access{Requester: overview.Requester, Targets: []api.AccessTarget{}, Requests: []api.AccessRequest{}}
	project := r.URL.Query().Get("project")
	for _, target := range overview.Targets {
		if project != "" && target.Project != project {
			continue
		}
		result.Targets = append(result.Targets, accessTarget(target))
	}
	for _, request := range overview.Requests {
		if project != "" && request.Project != project {
			continue
		}
		result.Requests = append(result.Requests, accessRequest(request))
	}
	if project != "" && len(result.Targets) == 0 && len(result.Requests) == 0 {
		return nil, apierr.NotFound("project %q not found", project)
	}
	return api.Response[api.Access]{Data: result}, nil
}

// requestAccess files a request of the token's own identity. Nothing in this API approves one.
func (s *Server) requestAccess(r *http.Request) (any, error) {
	var body api.CreateAccessRequest
	if err := decodeBody(r, &body); err != nil {
		return nil, err
	}
	request, err := s.access.Request(r.Context(), identityFrom(r.Context()).Name, body, true)
	if err != nil {
		return nil, err
	}
	audit.FromContext(r.Context()).AddQuery("", request.Environment, access.Describe(request))
	return api.Response[api.AccessRequest]{Data: accessRequest(request)}, nil
}

func accessTarget(target access.Target) api.AccessTarget {
	services := make([]string, len(target.Services))
	for i, svc := range target.Services {
		services[i] = svc.Name
	}
	return api.AccessTarget{
		Project:      target.Project,
		Environment:  target.Environment,
		Services:     services,
		Capabilities: target.Capabilities,
		Granted:      target.Granted,
		Requestable:  target.Requestable,
	}
}

func accessRequest(r store.AccessRequest) api.AccessRequest {
	result := api.AccessRequest{
		ID:           r.ID,
		Project:      r.Project,
		Environment:  r.Environment,
		Capabilities: slices.Clone(r.Capabilities),
		Days:         r.DurationDays,
		CreatedAt:    r.CreatedAt.UTC(),
		Status:       r.Status,
		Refusal:      r.Refusal,
	}
	if r.Status == api.AccessApproved {
		result.GrantedCapabilities, result.GrantedDays = r.GrantedCapabilities, &r.GrantedDurationDays
	}
	return result
}
