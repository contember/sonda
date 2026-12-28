package api

import (
	"fmt"
	"time"
)

// Access is what an identity may read and, for a requester, what else exists. Names only:
// it carries no description, source or data.
type Access struct {
	// Requester reports whether the identity sees the whole catalogue and may request access.
	Requester bool            `json:"requester"`
	Targets   []AccessTarget  `json:"targets"`
	Requests  []AccessRequest `json:"requests"`
}

// AccessTarget is one environment of a project, the unit access is granted in.
type AccessTarget struct {
	Project     string   `json:"project"`
	Environment string   `json:"environment"`
	Services    []string `json:"services"`
	// Capabilities are configured in the services; without the role only the granted ones.
	Capabilities []Capability `json:"capabilities"`
	// Granted are open now in at least one of the services.
	Granted []Capability `json:"granted,omitempty"`
	// Requestable are configured and not granted permanently; always empty without the role.
	Requestable []Capability `json:"requestable,omitempty"`
}

type AccessRequestStatus string

const (
	AccessPending  AccessRequestStatus = "pending"
	AccessApproved AccessRequestStatus = "approved"
	AccessRefused  AccessRequestStatus = "refused"
)

func ParseAccessRequestStatus(s string) (AccessRequestStatus, error) {
	switch status := AccessRequestStatus(s); status {
	case AccessPending, AccessApproved, AccessRefused:
		return status, nil
	}
	return "", fmt.Errorf("unknown access request status %q", s)
}

type AccessRequest struct {
	ID           int64        `json:"id"`
	Project      string       `json:"project"`
	Environment  string       `json:"environment"`
	Capabilities []Capability `json:"capabilities"`
	// Days is 0 for permanent access.
	Days      int                 `json:"days"`
	CreatedAt time.Time           `json:"createdAt"`
	Status    AccessRequestStatus `json:"status"`
	// GrantedCapabilities and GrantedDays are what was approved, which may be less.
	GrantedCapabilities []Capability `json:"grantedCapabilities,omitempty"`
	GrantedDays         *int         `json:"grantedDays,omitempty"`
	Refusal             string       `json:"refusal,omitempty"`
}

type CreateAccessRequest struct {
	Project      string       `json:"project"`
	Environment  string       `json:"environment"`
	Capabilities []Capability `json:"capabilities"`
	// Days is 0 for permanent access, or 7, 30 or 90.
	Days   int    `json:"days"`
	Reason string `json:"reason"`
}
