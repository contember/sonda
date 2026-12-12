package policy

import (
	"strings"
	"testing"
)

func TestParseWorkflowName(t *testing.T) {
	for _, name := range []string{"deploy", "deploy_run-2", "_x", strings.Repeat("a", 64)} {
		if _, err := ParseWorkflowName(name); err != nil {
			t.Errorf("%q: %v", name, err)
		}
	}
	for _, name := range []string{"", "-deploy", "deploy/../other", "deploy run", "a.b", "../x", "%2e%2e", strings.Repeat("a", 65)} {
		if _, err := ParseWorkflowName(name); err == nil {
			t.Errorf("%q accepted", name)
		}
	}
}

func TestParseWorkflowInstanceID(t *testing.T) {
	for _, id := range []string{"run-123", "0b3f9c2e-1d2a-4c3b-9a8f-7e6d5c4b3a21", "_x", "cron:0*;2026-12-12T10:00:00Z", strings.Repeat("a", 271)} {
		if _, err := ParseWorkflowInstanceID(id); err != nil {
			t.Errorf("%q: %v", id, err)
		}
	}
	for _, id := range []string{"", "..", ".", ".hidden", "a/b", "../other", `a\b`, "a?b", "a#b", "a%2Fb", "a b", "a\nb", "-x", strings.Repeat("a", 272)} {
		if _, err := ParseWorkflowInstanceID(id); err == nil {
			t.Errorf("%q accepted", id)
		}
	}
}

func TestParseWorkflowStatus(t *testing.T) {
	if s, err := ParseWorkflowStatus(""); err != nil || s != "" {
		t.Errorf("empty = %q, %v", s, err)
	}
	if _, err := ParseWorkflowStatus("errored"); err != nil {
		t.Error(err)
	}
	if _, err := ParseWorkflowStatus("failed"); err == nil {
		t.Error("unknown status accepted")
	}
}
