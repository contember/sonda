package shape

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/contember/sonda/internal/telemetry"
)

const redacted = "[REDACTED]"

type redactRule struct {
	pattern     *regexp.Regexp
	replacement string
}

// defaultRules catch common secret shapes. Redaction reduces risk; it is not a guarantee.
var defaultRules = []redactRule{
	{regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._~+/-]+=*`), "Bearer " + redacted},
	{regexp.MustCompile(`(?i)\bbasic\s+[A-Za-z0-9+/]{8,}=*`), "Basic " + redacted},
	{regexp.MustCompile(`://(?:[^/\s:@]+:[^/\s@]+|:[^/\s@"]+)@`), "://" + redacted + "@"},
	{regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`), redacted},
	{regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`), redacted},
	{regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)`), redacted},
}

type Redactor struct {
	extra []redactRule
}

// NewRedactor combines the default rules with extra patterns from the configuration.
func NewRedactor(extra []string) (*Redactor, error) {
	var rules []redactRule
	for _, pattern := range extra {
		re, err := regexp.Compile(pattern)
		if err != nil {
			return nil, fmt.Errorf("redact pattern %q: %w", pattern, err)
		}
		rules = append(rules, redactRule{pattern: re, replacement: redacted})
	}
	return &Redactor{extra: rules}, nil
}

func (r *Redactor) Redact(s string) string {
	for _, rule := range defaultRules {
		s = rule.pattern.ReplaceAllString(s, rule.replacement)
	}
	s = redactFields(s)
	for _, rule := range r.extra {
		s = rule.pattern.ReplaceAllString(s, rule.replacement)
	}
	return s
}

// RedactValue redacts a value that comes apart from its name, such as a label. Under the name of a
// secret it is replaced whole, but for true, false and token counts. Other rules see it alone and
// as key=value.
func (r *Redactor) RedactValue(key, value string) string {
	if value == "" {
		return ""
	}
	if telemetry.SecretName(key) && value != "true" && value != "false" && !measured(key, value) {
		return redacted
	}
	value = r.Redact(value)
	line := r.Redact(key + "=" + value)
	if result, ok := strings.CutPrefix(line, key+"="); ok {
		return result
	}
	// A rule rewrote the key: only the key, or the value with it.
	if strings.HasSuffix(line, "="+value) {
		return value
	}
	return redacted
}

// RedactLabels returns a copy of the labels with RedactValue applied.
func (r *Redactor) RedactLabels(labels map[string]string) map[string]string {
	result := make(map[string]string, len(labels))
	for key, value := range labels {
		result[key] = r.RedactValue(key, value)
	}
	return result
}
