package shape

import (
	"fmt"
	"regexp"
	"strings"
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
	{regexp.MustCompile(`://[^/\s:@]*:[^/\s@]+@`), "://" + redacted + "@"},
	{regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`), redacted},
	{regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`), redacted},
	{regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)`), redacted},
}

// secretName ends a field name that holds a secret, such as db_password or accessToken. Only the
// listed suffixes may follow, so token_count or secret_name are no match.
const secretName = `(?:password|passwd|pwd|secret(?:[_-]?key(?:[_-]?base)?)?|token|api[_-]?key|access[_-]?key)` +
	`(?:[_.-]?(?:hash|digest|value|confirm(?:ation)?|repeat|old|new|plain|raw|encoded|encrypted|base64|extracted|` +
	`prod(?:uction)?|staging|dev|test|live|v?[0-9]+)){0,2}`

var (
	// secretField matches a name, a separator with the opening quote, and a value: up to its
	// closing quote, or unquoted up to a delimiter. In JSON nested in a string the quotes carry
	// backslashes. A quote before a delimiter closes a text that ends in the name, as in "no token:".
	secretField = regexp.MustCompile(`(?i)([\w.-]*` + secretName + `)` +
		`(?:\\*["']?\s*(?:=>|:|={1,3})|\)=)\s*` +
		`(?:"([^"\\\s,}\]](?:[^"\\\r\n]|\\.)*|\\.(?:[^"\\\r\n]|\\.)*)` +
		`|\\+"([^"\\\s,}\]](?:[^"\\\r\n]|\\+[^"\\\r\n])*)` +
		`|'([^'\\\s,}\]](?:[^'\\\r\n]|\\.)*)` +
		`|((?:[^\s"'&,;}\\]|\\+[^\s"'&,;}\\])+))`)
	secretKey = regexp.MustCompile(`(?i)` + secretName + `\)?$`)
	// measuredName with a measuredValue is a number about a token, such as max_token=4096.
	measuredName  = regexp.MustCompile(`(?i)(?:per|first|last|max|min|avg|total|num|input|output|prompt|completion|cached)[_.-]?token$`)
	measuredValue = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+)?(?:[a-zµ]{1,2}|%)?$`)
	// noSecret is a value that says only whether there is one, the start of a JSON container, or
	// the rest of an operator, as in token == "".
	noSecret = regexp.MustCompile(`(?i)^(?:true|false|null|nil|none|undefined|[\[\]{=]+)$`)
)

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

// RedactValue redacts a value that comes apart from its name, such as a label. A value under the
// name of a secret is redacted whole; other rules see it alone and as key=value.
func (r *Redactor) RedactValue(key, value string) string {
	if value != "" && secretKey.MatchString(key) && holdsSecret(key, value) {
		return redacted
	}
	value = r.Redact(value)
	prefix := key + "="
	// A rule that rewrites the key leaves the value to the rules that matched it alone.
	if result, ok := strings.CutPrefix(r.Redact(prefix+value), prefix); ok {
		return result
	}
	return value
}

// RedactLabels returns a copy of the labels with RedactValue applied.
func (r *Redactor) RedactLabels(labels map[string]string) map[string]string {
	result := make(map[string]string, len(labels))
	for key, value := range labels {
		result[key] = r.RedactValue(key, value)
	}
	return result
}

func redactFields(s string) string {
	var b strings.Builder
	end := 0
	for _, m := range secretField.FindAllStringSubmatchIndex(s, -1) {
		for group := 4; group < len(m); group += 2 {
			from, to := m[group], m[group+1]
			// :: is a scope operator, as in AccessToken::decode.
			if from < 0 || strings.HasPrefix(s[from-1:to], "::") || !holdsSecret(s[m[2]:m[3]], s[from:to]) {
				continue
			}
			b.WriteString(s[end:from])
			b.WriteString(redacted)
			end = to
		}
	}
	if end == 0 {
		return s
	}
	return b.String() + s[end:]
}

// holdsSecret reports whether the value of a field with a secret's name can be one.
func holdsSecret(name, value string) bool {
	return !noSecret.MatchString(value) && !(measuredName.MatchString(name) && measuredValue.MatchString(value))
}
