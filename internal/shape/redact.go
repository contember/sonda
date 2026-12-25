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

var (
	// secretField matches the name of a secret with its closing quote, and the separator.
	secretField   = regexp.MustCompile(`(?i)([\w.-]*` + telemetry.SecretNamePattern + `)(\\*["']?)(?:\)=|\s*(?:=>|:|={1,3}))\s*`)
	unquotedValue = regexp.MustCompile(`^(?:[^\s"'&,;}\\]|\\+[^\s"'&,;}\\])+`)
	jsonNumber    = regexp.MustCompile(`^-?[0-9][0-9.eE+-]*$`)
	// presence says only whether there is a value.
	presence = regexp.MustCompile(`(?i)^(?:true|false|null|nil|none|undefined)[.)\]]*$`)
	// measuredName with a measuredValue is a number about a token, such as max_token=4096.
	measuredName  = regexp.MustCompile(`(?i)(?:per|first|last|max|min|avg|total|num|input|output|prompt|completion|cached?|reasoning|image|audio)[_.-]?token$`)
	measuredValue = regexp.MustCompile(`(?i)^-?[0-9]+(?:\.[0-9]+)?(?:e[+-]?[0-9]+)?(?:ns|us|µs|ms|s|m|h|k|%)?[.)\]]*$`)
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

func redactFields(s string) string {
	var b strings.Builder
	written, pos := 0, 0
	for {
		m := secretField.FindStringSubmatchIndex(s[pos:])
		if m == nil {
			return b.String() + s[written:]
		}
		name, quote := s[pos+m[2]:pos+m[3]], s[pos+m[4]:pos+m[5]]
		pos += m[1]
		from, to, mark := secretValue(s, pos, name, quote)
		if from < to {
			b.WriteString(s[written:from])
			b.WriteString(mark)
			written, pos = to, to
		}
	}
}

// secretValue finds the value at s[at:] of a field whose name ends with quote, and what replaces
// it. from equals to when there is nothing to hide.
func secretValue(s string, at int, name, quote string) (from, to int, mark string) {
	rest := s[at:]
	if slashes := len(rest) - len(strings.TrimLeft(rest, `\`)); slashes < len(rest) && strings.IndexByte(`"'`, rest[slashes]) >= 0 {
		opening := rest[:slashes+1]
		from = at + len(opening)
		if quote != opening && closesText(s[from:]) {
			return at, at, ""
		}
		return from, from + quotedLength(s[from:], opening), redacted
	}
	value := unquotedValue.FindString(rest)
	switch {
	case strings.Trim(value, "[]{=") == "",
		// A JSON array or object.
		quote != "" && strings.IndexByte("[{", value[0]) >= 0,
		// The scope operator, as in AccessToken::decode.
		value[0] == ':' && s[at-1] == ':',
		presence.MatchString(value), measured(name, value):
		return at, at, ""
	}
	mark = redacted
	if strings.HasSuffix(quote, `"`) && jsonNumber.MatchString(value) {
		mark = quote + redacted + quote
	}
	return at, at + len(value), mark
}

// closesText reports whether the quote before rest ends a text, as in {"msg":"no token:","n":1},
// rather than opens a value.
func closesText(rest string) bool {
	if rest == "" || strings.IndexByte(" \t\r\n", rest[0]) >= 0 {
		return true
	}
	return strings.IndexByte(",;:)]}", rest[0]) >= 0 && (len(rest) == 1 || strings.IndexByte(" \t\r\n,;:)]}[{\"'\\", rest[1]) >= 0)
}

// quotedLength returns the length of the content up to its closing quote. Each level of JSON in a
// string doubles the backslashes, so the ones before a quote tell its level: fewer than in opening
// end an outer string, which ends the value too.
func quotedLength(s, opening string) int {
	level, quote := len(opening)-1, opening[len(opening)-1]
	slashes := 0
	for i := range len(s) {
		switch c := s[i]; {
		case c == '\\':
			slashes++
			continue
		case c == '\n' || c == '\r':
			return i
		case c == quote && (slashes < level || slashes%(2*(level+1)) == level):
			return i - min(slashes, level)
		case c == '"' && quote == '\'':
			return i - slashes
		}
		slashes = 0
	}
	return len(s)
}

// measured reports whether the field is a number about a token rather than a token.
func measured(name, value string) bool {
	return measuredName.MatchString(name) && measuredValue.MatchString(value)
}
