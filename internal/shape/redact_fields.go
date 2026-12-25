package shape

import (
	"math/bits"
	"regexp"
	"strings"

	"github.com/contember/sonda/internal/telemetry"
)

var (
	// secretField matches the name of a secret with its closing quote, and the separator.
	secretField = regexp.MustCompile(`(?i)([\w.-]*` + telemetry.SecretNamePattern + `)(\\*["']?)(?:\)=|\s*(?:=>|:|={1,3}))\s*`)
	// bareName is a name without a prefix or a suffix, for which more values count as a secret.
	bareName      = regexp.MustCompile(`(?i)(?:^|[^0-9A-Za-z_])(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret)$`)
	unquotedValue = regexp.MustCompile(`^(?:[^\s"'&,;}\\]|\\+[^\s"'&,;}\\])+`)
	jsonNumber    = regexp.MustCompile(`^-?[0-9][0-9.eE+-]*$`)
	// presence says only whether there is a value.
	presence      = regexp.MustCompile(`(?i)^(?:true|false|null|nil|none|undefined)[.)\]]*$`)
	measuredValue = regexp.MustCompile(`(?i)^-?[0-9]+(?:\.[0-9]+)?(?:e[+-]?[0-9]+)?(?:ns|us|µs|ms|s|m|h|k|%)?[.)\]]*$`)
)

// redactFields replaces the values of fields named like a secret. A name inside a replaced value
// counts too, because its own value can reach further.
func redactFields(s string) string {
	var b strings.Builder
	written, pos := 0, 0
	for {
		m := secretField.FindStringSubmatchIndex(s[pos:])
		if m == nil {
			return b.String() + s[written:]
		}
		name, nameQuote := s[pos+m[2]:pos+m[3]], s[pos+m[4]:pos+m[5]]
		pos += m[1]
		// Inside a hidden value only a quoted one can reach further, and none past the end of the line.
		if pos < written && (leadingQuote(s[pos:]) == "" || written == len(s) || s[written] == '\n' || s[written] == '\r') {
			continue
		}
		from, to, mark := secretValue(s, pos, name, nameQuote)
		if from >= to || to <= written {
			continue
		}
		if from >= written {
			b.WriteString(s[written:from])
			b.WriteString(mark)
		}
		written = to
	}
}

// secretValue finds the value at s[at:] of a field whose name ends with nameQuote, and what
// replaces it. from equals to when there is nothing to hide.
func secretValue(s string, at int, name, nameQuote string) (from, to int, mark string) {
	rest := s[at:]
	if opening := leadingQuote(rest); opening != "" {
		from = at + len(opening)
		return from, from + quotedLength(s[from:], opening), redacted
	}
	bare := bareName.MatchString(name)
	// The scope operator, as in AccessToken::decode.
	if !bare && strings.HasPrefix(rest, ":") && s[at-1] == ':' {
		return at, at, ""
	}
	inJSON := strings.HasSuffix(nameQuote, `"`) || strings.HasSuffix(nameQuote, "'")
	if inJSON && (strings.HasPrefix(rest, "[") || strings.HasPrefix(rest, "{")) {
		if !bare {
			return at, at, ""
		}
		at += len(rest) - len(strings.TrimLeft(rest, "[{"))
	}
	value := unquotedValue.FindString(s[at:])
	if inJSON {
		value = strings.TrimRight(value, "]")
	}
	if strings.Trim(value, "[]{=") == "" || presence.MatchString(value) || !bare && measured(name, value) {
		return at, at, ""
	}
	mark = redacted
	if strings.HasSuffix(nameQuote, `"`) && jsonNumber.MatchString(value) {
		quote := strings.Repeat(`\`, quoteSlashes(quoteDepth(len(nameQuote)-1))) + `"`
		mark = quote + redacted + quote
	}
	return at, at + len(value), mark
}

// leadingQuote returns the quote s starts with, backslashes included, or "".
func leadingQuote(s string) string {
	slashes := len(s) - len(strings.TrimLeft(s, `\`))
	if slashes == len(s) || (s[slashes] != '"' && s[slashes] != '\'') {
		return ""
	}
	return s[:slashes+1]
}

// quoteDepth tells how deep in nested JSON a quote after so many backslashes delimits a string.
// Each level escapes the quotes and backslashes of the one inside, so the delimiters have 0, 1,
// 3, 7, … backslashes, after an even number of escaped ones per level.
func quoteDepth(slashes int) int {
	return bits.TrailingZeros(uint(slashes + 1))
}

// quoteSlashes is the number of backslashes of a delimiter at the depth.
func quoteSlashes(depth int) int { return 1<<depth - 1 }

// quotedLength returns the length of a value after its opening quote: up to the closing one, or
// the rest of the line when that is missing or the text after it does not look like the next field.
func quotedLength(s, opening string) int {
	quote, depth := opening[len(opening)-1], quoteDepth(len(opening)-1)
	slashes, certain := 0, true
	for i := range len(s) {
		c := s[i]
		if c == '\n' || c == '\r' {
			return i
		}
		if d := quoteDepth(slashes); certain && c == quote && d <= depth {
			after := s[i+1:]
			if after == "" || strings.IndexByte(" \t\r\n,;&)]}\"'\\", after[0]) >= 0 && !reopens(after, opening) {
				return i - quoteSlashes(d)
			}
			certain = false
		}
		if c == '\\' {
			slashes++
		} else {
			slashes = 0
		}
	}
	return len(s)
}

// reopens reports whether a value goes on after its closing quote, as in 'a”b' or 'a'\”b'.
func reopens(after, opening string) bool {
	next := leadingQuote(after)
	return len(next) >= len(opening) && next[len(next)-1] == opening[len(opening)-1]
}

// measured reports whether the field is a number about a token rather than a token.
func measured(name, value string) bool {
	return telemetry.TokenMeasure(name) && measuredValue.MatchString(value)
}
