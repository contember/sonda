package shape

import (
	"math/bits"
	"regexp"
	"strings"

	"github.com/contember/sonda/internal/telemetry"
)

var (
	// secretField matches the name of a secret with its closing quote, and the separator.
	secretField   = regexp.MustCompile(`(?i)([\w.-]*` + telemetry.SecretNamePattern + `)(\\*["']?)(?:\)=|\s*(?:=>|:|={1,3}))\s*`)
	unquotedValue = regexp.MustCompile(`^(?:[^\s"'&,;}\\]|\\+[^\s"'&,;}\\])+`)
	jsonNumber    = regexp.MustCompile(`^-?[0-9][0-9.eE+-]*$`)
	// presence says only whether there is a value.
	presence      = regexp.MustCompile(`(?i)^(?:true|false|null|nil|none|undefined)[.)\]]*$`)
	measuredValue = regexp.MustCompile(`(?i)^-?[0-9]+(?:\.[0-9]+)?(?:e[+-]?[0-9]+)?(?:ns|us|µs|ms|s|m|h|k|%)?[.)\]]*$`)
)

// redactFields replaces the values of fields named like a secret.
func redactFields(s string) string {
	var b strings.Builder
	quotes := openQuotes{text: s}
	written, pos := 0, 0
	for {
		m := secretField.FindStringSubmatchIndex(s[pos:])
		if m == nil {
			return b.String() + s[written:]
		}
		name, nameQuote := s[pos+m[2]:pos+m[3]], s[pos+m[4]:pos+m[5]]
		pos += m[1]
		quotes.advance(pos)
		from, to, mark := secretValue(s, pos, name, nameQuote, &quotes)
		if from < to {
			b.WriteString(s[written:from])
			b.WriteString(mark)
			written, pos, quotes.at = to, to, to
		}
	}
}

// secretValue finds the value at s[at:] of a field whose name ends with nameQuote, and what
// replaces it. from equals to when there is nothing to hide.
func secretValue(s string, at int, name, nameQuote string, quotes *openQuotes) (from, to int, mark string) {
	rest := s[at:]
	if opening := leadingQuote(rest); opening != "" {
		from = at + len(opening)
		mark, depth := opening[len(opening)-1], quoteDepth(len(opening)-1)
		if nameQuote != opening && quotes.isOpen(mark, depth) && closesText(s[from:]) {
			return at, at, ""
		}
		to = from + quotes.contentLength(s[from:], mark, depth)
		if from < to {
			quotes.toggle(mark, depth)
		}
		return from, to, redacted
	}
	// The scope operator, as in AccessToken::decode.
	if strings.HasPrefix(rest, ":") && s[at-1] == ':' {
		return at, at, ""
	}
	value := unquotedValue.FindString(rest)
	switch {
	case strings.Trim(value, "[]{=") == "",
		// A JSON array or object.
		nameQuote != "" && strings.IndexByte("[{", value[0]) >= 0,
		presence.MatchString(value), measured(name, value):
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

// closesText reports whether the text after a quote can follow a closed string.
func closesText(rest string) bool {
	return rest == "" || strings.IndexByte(" \t\r\n,;:)]}", rest[0]) >= 0
}

const maxQuoteDepth = 8

// quoteDepth tells how deep in nested JSON a quote after so many backslashes delimits a string.
// Each level escapes the quotes and backslashes of the one inside, so the delimiters have 0, 1,
// 3, 7, … backslashes, after an even number of escaped ones per level.
func quoteDepth(slashes int) int {
	return min(bits.TrailingZeros(uint(slashes+1)), maxQuoteDepth-1)
}

// quoteSlashes is the number of backslashes of a delimiter at the depth.
func quoteSlashes(depth int) int { return 1<<depth - 1 }

// openQuotes follows which strings are open at a position of a text, so a quote that opens a
// value differs from one that ends a text, as in {"msg":"no token:","n":1}.
type openQuotes struct {
	text           string
	at             int
	double, single [maxQuoteDepth]bool
}

// advance reads the text up to the position. It never goes back, so a text is read once.
func (q *openQuotes) advance(to int) {
	slashes := 0
	for ; q.at < to; q.at++ {
		switch c := q.text[q.at]; c {
		case '\\':
			slashes++
			continue
		case '"', '\'':
			q.toggle(c, quoteDepth(slashes))
		case '\n':
			q.double, q.single = [maxQuoteDepth]bool{}, [maxQuoteDepth]bool{}
		}
		slashes = 0
	}
}

func (q *openQuotes) isOpen(quote byte, depth int) bool {
	if quote == '"' {
		return q.double[depth]
	}
	return q.single[depth]
}

// toggle opens or closes a string. A double quote ends every string nested in its own, and the
// single quotes, which can be apostrophes.
func (q *openQuotes) toggle(quote byte, depth int) {
	if quote == '\'' {
		q.single[depth] = !q.single[depth]
		return
	}
	q.double[depth] = !q.double[depth]
	clear(q.double[depth+1:])
	clear(q.single[:])
}

// contentLength returns the length of a value up to its closing quote, the end of a string around
// it or the end of the line.
func (q *openQuotes) contentLength(s string, quote byte, depth int) int {
	slashes := 0
	for i := range len(s) {
		switch c := s[i]; c {
		case '\\':
			slashes++
			continue
		case '\n', '\r':
			return i
		case '"', '\'':
			d := quoteDepth(slashes)
			if (c == quote && d <= depth) || (c == '"' && quote == '\'' && q.double[d]) {
				return i - quoteSlashes(d)
			}
		}
		slashes = 0
	}
	return len(s)
}

// measured reports whether the field is a number about a token rather than a token.
func measured(name, value string) bool {
	return telemetry.TokenMeasure(name) && measuredValue.MatchString(value)
}
