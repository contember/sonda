// Package sqlguard checks agent-written PostgreSQL before it runs: one SELECT or WITH
// statement, or an EXPLAIN of one, without words or functions that write or act outside the
// transaction. The database role and the read-only transaction are the real guard; this is a
// second one. It refuses some harmless queries (a column named update must be quoted).
package sqlguard

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Kind tells how the relay runs a checked query: a SELECT through a cursor that caps the
// rows, an EXPLAIN as it is.
type Kind string

const (
	KindSelect  Kind = "select"
	KindExplain Kind = "explain"
)

// Query is a checked query: Text without surrounding whitespace and a trailing semicolon.
type Query struct {
	Kind Kind
	Text string
}

// Refusal is a query the guard does not let run.
type Refusal struct{ Reason string }

func (r *Refusal) Error() string { return r.Reason }

func refuse(format string, args ...any) error {
	return &Refusal{Reason: fmt.Sprintf(format, args...)}
}

// Inside one SELECT these appear only in a write (a data-modifying WITH, SELECT INTO) or a
// row lock (FOR UPDATE, FOR NO KEY UPDATE).
var deniedWords = []string{"insert", "update", "delete", "merge", "truncate", "into"}

var (
	words   = regexp.MustCompile(`[a-z_][a-z0-9_$]*`)
	rowLock = regexp.MustCompile(`(?i)\bfor\s+(?:key\s+)?share\b`)
	// Functions with an effect outside the transaction, one a read-only transaction need not
	// stop, or that run SQL from a string. They are refused as any name, not only before "(":
	// Postgres also calls a one-argument function as (arg).name.
	deniedFunction = regexp.MustCompile(`^(set_config|nextval|setval|pg_terminate_backend|pg_cancel_backend|pg_reload_conf|pg_rotate_logfile|pg_switch_wal|pg_notify|pg_advisory\w*|pg_try_advisory\w*|dblink\w*|lo_(?:creat|create|unlink|import|export|open|close|read|write|lseek|lseek64|tell|tell64|truncate|truncate64|put|get|from_bytea)|loread|lowrite|query_to_\w+|ts_stat|ts_rewrite)$`)
	// names finds plain and quoted identifiers in text with literals and comments blanked.
	names = regexp.MustCompile(`"(?:[^"]|"")*"|[A-Za-z_\x{80}-\x{10FFFF}][\w$\x{80}-\x{10FFFF}]*`)
	// U&"…" names can spell any function in escapes.
	unicodeName = regexp.MustCompile(`(?i)\bu&"`)
	// A parameter needs a value the relay never binds.
	parameter   = regexp.MustCompile(`(?:^|[^\w$\x{80}-\x{10FFFF}])\$[0-9]`)
	optionValue = regexp.MustCompile(`^[a-z0-9_]+$`)
	dollarTag   = regexp.MustCompile(`^\$([A-Za-z_\x{80}-\x{10FFFF}][A-Za-z0-9_\x{80}-\x{10FFFF}]*)?\$`)
)

// explainOptions are the options of EXPLAIN (…) that only describe the plan. GENERIC_PLAN is
// left out: it plans a statement with parameters, which the relay cannot leave unbound.
var explainOptions = []string{"analyze", "verbose", "costs", "settings", "buffers", "serialize", "wal", "timing", "summary", "memory", "format"}

// Check returns the query to run, or a *Refusal.
func Check(sql string) (Query, error) {
	text := strings.TrimSpace(sql)
	text = strings.TrimSpace(strings.TrimSuffix(text, ";"))
	if text == "" {
		return Query{}, refuse("empty query")
	}
	if !utf8.ValidString(text) {
		return Query{}, refuse("the query is not valid UTF-8")
	}
	bare, err := blank(text, false)
	if err != nil {
		return Query{}, err
	}
	if strings.Contains(bare, ";") {
		return Query{}, refuse("one statement only")
	}
	lower := strings.ToLower(bare)
	all := words.FindAllString(lower, -1)
	if len(all) == 0 {
		return Query{}, refuse("only SELECT, WITH or EXPLAIN")
	}
	kind := KindSelect
	switch all[0] {
	case "select", "with":
	case "explain":
		kind = KindExplain
		if err := checkExplain(lower); err != nil {
			return Query{}, err
		}
	default:
		return Query{}, refuse("only SELECT, WITH or EXPLAIN")
	}
	for _, word := range all {
		if slices.Contains(deniedWords, word) {
			return Query{}, refuse("refused word: %s", strings.ToUpper(word))
		}
	}
	if rowLock.MatchString(bare) {
		return Query{}, refuse("refused row lock: FOR SHARE")
	}
	if parameter.MatchString(bare) {
		return Query{}, refuse("parameters ($1) are not supported: write the values into the query")
	}
	named, err := blank(text, true)
	if err != nil {
		return Query{}, err
	}
	if unicodeName.MatchString(named) {
		return Query{}, refuse(`refused U&"…" identifier`)
	}
	for _, name := range names.FindAllString(named, -1) {
		if strings.HasPrefix(name, `"`) {
			name = strings.ReplaceAll(name[1:len(name)-1], `""`, `"`)
		}
		if lower := strings.ToLower(name); deniedFunction.MatchString(lower) {
			return Query{}, refuse("refused function: %s", lower)
		}
	}
	return Query{Kind: kind, Text: text}, nil
}

// checkExplain parses the options of EXPLAIN in the blanked, lower-cased text and requires the
// explained statement to be a SELECT or WITH. The rest of Check applies to it as to any query.
func checkExplain(lower string) error {
	rest := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(lower), "explain"))
	if strings.HasPrefix(rest, "(") {
		end := strings.IndexByte(rest, ')')
		if end < 0 {
			return refuse("EXPLAIN options are not closed")
		}
		for _, option := range strings.Split(rest[1:end], ",") {
			fields := strings.Fields(option)
			if len(fields) == 0 || len(fields) > 2 || !slices.Contains(explainOptions, fields[0]) {
				return refuse("EXPLAIN option %q is not allowed; use %s", strings.TrimSpace(option), strings.ToUpper(strings.Join(explainOptions, ", ")))
			}
			if len(fields) == 2 && !optionValue.MatchString(fields[1]) {
				return refuse("EXPLAIN option %q has an invalid value", strings.TrimSpace(option))
			}
		}
		rest = strings.TrimSpace(rest[end+1:])
	} else {
		for _, legacy := range []string{"analyze", "analyse", "verbose"} {
			if after, ok := cutWord(rest, legacy); ok {
				rest = after
			}
		}
	}
	first := words.FindString(rest)
	if !strings.HasPrefix(rest, first) || (first != "select" && first != "with") {
		return refuse("EXPLAIN only of a SELECT or WITH statement")
	}
	return nil
}

// cutWord removes a leading word followed by whitespace or the end.
func cutWord(s, word string) (string, bool) {
	if !strings.HasPrefix(s, word) {
		return s, false
	}
	after := s[len(word):]
	if after != "" && !strings.ContainsAny(after[:1], " \t\r\n\f\v(") {
		return s, false
	}
	return strings.TrimSpace(after), true
}

// indexRunes finds tag in src at or after from, or returns -1.
func indexRunes(src []rune, from int, tag []rune) int {
	for j := from; j+len(tag) <= len(src); j++ {
		if slices.Equal(src[j:j+len(tag)], tag) {
			return j
		}
	}
	return -1
}

func identifierChar(r rune) bool {
	return r == '_' || r == '$' || r >= 0x80 || (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
}

// blank replaces literals, quoted identifiers and comments with a space, so keywords and
// semicolons are found only in SQL itself. keepIdentifiers keeps quoted identifiers, since
// "set_config"(…) is a call too.
func blank(sql string, keepIdentifiers bool) (string, error) {
	src := []rune(sql)
	var out strings.Builder
	at := func(i int) rune {
		if i < 0 || i >= len(src) {
			return 0
		}
		return src[i]
	}
	hasPrefix := func(i int, p string) bool { return strings.HasPrefix(string(src[i:min(len(src), i+len(p))]), p) }
	// afterLiteral is true while only whitespace and comments follow a '…' literal.
	afterLiteral := false
	i := 0
	for i < len(src) {
		// A dollar quote or an E'…' string starts a token: after an identifier character ($ and
		// non-ASCII included) Postgres reads a$x$ as one identifier.
		tokenStart := i == 0 || !identifierChar(src[i-1])
		var end int
		switch {
		case hasPrefix(i, "--"):
			// Postgres ends a line comment at a carriage return too.
			end = len(src)
			for j := i; j < len(src); j++ {
				if src[j] == '\n' || src[j] == '\r' {
					end = j
					break
				}
			}
		case hasPrefix(i, "/*"):
			// Postgres block comments nest.
			depth := 0
			end = i
			for end < len(src) {
				if hasPrefix(end, "/*") {
					depth++
					end += 2
				} else if hasPrefix(end, "*/") {
					depth--
					end += 2
					if depth == 0 {
						break
					}
				} else {
					end++
				}
			}
			if depth != 0 {
				return "", refuse("unterminated comment")
			}
		case tokenStart && src[i] == '$' && dollarTag.MatchString(string(src[i:])):
			tag := []rune(dollarTag.FindString(string(src[i:])))
			close := indexRunes(src, i+len(tag), tag)
			if close < 0 {
				return "", refuse("unterminated dollar-quoted string")
			}
			end = close + len(tag)
		case src[i] == '\'' || src[i] == '"':
			quote := src[i]
			// Across a newline Postgres joins the two into one literal and reads the second part
			// with the escapes of the first. Without a newline it is a syntax error.
			if quote == '\'' && afterLiteral {
				return "", refuse("a string literal continued by another one is not supported: write it as one")
			}
			// E'…' strings take backslash escapes; '' and "" escape themselves everywhere.
			escapes := quote == '\'' && (at(i-1) == 'e' || at(i-1) == 'E') && (i < 2 || !identifierChar(src[i-2]))
			end = i + 1
			for {
				if end >= len(src) {
					return "", refuse("unterminated quoted string or identifier")
				}
				if escapes && src[end] == '\\' {
					end += 2
					continue
				}
				if src[end] == quote {
					if at(end+1) == quote {
						end += 2
						continue
					}
					end++
					break
				}
				end++
			}
		default:
			afterLiteral = afterLiteral && unicode.IsSpace(src[i])
			out.WriteRune(src[i])
			i++
			continue
		}
		if !hasPrefix(i, "--") && !hasPrefix(i, "/*") {
			afterLiteral = src[i] == '\''
		}
		if keepIdentifiers && src[i] == '"' {
			out.WriteString(string(src[i:end]))
		} else {
			out.WriteByte(' ')
		}
		i = end
	}
	return out.String(), nil
}
