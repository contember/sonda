// Package insights splits a CloudWatch Logs Insights (CWLI) query into pipeline stages and
// finds its bare words and field references without parsing the whole language. Words inside strings, regexes,
// backtick-quoted field names and comments are skipped, so a caller can ban a keyword
// everywhere it can take effect. AWS publishes no grammar, so the lexer accepts only input on
// which every plausible reading of the delimiters agrees, and rejects everything else.
package insights

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// MaxRows is the most rows one Logs Insights query returns.
const MaxRows = 10000

// Query is a lexed Logs Insights query.
type Query struct {
	commands []string
	nested   []string
	words    []string
	stages   []Stage
}

// Stage is one top-level stage of a query with the fields it references. A reference inside
// parentheses or brackets, a subquery included, belongs to the top-level stage around it.
type Stage struct {
	Command string
	// Fields are the field names the stage reads, as written: every bare word that is not a
	// keyword in its position, a function name, a number or a duration, and every
	// backtick-quoted name (@`name` as @name). A word starting with a digit that is not a plain
	// number or duration is a field too, so a caller with an allowlist refuses it. A "*" outside
	// count(*) and multiplication is among them as "*", as it may stand for every field.
	Fields []string
	// Functions are the lower-cased names of the functions the stage calls: plain identifiers
	// directly before '('.
	Functions []string
	// Aliases are the names that "as" declares in a stats stage; they are not among Fields.
	Aliases []string
	// Subquery is set when the stage has "in" followed by '(', the start of a subquery.
	Subquery bool
}

// Commands returns the lower-cased command word of each top-level stage, in query order.
func (q Query) Commands() []string { return append([]string(nil), q.commands...) }

// NestedCommands returns the lower-cased command word of each stage that follows a '|' inside
// parentheses or brackets, as in a subquery. The first stage of a subquery directly follows
// '(' and cannot be told from an expression, so it is not among them.
func (q Query) NestedCommands() []string { return append([]string(nil), q.nested...) }

// Stages returns the top-level stages in query order, as a copy.
func (q Query) Stages() []Stage {
	out := make([]Stage, len(q.stages))
	for i, stage := range q.stages {
		out[i] = Stage{Command: stage.Command, Fields: slices.Clone(stage.Fields), Functions: slices.Clone(stage.Functions), Aliases: slices.Clone(stage.Aliases), Subquery: stage.Subquery}
	}
	return out
}

// Words returns every lower-cased run of ASCII letters, digits and underscores outside
// strings, regexes, backtick-quoted names and comments, including the command words.
func (q Query) Words() []string { return append([]string(nil), q.words...) }

// Parse lexes a query. It fails closed on anything it does not understand.
func Parse(query string) (Query, error) {
	return parse(query, false)
}

// parse with ignoreClasses reads regexes the way a lexer does that knows no character
// classes; tests check that it agrees with Parse on every accepted query.
func parse(query string, ignoreClasses bool) (Query, error) {
	if !utf8.ValidString(query) {
		return Query{}, errors.New("query is not valid UTF-8")
	}
	l := &lexer{text: query, ignoreClasses: ignoreClasses}
	if err := l.run(); err != nil {
		return Query{}, err
	}
	return Query{commands: l.commands, nested: l.nested, words: l.words, stages: l.stages}, nil
}

type tokenKind int

const (
	tokenNone tokenKind = iota
	tokenCommand
	tokenWord
	tokenName
	tokenString
	tokenRegex
	tokenOpen
	tokenClose
	tokenComma
	tokenOperator
)

type token struct {
	kind tokenKind
	text string // lower-cased for words, the operator for operators
	// operand is set for a token that can end a value: a field, number, alias, string, regex,
	// backtick-quoted name or closing bracket.
	operand bool
	// field is set for a word recorded as a field reference, which a following '(' turns into a
	// function name.
	field bool
	// alias is set for a word that "as" declares, function for a word that a '(' follows.
	alias    bool
	function bool
	// keyword is the keyword a word stands for in its position, empty for none.
	keyword string
}

// keywords are words that never stand for a value, so they cannot precede "like" as its operand.
var keywords = map[string]bool{"and": true, "or": true, "not": true, "like": true, "in": true, "by": true, "as": true, "asc": true, "desc": true}

type lexer struct {
	text     string
	pos      int
	brackets []byte
	commands []string
	nested   []string
	words    []string
	// ignoreClasses turns off character class tracking in regexes.
	ignoreClasses bool
	// history holds the last three tokens of the current stage, newest last.
	history []token
	// expectCommand is set at the start of every stage, top-level or nested.
	expectCommand bool
	// command is the command of the current stage at any depth, and argTokens counts the
	// tokens after it.
	command   string
	argTokens int
	// stages are the top-level stages with their field references.
	stages []Stage
}

func (l *lexer) errorf(format string, args ...any) error {
	return fmt.Errorf("at offset %d: %s", l.pos, fmt.Sprintf(format, args...))
}

func (l *lexer) run() error {
	l.startStage()
	for {
		if err := l.skipSpace(); err != nil {
			return err
		}
		if l.pos >= len(l.text) {
			break
		}
		if err := l.next(); err != nil {
			return err
		}
	}
	if l.expectCommand {
		if len(l.commands) == 0 {
			return errors.New("query is empty")
		}
		return l.errorf("expected a command after '|'")
	}
	if len(l.brackets) > 0 {
		return l.errorf("missing closing %q", closing(l.brackets[len(l.brackets)-1]))
	}
	return nil
}

func (l *lexer) startStage() {
	l.expectCommand = true
	l.command = ""
	l.argTokens = 0
	l.history = l.history[:0]
}

func (l *lexer) next() error {
	c := l.text[l.pos]
	if l.expectCommand {
		return l.commandWord()
	}
	switch {
	case c == '|':
		l.pos++
		l.startStage()
		return nil
	case isWordByte(c):
		return l.word()
	case c == '`':
		return l.name("")
	case c == '"' || c == '\'':
		if _, err := l.literal(c, tokenString, false); err != nil {
			return err
		}
		l.push(token{kind: tokenString, operand: true})
		return nil
	case c == '/':
		if !l.regexAllowed() {
			return l.errorf("'/' is supported only as a regex delimiter after like, =~, !~, '(' or ',' and in parse")
		}
		if _, err := l.literal('/', tokenRegex, true); err != nil {
			return err
		}
		l.push(token{kind: tokenRegex, operand: true})
		return nil
	case c == '(' || c == '[':
		if c == '(' {
			l.openParenthesis()
		}
		l.brackets = append(l.brackets, c)
		l.pos++
		l.push(token{kind: tokenOpen, text: string(c)})
		return nil
	case c == ')' || c == ']':
		if len(l.brackets) == 0 || closing(l.brackets[len(l.brackets)-1]) != c {
			return l.errorf("unexpected %q", c)
		}
		l.brackets = l.brackets[:len(l.brackets)-1]
		l.pos++
		l.push(token{kind: tokenClose, text: string(c), operand: true})
		return nil
	case c == ',':
		l.pos++
		l.push(token{kind: tokenComma, text: ","})
		return nil
	case isOperatorByte(c):
		start := l.pos
		for l.pos < len(l.text) && isOperatorByte(l.text[l.pos]) {
			l.pos++
		}
		operator := l.text[start:l.pos]
		if strings.Contains(operator, "*") && !l.starAllowed(operator) {
			l.addField("*")
		}
		l.push(token{kind: tokenOperator, text: operator})
		return nil
	}
	r, _ := utf8.DecodeRuneInString(l.text[l.pos:])
	return l.errorf("unexpected character %q", r)
}

func (l *lexer) push(t token) {
	if l.command != "" {
		l.argTokens++
	}
	l.history = append(l.history, t)
	if len(l.history) > 3 {
		l.history = l.history[1:]
	}
}

// back returns the n-th previous token of the stage, 1 being the newest.
func (l *lexer) back(n int) token {
	if n > len(l.history) {
		return token{}
	}
	return l.history[len(l.history)-n]
}

// commandWord reads the first token of a stage, which must be a plain word.
func (l *lexer) commandWord() error {
	start := l.pos
	for l.pos < len(l.text) && isWordByte(l.text[l.pos]) {
		l.pos++
	}
	word := l.text[start:l.pos]
	if !isCommand(word) {
		l.pos = start
		return l.errorf("expected a command at the start of a stage")
	}
	command := strings.ToLower(word)
	if len(l.brackets) == 0 {
		l.commands = append(l.commands, command)
		l.stages = append(l.stages, Stage{Command: command})
	} else {
		l.nested = append(l.nested, command)
	}
	l.words = append(l.words, command)
	l.expectCommand = false
	l.push(token{kind: tokenCommand, text: command})
	l.command = command
	return nil
}

// word reads an identifier, a number or a duration. A lone "@" followed by a backtick is the
// system-field form @`name`.
func (l *lexer) word() error {
	start := l.pos
	for l.pos < len(l.text) && isWordByte(l.text[l.pos]) {
		l.pos++
	}
	text := l.text[start:l.pos]
	if text == "@" && l.pos < len(l.text) && l.text[l.pos] == '`' {
		return l.name("@")
	}
	l.addWords(text)
	l.push(l.classifyWord(text))
	return nil
}

// name reads a backtick-quoted name; prefix is "@" for the system-field form @`name`.
func (l *lexer) name(prefix string) error {
	content, err := l.literal('`', tokenName, false)
	if err != nil {
		return err
	}
	t := token{kind: tokenName, operand: true}
	if l.back(1).keyword == "as" {
		l.declareAlias(prefix + content)
	} else {
		l.addField(prefix + content)
		t.field = true
	}
	l.push(t)
	return nil
}

// classifyWord decides what a bare word stands for in its position: an alias declared by
// "as", a keyword, a number or duration, or a field reference. A field followed by '(' becomes
// a function name in openParenthesis.
func (l *lexer) classifyWord(text string) token {
	lower := strings.ToLower(text)
	t := token{kind: tokenWord, text: lower, operand: true}
	switch {
	case l.back(1).keyword == "as":
		l.declareAlias(text)
		t.alias = true
	case l.isKeyword(lower):
		t.operand = false
		t.keyword = lower
	case isNumber(text):
	default:
		l.addField(text)
		t.field = true
	}
	return t
}

// isKeyword reports whether a word is a keyword where it stands. Only "not" is one everywhere;
// the others are keywords only after an operand, and by, as, asc and desc only at the top
// level of the stage that uses them, so elsewhere they count as field references.
func (l *lexer) isKeyword(lower string) bool {
	afterOperand := l.back(1).operand
	switch lower {
	case "not":
		return true
	case "and", "or":
		return afterOperand
	case "like", "in":
		return afterOperand || l.back(1).keyword == "not" && l.back(2).operand
	case "by", "as":
		return afterOperand && l.topLevelCommand() == "stats"
	case "asc", "desc":
		return afterOperand && l.topLevelCommand() == "sort"
	}
	return false
}

// topLevelCommand is the command of the current stage when the lexer is outside brackets.
func (l *lexer) topLevelCommand() string {
	if len(l.brackets) > 0 || len(l.stages) == 0 {
		return ""
	}
	return l.stages[len(l.stages)-1].Command
}

// openParenthesis runs before a '(' is pushed. It turns a preceding plain identifier from a
// field reference or an alias into a function name, and marks "in (" as a subquery.
func (l *lexer) openParenthesis() {
	stage := l.stage()
	if stage == nil {
		return
	}
	prev := l.back(1)
	switch {
	case prev.keyword == "in":
		stage.Subquery = true
	case prev.kind == tokenWord && (prev.field || prev.alias) && functionName.MatchString(prev.text):
		if prev.field {
			stage.Fields = stage.Fields[:len(stage.Fields)-1]
		} else {
			stage.Aliases = stage.Aliases[:len(stage.Aliases)-1]
		}
		stage.Functions = append(stage.Functions, prev.text)
		last := &l.history[len(l.history)-1]
		last.field, last.alias, last.function = false, false, true
	}
}

// starAllowed reports whether a '*' operator, read but not pushed yet, is the sole argument of
// count() or a multiplication between two operands. Anywhere else it may stand for every field.
func (l *lexer) starAllowed(operator string) bool {
	if operator != "*" {
		return false
	}
	next := l.peek()
	open, function := l.back(1), l.back(2)
	if open.kind == tokenOpen && open.text == "(" && function.function && function.text == "count" {
		return next == ')'
	}
	return l.back(1).operand && (isWordByte(next) || strings.IndexByte("`\"'(", next) >= 0)
}

// peek returns the next byte after spaces and line breaks, or 0 at the end.
func (l *lexer) peek() byte {
	for i := l.pos; i < len(l.text); i++ {
		if c := l.text[i]; c != ' ' && c != '\t' && c != '\n' && c != '\r' {
			return c
		}
	}
	return 0
}

func (l *lexer) stage() *Stage {
	if len(l.stages) == 0 {
		return nil
	}
	return &l.stages[len(l.stages)-1]
}

func (l *lexer) addField(name string) {
	if stage := l.stage(); stage != nil {
		stage.Fields = append(stage.Fields, name)
	}
}

func (l *lexer) declareAlias(name string) {
	if stage := l.stage(); stage != nil {
		stage.Aliases = append(stage.Aliases, name)
	}
}

var (
	functionName = regexp.MustCompile(`^[a-z_][a-z0-9_]*$`)
	// number matches integers, decimals and durations such as 5m in bin(5m).
	number = regexp.MustCompile(`^[0-9]+(\.[0-9]+)?$|^[0-9]+(ms|s|m|h|d|w|mo|q|y)$`)
)

func isNumber(text string) bool { return number.MatchString(strings.ToLower(text)) }

func (l *lexer) addWords(text string) {
	for _, part := range strings.FieldsFunc(text, func(r rune) bool { return !isAlnum(r) }) {
		l.words = append(l.words, strings.ToLower(part))
	}
}

// literal reads a string, regex or backtick-quoted name. A backslash escapes the next
// character, but never the closing delimiter: without that rule a lexer that ignores escapes
// would end the literal earlier and see the rest as query text. For the same reason a regex
// may not contain '/' inside a character class.
func (l *lexer) literal(delimiter byte, kind tokenKind, multiline bool) (string, error) {
	start := l.pos
	l.pos++
	trackClasses := kind == tokenRegex && !l.ignoreClasses
	inClass := false
	for {
		if l.pos >= len(l.text) {
			l.pos = start
			return "", l.errorf("%s not terminated", kindName(kind))
		}
		c := l.text[l.pos]
		switch {
		case c == delimiter && inClass:
			return "", l.errorf("'/' inside a regex character class is not supported; use \\x2f")
		case trackClasses && c == '[':
			if inClass {
				return "", l.errorf("'[' inside a regex character class is not supported; escape it")
			}
			if err := l.classStart(); err != nil {
				return "", err
			}
			inClass = true
		case inClass && c == ']':
			l.pos++
			inClass = false
		case c == delimiter:
			l.pos++
			return l.text[start+1 : l.pos-1], nil
		case c == '\n' && !multiline:
			return "", l.errorf("%s spans lines", kindName(kind))
		case c == '\\' && kind != tokenName:
			if l.pos+1 < len(l.text) && l.text[l.pos+1] == delimiter {
				return "", l.errorf("escaped %q in %s is not supported", delimiter, kindName(kind))
			}
			l.pos++
			if err := l.literalChar(kind, multiline); err != nil {
				return "", err
			}
		case c == '\\':
			return "", l.errorf("backslash in a backtick-quoted name is not supported")
		default:
			if err := l.literalChar(kind, multiline); err != nil {
				return "", err
			}
		}
	}
}

// classStart reads the '[' of a character class and an optional '^'. A class whose first
// member is ']' is rejected, because regex flavors disagree whether that ']' closes it.
func (l *lexer) classStart() error {
	l.pos++
	if l.pos < len(l.text) && l.text[l.pos] == '^' {
		l.pos++
	}
	if l.pos < len(l.text) && l.text[l.pos] == ']' {
		return l.errorf("a regex character class starting with ']' is not supported; escape it")
	}
	return nil
}

func (l *lexer) literalChar(kind tokenKind, multiline bool) error {
	if l.pos >= len(l.text) {
		return l.errorf("%s not terminated", kindName(kind))
	}
	r, size := utf8.DecodeRuneInString(l.text[l.pos:])
	if r == '\n' && !multiline {
		return l.errorf("%s spans lines", kindName(kind))
	}
	if r != '\n' && r != '\t' && isControl(r) {
		return l.errorf("control character %q in %s", r, kindName(kind))
	}
	l.pos += size
	return nil
}

// regexAllowed reports whether a '/' starts a regex. It does only where a division cannot
// stand, because AWS decides by its grammar and division is not supported here at all.
func (l *lexer) regexAllowed() bool {
	prev := l.back(1)
	switch prev.kind {
	case tokenOpen:
		return prev.text == "("
	case tokenComma:
		return true
	case tokenOperator:
		return prev.text == "=~" || prev.text == "!~"
	case tokenCommand:
		return prev.text == "parse"
	case tokenWord, tokenName:
		if l.command == "parse" && l.argTokens == 1 {
			return true
		}
		return prev.text == "like" && l.likeIsOperator()
	}
	return false
}

// likeIsOperator reports whether the "like" just read follows an operand, directly or
// through "not", so it cannot be a field named like.
func (l *lexer) likeIsOperator() bool {
	before := l.back(2)
	if before.kind == tokenWord && before.text == "not" {
		before = l.back(3)
	}
	switch before.kind {
	case tokenWord:
		return !keywords[before.text]
	case tokenName, tokenString, tokenClose:
		return true
	}
	return false
}

// skipSpace skips whitespace and # comments, which end at a line feed.
func (l *lexer) skipSpace() error {
	for l.pos < len(l.text) {
		switch c := l.text[l.pos]; c {
		case ' ', '\t', '\n', '\r':
			l.pos++
		case '#':
			if err := l.comment(); err != nil {
				return err
			}
		default:
			return nil
		}
	}
	return nil
}

// comment rejects any other line terminator, because AWS might end the comment there.
func (l *lexer) comment() error {
	for l.pos < len(l.text) {
		r, size := utf8.DecodeRuneInString(l.text[l.pos:])
		if r == '\n' {
			return nil
		}
		if r == '\r' || r == '\u0085' || r == ' ' || r == ' ' || (r != '\t' && isControl(r)) {
			return l.errorf("comment contains %q", r)
		}
		l.pos += size
	}
	return nil
}

func isCommand(word string) bool {
	if word == "" || !isLetter(word[0]) {
		return false
	}
	for i := 0; i < len(word); i++ {
		if !isAlnum(rune(word[i])) {
			return false
		}
	}
	return true
}

// isWordByte covers identifiers like @message and a.b, numbers like 1.5 and durations like 5m.
func isWordByte(c byte) bool { return isAlnum(rune(c)) || c == '@' || c == '.' }

func isOperatorByte(c byte) bool { return strings.IndexByte("=!<>~+-*%^:", c) >= 0 }

func isAlnum(r rune) bool {
	return r < utf8.RuneSelf && (isLetter(byte(r)) || r >= '0' && r <= '9' || r == '_')
}

func isLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

func isControl(r rune) bool { return r < 0x20 || r == 0x7f }

func closing(open byte) byte {
	if open == '(' {
		return ')'
	}
	return ']'
}

func kindName(kind tokenKind) string {
	switch kind {
	case tokenRegex:
		return "regex"
	case tokenName:
		return "backtick-quoted name"
	}
	return "string"
}
