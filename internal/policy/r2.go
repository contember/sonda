package policy

import (
	"encoding/json"
	"io"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/authz"
)

// maxR2KeyBytes is the longest object key R2 and S3 accept.
const maxR2KeyBytes = 1024

// R2Fields are the labels an R2 object log search filters on with where: the object key,
// relative to the bound prefix, and the stream of an NDJSON line.
var R2Fields = []string{"key", "stream"}

// R2ObjectQuery reads one object or lists the objects under a sub-prefix of the scope's prefix.
// It holds full keys, built from the scope's prefix and the agent's relative key.
type R2ObjectQuery struct {
	bucket string
	key    string
	prefix string
	list   bool
}

// List reports a listing of Prefix; otherwise the query reads Key.
func (q R2ObjectQuery) List() bool     { return q.list }
func (q R2ObjectQuery) Key() string    { return q.key }
func (q R2ObjectQuery) Prefix() string { return q.prefix }

// String renders the read for the audit log and the response.
func (q R2ObjectQuery) String() string {
	if q.list {
		return "list r2://" + q.bucket + "/" + q.prefix
	}
	return "get r2://" + q.bucket + "/" + q.key
}

// r2QueryJSON is the r2-object dialect: exactly one of key and prefix.
type r2QueryJSON struct {
	Key    *string `json:"key"`
	Prefix *string `json:"prefix"`
}

// ParseR2Query reads a query in the r2-object dialect. The key or prefix is relative to the
// scope's prefix, so it cannot name an object outside it.
func ParseR2Query(scope authz.R2LogScope, text string) (R2ObjectQuery, error) {
	var raw r2QueryJSON
	decoder := json.NewDecoder(strings.NewReader(text))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&raw); err != nil {
		return R2ObjectQuery{}, apierr.InvalidQuery("invalid %s query: %v", api.DialectR2Object, err)
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		return R2ObjectQuery{}, apierr.InvalidQuery("invalid %s query: must be a single JSON object", api.DialectR2Object)
	}
	q := R2ObjectQuery{bucket: scope.Bucket()}
	switch {
	case (raw.Key == nil) == (raw.Prefix == nil):
		return R2ObjectQuery{}, apierr.InvalidQuery(`a %s query takes exactly one of {"key": "<key>"} or {"prefix": "<sub-prefix>"}, both relative to %s`, api.DialectR2Object, scope.Prefix())
	case raw.Key != nil:
		if err := checkR2Relative(*raw.Key, false); err != nil {
			return R2ObjectQuery{}, apierr.InvalidQuery("key %q: %v", *raw.Key, err)
		}
		q.key = scope.Prefix() + *raw.Key
	default:
		if err := checkR2Relative(*raw.Prefix, true); err != nil {
			return R2ObjectQuery{}, apierr.InvalidQuery("prefix %q: %v", *raw.Prefix, err)
		}
		q.prefix, q.list = scope.Prefix()+*raw.Prefix, true
	}
	if len(q.key) > maxR2KeyBytes || len(q.prefix) > maxR2KeyBytes {
		return R2ObjectQuery{}, apierr.InvalidQuery("the key is longer than %d bytes", maxR2KeyBytes)
	}
	return q, nil
}

type r2Error string

func (e r2Error) Error() string { return string(e) }

// checkR2Relative refuses what could leave the bound prefix once a proxy or the server
// normalizes the path: a leading slash, "..", "." or empty segments, backslashes, control
// characters. A prefix may be empty or end with a slash; a key may not.
func checkR2Relative(rel string, prefix bool) error {
	switch {
	case rel == "" && prefix:
		return nil
	case rel == "":
		return r2Error("must not be empty")
	case !utf8.ValidString(rel):
		return r2Error("must be valid UTF-8")
	case strings.HasPrefix(rel, "/"):
		return r2Error("must be relative to the bound prefix, without a leading slash")
	case strings.Contains(rel, ".."):
		return r2Error("must not contain ..")
	case strings.ContainsAny(rel, `\*`):
		return r2Error(`must not contain \ or *`)
	case strings.ContainsFunc(rel, func(r rune) bool { return r < 0x20 || r == 0x7f }):
		return r2Error("must not contain control characters")
	}
	segments := strings.Split(rel, "/")
	if prefix && strings.HasSuffix(rel, "/") {
		segments = segments[:len(segments)-1]
	}
	if slices.ContainsFunc(segments, func(s string) bool { return s == "" || s == "." }) {
		return r2Error("must not contain empty or . segments")
	}
	return nil
}

// R2Filter is a backend-neutral search over R2 object logs: line substrings and conditions on
// the key and stream labels.
type R2Filter struct {
	contains   []string
	conditions []Where
}

// R2Search turns a backend-neutral search into a filter of object log lines.
func R2Search(f LogFilter) (R2Filter, error) {
	if strings.TrimSpace(f.Pipeline) != "" {
		return R2Filter{}, apierr.InvalidRequest("pipeline is supported only for Loki sources")
	}
	for _, w := range f.Where {
		if !slices.Contains(R2Fields, w.Field) {
			return R2Filter{}, apierr.InvalidRequest("unknown object log field %q; fields: %s", w.Field, strings.Join(R2Fields, ", "))
		}
	}
	return R2Filter{contains: slices.Clone(f.Contains), conditions: slices.Clone(f.Where)}, nil
}

// Match reports whether a line with its labels passes every filter. A missing label matches
// as the empty value.
func (f R2Filter) Match(labels map[string]string, line string) bool {
	for _, w := range f.conditions {
		if (labels[w.Field] == w.Value) == w.Negate {
			return false
		}
	}
	for _, text := range f.contains {
		if !strings.Contains(line, text) {
			return false
		}
	}
	return true
}

// String renders the filter for the audit log and the response.
func (f R2Filter) String() string {
	var parts []string
	for _, w := range f.conditions {
		operator := "="
		if w.Negate {
			operator = "!="
		}
		parts = append(parts, w.Field+operator+strconv.Quote(w.Value))
	}
	for _, text := range f.contains {
		parts = append(parts, "contains "+strconv.Quote(text))
	}
	return strings.Join(parts, " ")
}
