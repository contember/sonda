package telemetry

import "regexp"

// SecretNamePattern matches the end of a field name that holds a secret, such as db_password or
// accessToken. Only the listed suffixes may follow, so token_count or secret_name are no match.
const SecretNamePattern = `(?:password|passwd|pwd|secret(?:[_-]?key(?:[_-]?base)?)?|token|api[_-]?key|access[_-]?key)` +
	`(?:[_.-]?(?:hash|digest|value|confirm(?:ation)?|repeat|old|new|plain|raw|encoded|encrypted|base64|extracted|` +
	`prod(?:uction)?|staging|dev|test|live|v?[0-9]+)){0,2}`

var (
	secretName = regexp.MustCompile(`(?i)` + SecretNamePattern + `\)?$`)
	countOf    = regexp.MustCompile(`(?i)^count\w*\(`)
	// The word stands alone or, in camel case, after a small letter: admin_token is no minimum.
	tokenMeasure = regexp.MustCompile(`(?:(?:^|[^A-Za-z])(?i:per|first|last|max|min|avg|total|num|input|output|prompt|completion|cached?|reasoning|image|audio)` +
		`|[a-z](?:Per|First|Last|Max|Min|Avg|Total|Num|Input|Output|Prompt|Completion|Cached?|Reasoning|Image|Audio))(?i:[_.-]?token\)?)$`)
)

// SecretName reports whether a field or a column such as latest(password) holds a secret by its
// name. A count of such a field does not.
func SecretName(name string) bool {
	return secretName.MatchString(name) && !countOf.MatchString(name)
}

// TokenMeasure reports whether a field named like a token can hold a number about tokens, such as
// max_token or avg(time_to_first_token).
func TokenMeasure(name string) bool { return tokenMeasure.MatchString(name) }
