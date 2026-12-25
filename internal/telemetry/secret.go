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
)

// SecretName reports whether a field or a column such as latest(password) holds a secret by its
// name. A count of such a field does not.
func SecretName(name string) bool {
	return secretName.MatchString(name) && !countOf.MatchString(name)
}
