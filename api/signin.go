package api

// SignIn tells the CLI where a person approves its token and, once approved, whose it is.
type SignIn struct {
	// URL is the page of the admin UI that approves a token.
	URL string `json:"url"`
	// Identity is the one the request's token belongs to, empty while nobody approved it.
	Identity string `json:"identity,omitempty"`
}
