package httpapi

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
)

// signIn is the one endpoint of the token API that answers without a valid token: the CLI asks it
// where a person approves its token, and then whether they did. An answer about a token nobody
// approved is not audited, because the CLI repeats the question every few seconds.
func (s *Server) signIn(w http.ResponseWriter, r *http.Request) {
	_, err := s.authz.Authenticate(r.Context(), bearerToken(r))
	if e, ok := apierr.As(err); ok && e.Code == api.CodeUnauthenticated {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(api.Response[api.SignIn]{Data: api.SignIn{URL: s.signInURL}})
		return
	}
	s.handle(func(r *http.Request) (any, error) {
		return api.Response[api.SignIn]{Data: api.SignIn{URL: s.signInURL, Identity: identityFrom(r.Context()).Name}}, nil
	}).ServeHTTP(w, r)
}

func bearerToken(r *http.Request) string {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return ""
	}
	return token
}
