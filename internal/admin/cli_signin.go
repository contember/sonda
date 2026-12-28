package admin

import (
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/contember/sonda/internal/signin"
	"github.com/contember/sonda/internal/store"
	"github.com/contember/sonda/internal/token"
)

// CLISignInPath is the page where a person approves the token of a command line tool. The tool
// makes the token and sends only its hash in the link, so the token never reaches a browser.
const CLISignInPath = "/admin/cli"

func cliSignInURL(request token.Request) string {
	return CLISignInPath + "?" + request.Values().Encode()
}

// postedCLISignIn reads the command line sign-in a request carries, or nil. It is rebuilt from
// its parsed parts wherever it leads, so it cannot redirect anywhere else.
func postedCLISignIn(r *http.Request) *token.Request {
	request, err := token.ParseRequest(r.FormValue("hash"), r.FormValue("name"))
	if err != nil {
		return nil
	}
	return &request
}

func afterSignIn(cli *token.Request) string {
	if cli == nil {
		return "/admin/"
	}
	return cliSignInURL(*cli)
}

// loginURL keeps the command line sign-in of a request without a session.
func loginURL(r *http.Request) string {
	if r.URL.Path == CLISignInPath {
		if cli := postedCLISignIn(r); cli != nil {
			return "/admin/login?" + cli.Values().Encode()
		}
	}
	return "/admin/login"
}

func signInCookieValue(attempt signin.Attempt, cli *token.Request) string {
	value := attempt.State + "." + attempt.Verifier
	if cli != nil {
		value += "." + cli.EncodedHash() + "." + base64.RawURLEncoding.EncodeToString([]byte(cli.Name))
	}
	return value
}

func parseSignInCookie(value string) (signin.Attempt, *token.Request) {
	parts := strings.Split(value, ".")
	if len(parts) < 2 {
		return signin.Attempt{}, nil
	}
	attempt := signin.Attempt{State: parts[0], Verifier: parts[1]}
	if len(parts) != 4 {
		return attempt, nil
	}
	name, err := base64.RawURLEncoding.DecodeString(parts[3])
	if err != nil {
		return attempt, nil
	}
	cli, err := token.ParseRequest(parts[2], string(name))
	if err != nil {
		return attempt, nil
	}
	return attempt, &cli
}

type cliSignInPage struct {
	Request token.Request
	// Identity is empty for an administrator who is linked to none, so has nothing to approve for.
	Identity string
	// Recent is false when the sign-in is too old to approve a token.
	Recent bool
	// Replaces is set when the person already approved a token of the same name.
	Replaces bool
	// Approved shows the result instead of the form.
	Approved bool
}

func (h *Handler) showCLISignIn(w http.ResponseWriter, r *http.Request) {
	h.renderCLISignIn(w, r, http.StatusOK, "")
}

func (h *Handler) renderCLISignIn(w http.ResponseWriter, r *http.Request, status int, message string) {
	cli := postedCLISignIn(r)
	if cli == nil {
		http.Error(w, "This link is incomplete. Run sonda auth login again and open the link it prints.", http.StatusBadRequest)
		return
	}
	a := actorFrom(r.Context())
	page := cliSignInPage{Request: *cli, Identity: a.person.Identity, Recent: h.signedInRecently(a)}
	if page.Identity != "" {
		tokens, err := h.store.Tokens(r.Context(), page.Identity)
		if err != nil {
			h.serverError(w, err)
			return
		}
		page.Replaces = slices.ContainsFunc(tokens, func(t store.Token) bool { return t.Name == cli.Name })
	}
	h.renderCLIPage(w, r, status, page, message)
}

func (h *Handler) renderCLIPage(w http.ResponseWriter, r *http.Request, status int, page cliSignInPage, message string) {
	nav := "me"
	if page.Identity == "" {
		nav = "identities"
	}
	h.render(w, r, status, "cli-sign-in", view{Title: "Sign in the command line tool", Nav: nav, Error: message, Data: page})
}

// approveCLISignIn stores the token's hash for the signed-in person's own identity, which comes
// from the session only. The typed code shows that the person sees the terminal that asks.
func (h *Handler) approveCLISignIn(w http.ResponseWriter, r *http.Request) {
	a := actorFrom(r.Context())
	cli := postedCLISignIn(r)
	if cli == nil || a.person.Identity == "" {
		h.renderCLISignIn(w, r, http.StatusUnprocessableEntity, "")
		return
	}
	noteDetail(r, "token "+cli.Name)
	if !h.signedInRecently(a) {
		h.renderCLISignIn(w, r, http.StatusUnprocessableEntity, "Your sign-in is too old to approve this. Sign in again.")
		return
	}
	// The configured address, not the request's Host header: the code is bound to this server.
	origin, err := token.Origin(h.cfg.Admin.OAuth.URL)
	if err != nil {
		h.serverError(w, err)
		return
	}
	ok, err := cli.MatchesCode(origin, r.PostFormValue("code"))
	if err != nil {
		h.serverError(w, err)
		return
	}
	if !ok {
		h.renderCLISignIn(w, r, http.StatusUnprocessableEntity, "The code does not match. Type the one your terminal shows now, and check that it signs in to "+origin+".")
		return
	}
	replace := r.PostFormValue("replace") == "on"
	if replace {
		noteDetail(r, "token "+cli.Name+", ending earlier ones of that name")
	}
	err = h.store.AddToken(r.Context(), a.person, store.Token{Request: *cli, CreatedAt: h.now()}, replace)
	switch {
	case errors.Is(err, store.ErrTokenExists):
		h.renderCLISignIn(w, r, http.StatusUnprocessableEntity, "This sign-in was already approved. If your terminal still waits, run sonda auth login again.")
		return
	case errors.Is(err, store.ErrTooManyTokens):
		h.renderCLISignIn(w, r, http.StatusUnprocessableEntity, "Too many computers are signed in. End one you no longer use on My access, then try again.")
		return
	case errors.Is(err, store.ErrPersonNotFound):
		redirect(w, r, "/admin/login")
		return
	case err != nil:
		h.serverError(w, err)
		return
	}
	h.log.Info("command line sign-in approved", "identity", a.person.Identity, "name", cli.Name)
	// Keep the form's URL in the address bar, as for a page that shows an error.
	w.Header().Set("HX-Push-Url", "false")
	h.renderCLIPage(w, r, http.StatusOK, cliSignInPage{Request: *cli, Identity: a.person.Identity, Approved: true}, "")
}

// tokenList is the list of approved tokens with the form that ends one.
type tokenList struct {
	Tokens []store.Token
	EndURL string
}

func (h *Handler) endOwnToken(w http.ResponseWriter, r *http.Request) {
	a := actorFrom(r.Context())
	if a.person.Identity == "" {
		redirect(w, r, "/admin/identities")
		return
	}
	h.endToken(w, r, a.person.Identity, "/admin/me")
}

func (h *Handler) endIdentityToken(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	h.endToken(w, r, name, "/admin/identities/"+url.PathEscape(name))
}

func (h *Handler) endToken(w http.ResponseWriter, r *http.Request, identity, next string) {
	hash, err := token.ParseHash(r.PostFormValue("hash"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	name, err := h.store.EndToken(r.Context(), identity, hash)
	if err != nil {
		h.serverError(w, err)
		return
	}
	if name != "" {
		noteDetail(r, "token "+name)
		h.log.Info("command line sign-in ended", "identity", identity, "name", name)
	}
	redirect(w, r, next)
}
