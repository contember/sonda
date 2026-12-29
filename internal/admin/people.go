package admin

import (
	"encoding/json"
	"errors"
	"html"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/contember/sonda/internal/identities"
	"github.com/contember/sonda/internal/signin"
	"github.com/contember/sonda/internal/store"
	"github.com/contember/sonda/internal/token"
)

const (
	// signInCookie carries the state and the PKCE verifier of a sign-in in flight. Lax, because
	// the authorization server redirects back with a cross-site navigation.
	signInCookie = "sonda_admin_signin"
	signInTTL    = 10 * 60
	maxSubject   = 200
	// tokenSignInMaxAge is how old a sign-in may be to create a token, one's own or, as an
	// administrator, another identity's, and to link a person, who can then create one: both
	// outlive the session, so a stolen session alone should not be enough.
	tokenSignInMaxAge = 15 * time.Minute
)

func (h *Handler) clientMetadata(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_ = json.NewEncoder(w).Encode(h.signin.ClientMetadata())
}

func (h *Handler) startSignIn(w http.ResponseWriter, r *http.Request) {
	// A new sign-in retires the browser's current session, so a role removed since then does not
	// survive in it. Here, not in the callback: the Strict cookie is absent on the cross-site
	// redirect back.
	if a, err := h.session(r, forAuditOnly); err == nil {
		noteAudit(r, a.auditIdentity(), true)
	} else {
		noteAudit(r, signInIdentity, true)
	}
	if err := h.endSession(w, r); err != nil {
		h.serverError(w, err)
		return
	}
	attempt := signin.NewAttempt()
	target, err := h.signin.AuthorizationURL(r.Context(), attempt)
	if err != nil {
		h.log.Error("start admin sign-in", "error", err)
		h.renderLogin(w, r, http.StatusBadGateway, "The sign-in service is unavailable. Try again later, or use the break-glass admin token.")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     signInCookie,
		Value:    signInCookieValue(attempt, postedCLISignIn(r)),
		Path:     "/admin/oauth",
		MaxAge:   signInTTL,
		HttpOnly: true,
		Secure:   isHTTPS(r),
		SameSite: http.SameSiteLaxMode,
	})
	http.Redirect(w, r, target, http.StatusSeeOther)
}

// signInCallback finishes a sign-in. When the token names roles, they decide the person's role:
// sonda-admin manages Sonda, linked or not, and sonda-viewer needs a link; a token without a
// Sonda role is refused. Without a roles claim, the link decides as before. Data grants always
// come from the linked identity, never from the token.
func (h *Handler) signInCallback(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: signInCookie, Path: "/admin/oauth", MaxAge: -1, HttpOnly: true, Secure: isHTTPS(r), SameSite: http.SameSiteLaxMode})
	query := r.URL.Query()
	var attempt signin.Attempt
	var cli *token.Request
	if cookie, err := r.Cookie(signInCookie); err == nil {
		attempt, cli = parseSignInCookie(cookie.Value)
	}
	if !attempt.Matches(query.Get("state")) || attempt.Verifier == "" {
		noteAudit(r, strings.TrimSpace(refusedIdentity), true)
		h.renderLogin(w, r, http.StatusBadRequest, "The sign-in expired or was started in another browser. Sign in again.")
		return
	}
	if code := query.Get("error"); code != "" {
		noteAudit(r, strings.TrimSpace(refusedIdentity), true)
		h.renderLogin(w, r, http.StatusUnauthorized, "The sign-in service did not sign you in ("+code+").")
		return
	}
	tokens, err := h.signin.Exchange(r.Context(), signin.Callback{Code: query.Get("code"), Issuer: query.Get("iss")}, attempt)
	person := tokens.Person
	if err != nil {
		noteAudit(r, strings.TrimSpace(refusedIdentity), true)
		h.log.Warn("admin sign-in failed", "error", err)
		h.renderLogin(w, r, http.StatusUnauthorized, "The sign-in could not be verified. Sign in again.")
		return
	}
	// Until the session exists, the sign-in counts as refused, server errors included.
	noteAudit(r, refusedIdentity+person.Subject, true)
	if person.Role == signin.RoleNone {
		h.log.Warn("admin sign-in refused: the token names no Sonda role", "subject", person.Subject)
		h.render(w, r, http.StatusForbidden, "refused", view{Title: "No access to Sonda", Data: refusedPage{Person: person, NoRole: true}})
		return
	}
	link, err := h.store.PersonBySubject(r.Context(), h.signin.Issuer(), person.Subject)
	linked := err == nil
	if err != nil && !errors.Is(err, store.ErrPersonNotFound) {
		h.serverError(w, err)
		return
	}
	if !linked && person.Role != signin.RoleAdmin {
		h.log.Warn("admin sign-in refused: subject is not linked to an identity", "subject", person.Subject)
		h.render(w, r, http.StatusForbidden, "refused", view{Title: "No access to Sonda", Data: refusedPage{Person: person}})
		return
	}
	session := store.AdminSession{Kind: sessionKinds[person.Role], Issuer: h.signin.Issuer(), Subject: person.Subject, Label: person.Label}
	if err := h.startSession(w, r, session, &tokens); err != nil {
		h.serverError(w, err)
		return
	}
	if linked {
		noteAudit(r, personIdentity+link.Identity, true)
	} else {
		noteAudit(r, unlinkedIdentity+person.Subject, true)
	}
	h.log.Info("admin signed in", "identity", link.Identity, "role", string(person.Role))
	// The session cookie is SameSite=Strict, so a redirect that is still part of the server's
	// cross-site navigation would not carry it. A page of this origin that navigates does.
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	next := html.EscapeString(afterSignIn(cli))
	_, _ = w.Write([]byte(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta http-equiv="refresh" content="0;url=` + next + `"><title>Signed in · Sonda admin</title></head><body><p><a href="` + next + `">Continue to Sonda admin</a></p></body></html>`))
}

// refusedPage tells a refused person why: no Sonda role at the sign-in service, or no link.
type refusedPage struct {
	Person signin.Person
	NoRole bool
}

// linkPerson lets the person with the subject sign in as the identity.
func (h *Handler) linkPerson(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !h.signedInRecently(actorFrom(r.Context())) {
		h.renderIdentityError(w, r, name, errors.New(signInTooOld))
		return
	}
	subject := strings.TrimSpace(r.PostFormValue("subject"))
	if subject == "" || len(subject) > maxSubject || strings.ContainsFunc(subject, unicode.IsSpace) {
		h.renderIdentityError(w, r, name, errors.New("subject must be 1-200 characters without spaces: the subject the sign-in service shows to a refused person"))
		return
	}
	err := h.store.LinkPerson(r.Context(), store.Person{
		Identity:  name,
		Issuer:    h.signin.Issuer(),
		Subject:   subject,
		Admin:     r.PostFormValue("admin") == "on",
		CreatedAt: h.now(),
	})
	if errors.Is(err, store.ErrIdentityNotFound) {
		http.NotFound(w, r)
		return
	}
	if errors.Is(err, store.ErrSubjectTaken) {
		h.renderIdentityError(w, r, name, errors.New("this subject is already linked to another identity"))
		return
	}
	if err != nil {
		h.serverError(w, err)
		return
	}
	h.log.Info("person linked", "identity", name)
	redirect(w, r, "/admin/identities/"+name)
}

func (h *Handler) unlinkPerson(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if err := h.store.UnlinkPerson(r.Context(), name); err != nil {
		h.serverError(w, err)
		return
	}
	h.log.Info("person unlinked", "identity", name)
	redirect(w, r, "/admin/identities/"+name)
}

func (h *Handler) renderIdentityError(w http.ResponseWriter, r *http.Request, name string, err error) {
	identity, getErr := h.identities.Get(r.Context(), name)
	if errors.Is(getErr, identities.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if getErr != nil {
		h.serverError(w, getErr)
		return
	}
	page, pageErr := h.identityPage(r, identity, nil)
	if pageErr != nil {
		h.serverError(w, pageErr)
		return
	}
	h.renderIdentity(w, r, http.StatusUnprocessableEntity, page, err.Error())
}

// accessPage shows a person what their identity's grants open with the current configuration.
type accessPage struct {
	Identity string
	Admin    bool
	Grants   []grantSummary
	Access   []grantSummary
	// CanCreateToken is false when the sign-in is too old to create a token.
	CanCreateToken bool
	// Requester may see the whole catalogue and ask for access.
	Requester bool
	Timed     []timedGrant
	Requests  []store.AccessRequest
	// Tokens are those the person approved for the command line tool.
	Tokens tokenList
	// LoginURL is the server's URL for sonda auth login.
	LoginURL string
}

func (h *Handler) myAccess(w http.ResponseWriter, r *http.Request) {
	h.renderMyAccess(w, r, http.StatusOK, "")
}

func (h *Handler) renderMyAccess(w http.ResponseWriter, r *http.Request, status int, message string) {
	a := actorFrom(r.Context())
	// Only an administrator has no identity: break-glass, or by role without a link.
	if a.breakGlass || a.person.Identity == "" {
		http.Redirect(w, r, "/admin/identities", http.StatusSeeOther)
		return
	}
	identity, err := h.identities.Get(r.Context(), a.person.Identity)
	if err != nil {
		h.serverError(w, err)
		return
	}
	standing, err := h.access.Standing(r.Context(), identity.Name)
	if err != nil {
		h.serverError(w, err)
		return
	}
	tokens, err := h.store.Tokens(r.Context(), identity.Name)
	if err != nil {
		h.serverError(w, err)
		return
	}
	page := accessPage{
		Tokens:         tokenList{Tokens: tokens, EndURL: "/admin/me/tokens/end"},
		LoginURL:       h.cfg.Admin.OAuth.URL,
		Requester:      standing.Requester,
		Requests:       standing.Requests,
		Timed:          timedGrants(identity),
		Identity:       identity.Name,
		Admin:          a.admin(),
		Grants:         h.summarizeGrants(identity.Grants),
		Access:         h.coverage(identity.ActiveGrants()),
		CanCreateToken: h.signedInRecently(a),
	}
	h.render(w, r, status, "me", view{Title: "My access", Lead: "What your Sonda identity may query. An administrator changes it.", Nav: "me", Error: message, Data: page})
}

const signInTooOld = "Your sign-in is too old for this. Sign in again."

// signInAgainURL is where a form starts a new sign-in, empty while the current one is recent
// enough to create a token or link a person.
func (h *Handler) signInAgainURL(a actor) string {
	switch {
	case h.signedInRecently(a):
		return ""
	case a.breakGlass:
		return "/admin/logout"
	default:
		return "/admin/oauth/start"
	}
}

func (h *Handler) signedInRecently(a actor) bool {
	return h.now().Sub(a.signedInAt) <= tokenSignInMaxAge
}

// createOwnToken gives the signed-in person a new token of their own identity. The identity
// comes from the session only, never from the request.
func (h *Handler) createOwnToken(w http.ResponseWriter, r *http.Request) {
	a := actorFrom(r.Context())
	if a.breakGlass || a.person.Identity == "" {
		redirect(w, r, "/admin/identities")
		return
	}
	if !h.signedInRecently(a) {
		h.renderMyAccess(w, r, http.StatusUnprocessableEntity, signInTooOld)
		return
	}
	h.replaceToken(w, r, a.person.Identity, true)
}

// coverage lists the capabilities the grants open with the current configuration, by service
// environment.
func (h *Handler) coverage(grants []identities.Grant) []grantSummary {
	byTarget := map[string][]string{}
	for _, svcName := range sortedKeys(h.cfg.Services) {
		svc := h.cfg.Services[svcName]
		for _, envName := range sortedKeys(svc.Environments) {
			for _, capability := range svc.Environments[envName].Capabilities() {
				if slices.ContainsFunc(grants, func(g identities.Grant) bool { return g.Covers(svc.Project.Name, svcName, envName, capability) }) {
					target := svcName + " / " + envName
					byTarget[target] = append(byTarget[target], string(capability))
				}
			}
		}
	}
	summary := make([]grantSummary, 0, len(byTarget))
	for _, target := range sortedKeys(byTarget) {
		summary = append(summary, grantSummary{Target: target, Capabilities: byTarget[target]})
	}
	return summary
}
