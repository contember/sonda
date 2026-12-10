package admin

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"

	"github.com/contember/sonda/internal/signin"
	"github.com/contember/sonda/internal/store"
)

// sessionKinds maps the role a person's access token names to their session's kind; a token
// without a Sonda role has none.
var sessionKinds = map[signin.Role]store.AdminSessionKind{
	signin.RoleUnset:  store.SessionPersonLink,
	signin.RoleAdmin:  store.SessionPersonAdmin,
	signin.RoleViewer: store.SessionPersonViewer,
}

// currentTokens returns the person's session with an access token that has not expired,
// refreshing it first when needed. A session without tokens (written before Sonda kept them),
// without a refresh token, or whose refresh the server refuses, ends.
func (h *Handler) currentTokens(r *http.Request, cookieValue string, idHash [32]byte, session store.AdminSession) (store.AdminSession, error) {
	if session.Tokens != nil && h.now().Before(session.Tokens.ExpiresAt) {
		return session, nil
	}
	// Concurrent requests of one session share a refresh; its result outlives a cancelled caller.
	ctx := context.WithoutCancel(r.Context())
	result, err, _ := h.refreshes.Do(string(idHash[:]), func() (any, error) {
		return h.refresh(ctx, cookieValue, idHash)
	})
	if errors.Is(err, errSessionRefused) {
		noteAudit(r, refusedIdentity+session.Subject, true)
		return store.AdminSession{}, errNoSession
	}
	if err != nil {
		return store.AdminSession{}, err
	}
	refreshed, _ := result.(store.AdminSession)
	return refreshed, nil
}

// errSessionRefused: the authorization server no longer vouches for the person; the session is
// deleted.
var errSessionRefused = errors.New("authorization server refused the session")

func (h *Handler) refresh(ctx context.Context, cookieValue string, idHash [32]byte) (store.AdminSession, error) {
	// Read again: a refresh that finished meanwhile already spent the refresh token we read.
	session, err := h.store.AdminSession(ctx, idHash)
	if errors.Is(err, store.ErrSessionNotFound) {
		return store.AdminSession{}, errNoSession
	}
	if err != nil {
		return store.AdminSession{}, err
	}
	if session.Tokens != nil && h.now().Before(session.Tokens.ExpiresAt) {
		return session, nil
	}
	if session.Tokens == nil || len(session.Tokens.SealedRefreshToken) == 0 {
		return store.AdminSession{}, h.endRefused(ctx, idHash, session, errors.New("the session has no refresh token"))
	}
	refreshToken, err := openRefreshToken(cookieValue, session.Tokens.SealedRefreshToken)
	if err != nil {
		return store.AdminSession{}, h.endRefused(ctx, idHash, session, err)
	}
	tokens, err := h.signin.Refresh(ctx, refreshToken)
	if errors.Is(err, signin.ErrRefused) {
		return store.AdminSession{}, h.endRefused(ctx, idHash, session, err)
	}
	if err != nil {
		// The server may have rotated the token already; keep the new one, still unverified, so
		// the next attempt does not present the spent one and lose the grant.
		if tokens.RefreshToken != "" {
			keepErr := h.keepRefreshToken(ctx, cookieValue, idHash, session, tokens.RefreshToken)
			if keepErr != nil && !errors.Is(keepErr, store.ErrSessionNotFound) {
				h.log.Error("keep rotated refresh token", "error", keepErr)
			}
		}
		return store.AdminSession{}, fmt.Errorf("%w: %w", errSignInUnavailable, err)
	}
	kind, ok := sessionKinds[tokens.Person.Role]
	switch {
	case tokens.Person.Subject != session.Subject:
		return store.AdminSession{}, h.endRefused(ctx, idHash, session, fmt.Errorf("refreshed token names subject %q", tokens.Person.Subject))
	case !ok:
		return store.AdminSession{}, h.endRefused(ctx, idHash, session, errors.New("refreshed token names no Sonda role"))
	case !h.now().Before(tokens.ExpiresAt):
		// Verification tolerates clock skew; a role is never used on a token already past exp.
		return store.AdminSession{}, h.endRefused(ctx, idHash, session, errors.New("refreshed token has already expired"))
	}
	sealed, err := sealRefreshToken(cookieValue, tokens.RefreshToken)
	if err != nil {
		return store.AdminSession{}, err
	}
	session.Kind, session.Label = kind, tokens.Person.Label
	session.Tokens = &store.SessionTokens{SealedRefreshToken: sealed, ExpiresAt: tokens.ExpiresAt}
	if err := h.store.RefreshAdminSession(ctx, idHash, session.Kind, session.Label, *session.Tokens); err != nil {
		if errors.Is(err, store.ErrSessionNotFound) {
			return store.AdminSession{}, errNoSession
		}
		return store.AdminSession{}, err
	}
	return session, nil
}

// keepRefreshToken stores a rotated refresh token while the session keeps its kind and its expired
// access token, so its role stays unused until a refresh verifies.
func (h *Handler) keepRefreshToken(ctx context.Context, cookieValue string, idHash [32]byte, session store.AdminSession, refreshToken string) error {
	sealed, err := sealRefreshToken(cookieValue, refreshToken)
	if err != nil {
		return err
	}
	return h.store.RefreshAdminSession(ctx, idHash, session.Kind, session.Label, store.SessionTokens{SealedRefreshToken: sealed, ExpiresAt: session.Tokens.ExpiresAt})
}

func (h *Handler) endRefused(ctx context.Context, idHash [32]byte, session store.AdminSession, reason error) error {
	h.log.Warn("admin session ended: the sign-in service no longer vouches for the person", "subject", session.Subject, "reason", reason)
	if err := h.store.DeleteAdminSession(ctx, idHash); err != nil {
		return err
	}
	return errSessionRefused
}

// sealRefreshToken encrypts the refresh token with a key derived from the session's cookie
// value, which only the browser holds, so the database alone does not give it away. An empty
// token seals to nothing.
func sealRefreshToken(cookieValue, refreshToken string) ([]byte, error) {
	if refreshToken == "" {
		return nil, nil
	}
	aead, err := refreshTokenCipher(cookieValue)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	_, _ = rand.Read(nonce)
	return aead.Seal(nonce, nonce, []byte(refreshToken), nil), nil
}

func openRefreshToken(cookieValue string, sealed []byte) (string, error) {
	aead, err := refreshTokenCipher(cookieValue)
	if err != nil {
		return "", err
	}
	if len(sealed) < aead.NonceSize() {
		return "", errors.New("sealed refresh token is too short")
	}
	plain, err := aead.Open(nil, sealed[:aead.NonceSize()], sealed[aead.NonceSize():], nil)
	if err != nil {
		return "", fmt.Errorf("open refresh token: %w", err)
	}
	return string(plain), nil
}

func refreshTokenCipher(cookieValue string) (cipher.AEAD, error) {
	key := sha256.Sum256([]byte("sonda-admin-refresh-token:" + cookieValue))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
