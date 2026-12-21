package sqlrelay

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	// TokenLifetime is how long Sonda's request token is valid.
	TokenLifetime = time.Minute
	// Subject is the sub of every token Sonda signs.
	Subject = "sonda"
	// clockSkew tolerates a relay clock slightly behind or ahead of Sonda's.
	clockSkew = 30 * time.Second
	// jwksTTL is how long fetched keys are trusted, the max-age Sonda serves its JWKS with, so a
	// key removed from Sonda stops verifying within it.
	jwksTTL = 5 * time.Minute
	// jwksRetry limits fetches for an unknown key ID or after a failed fetch.
	jwksRetry = 30 * time.Second
	jwksPath  = "/.well-known/jwks.json"
)

// Claims are the claims of a request token. Identity, Service and Environment name who asked
// and through which grant; Database and Request bind the token to one request.
type Claims struct {
	Issuer      string `json:"iss"`
	Subject     string `json:"sub"`
	Audience    string `json:"aud"`
	IssuedAt    int64  `json:"iat"`
	NotBefore   int64  `json:"nbf"`
	Expiry      int64  `json:"exp"`
	ID          string `json:"jti"`
	Identity    string `json:"identity"`
	Service     string `json:"service"`
	Environment string `json:"environment"`
	Database    string `json:"database"`
	Request     string `json:"request"`
}

// NewClaims returns the claims of a token for req to the function (its unqualified ARN), valid
// from now. The ARN names the account and region, so a token never fits a function of the
// same name elsewhere.
func NewClaims(issuer, functionARN, id, identity, service, environment string, req Request, now time.Time) Claims {
	return Claims{
		Issuer:      issuer,
		Subject:     Subject,
		Audience:    AudiencePrefix + functionARN,
		IssuedAt:    now.Unix(),
		NotBefore:   now.Unix(),
		Expiry:      now.Add(TokenLifetime).Unix(),
		ID:          id,
		Identity:    identity,
		Service:     service,
		Environment: environment,
		Database:    req.Database,
		Request:     req.Digest(),
	}
}

// FunctionARN returns the unqualified ARN of an invoked function's ARN, which may end with a
// version or alias.
func FunctionARN(invoked string) (string, error) {
	parts := strings.Split(invoked, ":")
	if len(parts) < 7 || len(parts) > 8 || parts[0] != "arn" || parts[2] != "lambda" || parts[5] != "function" || parts[6] == "" {
		return "", fmt.Errorf("%q is not a Lambda function ARN", invoked)
	}
	return strings.Join(parts[:7], ":"), nil
}

// Verifier checks request tokens against the issuer's key set.
type Verifier struct {
	issuer string
	keys   *keySet
	now    func() time.Time
}

// NewVerifier verifies tokens of issuer, fetching the issuer's JWKS with client.
func NewVerifier(issuer string, client *http.Client) *Verifier {
	return &Verifier{
		issuer: issuer,
		keys:   &keySet{url: strings.TrimSuffix(issuer, "/") + jwksPath, client: client},
		now:    time.Now,
	}
}

// Verify returns the token's claims when Sonda signed it for the function (its unqualified
// ARN) and for req.
func (v *Verifier) Verify(ctx context.Context, functionARN string, req Request) (Claims, error) {
	parts := strings.Split(req.Token, ".")
	if len(parts) != 3 {
		return Claims{}, errors.New("no request token")
	}
	var header struct {
		Algorithm string `json:"alg"`
		KeyID     string `json:"kid"`
	}
	if err := decodePart(parts[0], &header); err != nil {
		return Claims{}, fmt.Errorf("token header: %w", err)
	}
	if header.Algorithm != "RS256" {
		return Claims{}, fmt.Errorf("token algorithm %q is not RS256", header.Algorithm)
	}
	key, err := v.keys.get(ctx, header.KeyID, v.now())
	if err != nil {
		return Claims{}, err
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return Claims{}, errors.New("token signature is not base64url")
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], signature); err != nil {
		return Claims{}, errors.New("token signature does not verify")
	}
	var claims Claims
	if err := decodePart(parts[1], &claims); err != nil {
		return Claims{}, fmt.Errorf("token claims: %w", err)
	}
	now := v.now()
	switch {
	case claims.Issuer != v.issuer:
		return Claims{}, fmt.Errorf("token issuer %q is not %q", claims.Issuer, v.issuer)
	case claims.Subject != Subject:
		return Claims{}, fmt.Errorf("token subject %q is not %q", claims.Subject, Subject)
	case claims.Audience != AudiencePrefix+functionARN:
		return Claims{}, fmt.Errorf("token audience %q is not %q", claims.Audience, AudiencePrefix+functionARN)
	case now.Add(clockSkew).Unix() < claims.NotBefore:
		return Claims{}, errors.New("token is not valid yet")
	case now.Add(-clockSkew).Unix() >= claims.Expiry:
		return Claims{}, errors.New("token expired")
	case claims.Expiry-claims.IssuedAt > int64(TokenLifetime/time.Second):
		return Claims{}, errors.New("token lifetime is longer than allowed")
	case claims.ID == "" || claims.Identity == "":
		return Claims{}, errors.New("token has no ID or identity")
	case claims.Database != req.Database || claims.Request != req.Digest():
		return Claims{}, errors.New("token was signed for another request")
	}
	return claims, nil
}

func decodePart(part string, into any) error {
	raw, err := base64.RawURLEncoding.DecodeString(part)
	if err != nil {
		return errors.New("not base64url")
	}
	return json.Unmarshal(raw, into)
}

// keySet caches the issuer's public keys for jwksTTL. Expired keys are dropped, so a failed
// refresh fails closed. An unknown key ID or a failed fetch fetches again at most once per
// jwksRetry.
type keySet struct {
	url       string
	client    *http.Client
	mu        sync.Mutex
	keys      map[string]*rsa.PublicKey
	fetched   time.Time
	attempted time.Time
}

func (s *keySet) get(ctx context.Context, id string, now time.Time) (*rsa.PublicKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Wall-clock time: the monotonic clock may stand still while Lambda freezes the instance.
	now = now.Round(0)
	if now.Sub(s.fetched) >= jwksTTL {
		s.keys = nil
	}
	if key, ok := s.keys[id]; ok {
		return key, nil
	}
	if !s.attempted.IsZero() && now.Sub(s.attempted) < jwksRetry {
		return nil, fmt.Errorf("token key %q is not in the issuer's key set", id)
	}
	s.attempted = now
	keys, err := s.fetch(ctx)
	if err != nil {
		return nil, err
	}
	s.keys, s.fetched = keys, now
	if key, ok := keys[id]; ok {
		return key, nil
	}
	return nil, fmt.Errorf("token key %q is not in the issuer's key set", id)
}

func (s *keySet) fetch(ctx context.Context) (map[string]*rsa.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch the issuer's key set: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch the issuer's key set: HTTP %d", resp.StatusCode)
	}
	var set struct {
		Keys []struct {
			KeyType string `json:"kty"`
			KeyID   string `json:"kid"`
			N       string `json:"n"`
			E       string `json:"e"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&set); err != nil {
		return nil, fmt.Errorf("the issuer's key set is not JSON: %w", err)
	}
	keys := map[string]*rsa.PublicKey{}
	for _, k := range set.Keys {
		if k.KeyType != "RSA" || k.KeyID == "" {
			continue
		}
		n, errN := base64.RawURLEncoding.DecodeString(k.N)
		e, errE := base64.RawURLEncoding.DecodeString(k.E)
		if errN != nil || errE != nil || len(e) == 0 || len(e) > 4 {
			continue
		}
		key := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		if key.N.BitLen() < 2048 {
			continue
		}
		keys[k.KeyID] = key
	}
	return keys, nil
}
