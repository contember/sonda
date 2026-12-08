package handshake

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
)

const (
	maxJWKSBytes       = 256 << 10
	maxJWKSHeaderBytes = 64 << 10
)

// privateMembers are the JWK members of private and symmetric keys (RFC 7518 section 6).
var privateMembers = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k"}

// JWKSTarget is a validated https URL of a key set and the host and port it names.
type JWKSTarget struct {
	URL  *url.URL
	Host string
	Port int
}

// ParseJWKSURL accepts an https URL with a DNS name, port 443 unless the URL names another, and
// no user information. The fragment is dropped.
func ParseJWKSURL(raw string) (JWKSTarget, error) {
	if raw == "" {
		return JWKSTarget{}, apierr.InvalidRequest("url is required")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" {
		return JWKSTarget{}, apierr.InvalidRequest("url must be an absolute https URL")
	}
	if u.Scheme != "https" {
		return JWKSTarget{}, apierr.InvalidRequest("url must use https")
	}
	if u.User != nil {
		return JWKSTarget{}, apierr.InvalidRequest("url must not carry user information")
	}
	host, err := parseHost(u.Hostname())
	if err != nil {
		return JWKSTarget{}, err
	}
	port := 443
	if raw := u.Port(); raw != "" {
		port, err = strconv.Atoi(raw)
		if err != nil || port < 1 || port > 65535 {
			return JWKSTarget{}, apierr.InvalidRequest("url port must be 1-65535, got %q", raw)
		}
	}
	clean := &url.URL{Scheme: "https", Host: host, Path: u.Path, RawPath: u.RawPath, RawQuery: u.RawQuery}
	if port != 443 {
		clean.Host = net.JoinHostPort(host, strconv.Itoa(port))
	}
	return JWKSTarget{URL: clean, Host: host, Port: port}, nil
}

// JWKS fetches a public JSON Web Key Set and returns the public description of its keys. The
// request carries no cookies or credentials and follows no redirect; the body is never returned.
func (p *Prober) JWKS(ctx context.Context, t JWKSTarget) (api.JWKS, error) {
	ctx, cancel := context.WithTimeout(ctx, p.jwksTimeout)
	defer cancel()
	result := api.JWKS{URL: t.URL.String(), Keys: []api.JWK{}}
	addr, err := p.vet(ctx, t.Host)
	if err != nil {
		return result, err
	}
	result.Address = addr.String()
	body, err := p.fetch(ctx, t, addr)
	if err != nil {
		return result, err
	}
	result.Keys, result.PrivateMembers, err = parseJWKS(body)
	if err != nil {
		return result, err
	}
	return result, nil
}

// fetch GETs the URL over a connection to the vetted address and returns at most maxJWKSBytes of
// a 200 answer. One round trip: no proxy, no cookie jar, no keep-alive, no redirect. Error
// messages carry fixed text only, since Go's errors may quote what the server sent.
func (p *Prober) fetch(ctx context.Context, t JWKSTarget, addr netip.Addr) ([]byte, error) {
	transport := &http.Transport{
		// The vetted address is dialed whatever address the transport asks for. The request's
		// context, not the transport's, gives the connection its deadline.
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return p.connect(ctx, addr, t.Port)
		},
		TLSClientConfig:        &tls.Config{ServerName: t.Host, RootCAs: p.roots, MinVersion: tls.VersionTLS12},
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: maxJWKSHeaderBytes,
	}
	defer transport.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.URL.String(), nil)
	if err != nil {
		return nil, apierr.InvalidRequest("url is not a valid request URL")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "sonda")
	resp, err := transport.RoundTrip(req)
	if err != nil {
		if e, ok := apierr.As(err); ok {
			return nil, e
		}
		if isTimeout(ctx, err) {
			return nil, timedOut("fetching the key set from %s timed out", t.Host)
		}
		var verifyErr *tls.CertificateVerificationError
		if errors.As(err, &verifyErr) {
			return nil, failed(api.ReasonConnectFailed, "the TLS certificate of %s port %d does not verify", t.Host, t.Port)
		}
		return nil, failed(api.ReasonConnectFailed, "request to %s port %d failed", t.Host, t.Port)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, failed(api.ReasonStatus(resp.StatusCode), "%s answered with HTTP status %d", t.Host, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBytes+1))
	if err != nil {
		if isTimeout(ctx, err) {
			return nil, timedOut("reading the key set from %s timed out", t.Host)
		}
		return nil, failed(api.ReasonConnectFailed, "reading the key set from %s failed", t.Host)
	}
	if len(body) > maxJWKSBytes {
		return nil, failed(api.ReasonTooLarge, "the key set from %s exceeds %d bytes", t.Host, maxJWKSBytes)
	}
	return body, nil
}

// parseJWKS describes each key of a set by its public members only.
func parseJWKS(body []byte) ([]api.JWK, bool, error) {
	if !json.Valid(body) {
		return nil, false, failed(api.ReasonNotJSON, "the answer is not JSON")
	}
	var set map[string]json.RawMessage
	var members []map[string]json.RawMessage
	if json.Unmarshal(body, &set) != nil || json.Unmarshal(set["keys"], &members) != nil || members == nil {
		return nil, false, failed(api.ReasonNotJWKS, "the answer is not a JWK set: it needs a keys array of objects")
	}
	keys := make([]api.JWK, 0, len(members))
	anyPrivate := false
	for i, m := range members {
		key, private, err := parseKey(i, m)
		if err != nil {
			return nil, false, err
		}
		keys = append(keys, key)
		anyPrivate = anyPrivate || private
	}
	return keys, anyPrivate, nil
}

func parseKey(i int, members map[string]json.RawMessage) (api.JWK, bool, error) {
	if members == nil {
		return api.JWK{}, false, failed(api.ReasonNotJWKS, "key %d is not an object", i)
	}
	values := map[string]*string{}
	for _, name := range []string{"kid", "kty", "alg", "use", "crv"} {
		s, ok := stringMember(members, name)
		if !ok {
			return api.JWK{}, false, failed(api.ReasonNotJWKS, "member %s of key %d is not a string", name, i)
		}
		values[name] = s
	}
	key := api.JWK{
		Kid: cleanPtr(values["kid"]),
		Kty: cleanPtr(values["kty"]),
		Alg: cleanPtr(values["alg"]),
		Use: cleanPtr(values["use"]),
		Crv: cleanPtr(values["crv"]),
	}
	kty := ""
	if values["kty"] != nil {
		kty = *values["kty"]
	}
	private := kty == "oct"
	for _, name := range privateMembers {
		if _, ok := members[name]; ok {
			private = true
		}
	}
	switch kty {
	case "RSA":
		n, _ := stringMember(members, "n")
		bits := modulusBits(n)
		if bits == 0 {
			return api.JWK{}, false, failed(api.ReasonBadKey, "key %d is an RSA key without a valid modulus n", i)
		}
		key.KeyBits = &bits
	case "EC":
		if values["crv"] != nil {
			key.KeyBits = curveBits(*values["crv"])
		}
	}
	return key, private, nil
}

// stringMember returns a string member, nil when it is absent or null; ok is false for another
// type.
func stringMember(members map[string]json.RawMessage, name string) (*string, bool) {
	raw, present := members[name]
	if !present || string(raw) == "null" {
		return nil, true
	}
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return nil, false
	}
	return &s, true
}

// modulusBits is the length of a base64url modulus without leading zeros, 0 if it is missing or
// not base64url.
func modulusBits(n *string) int {
	if n == nil {
		return 0
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(*n, "="))
	if err != nil {
		return 0
	}
	return new(big.Int).SetBytes(raw).BitLen()
}

func curveBits(crv string) *int {
	switch crv {
	case "P-256", "secp256k1":
		return ptr(256)
	case "P-384":
		return ptr(384)
	case "P-521":
		return ptr(521)
	}
	return nil
}

func cleanPtr(s *string) *string {
	if s == nil {
		return nil
	}
	return ptr(clean(*s))
}
