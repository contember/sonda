package handshake

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/contember/sonda/api"
)

var b64 = base64.RawURLEncoding.EncodeToString

// jwksServer serves handler over TLS for www.example.com with a chain under its own root, and
// returns a prober that resolves www.example.com to a public address, dials the server instead
// and trusts the root.
func jwksServer(t *testing.T, handler http.Handler) (*Prober, *fakeDialer) {
	t.Helper()
	config, roots := trustedTLS(t)
	server := httptest.NewUnstartedServer(handler)
	server.TLS = config
	server.StartTLS()
	t.Cleanup(server.Close)
	return newProber(t, server.Listener.Addr().String(), roots)
}

// trustedTLS is a server config for www.example.com and the roots that trust it.
func trustedTLS(t *testing.T) (*tls.Config, *x509.CertPool) {
	t.Helper()
	root := ca(t, "Example Root", ecKey(t), nil)
	roots := x509.NewCertPool()
	roots.AddCert(root.cert)
	return &tls.Config{Certificates: []tls.Certificate{tlsCertificate(leaf(t, ecKey(t), root, nil), root)}}, roots
}

func serveBody(body string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	})
}

func fetchJWKS(p *Prober, raw string) (api.JWKS, error) {
	target, err := ParseJWKSURL(raw)
	if err != nil {
		return api.JWKS{}, err
	}
	return p.JWKS(context.Background(), target)
}

func publicJWK(t *testing.T, kid string, key any) map[string]any {
	t.Helper()
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		raw, err := k.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		size := (len(raw) - 1) / 2
		return map[string]any{"kid": kid, "kty": "EC", "alg": "ES256", "use": "sig", "crv": "P-256", "x": b64(raw[1 : 1+size]), "y": b64(raw[1+size:])}
	case *rsa.PublicKey:
		return map[string]any{"kid": kid, "kty": "RSA", "alg": "RS256", "n": b64(k.N.Bytes()), "e": "AQAB"}
	case ed25519.PublicKey:
		return map[string]any{"kid": kid, "kty": "OKP", "crv": "Ed25519", "x": b64(k)}
	}
	t.Fatalf("unknown key %T", key)
	return nil
}

func setJSON(t *testing.T, keys ...map[string]any) string {
	t.Helper()
	body, err := json.Marshal(map[string]any{"keys": keys})
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func TestJWKSDescribesThePublicKeys(t *testing.T) {
	ec := ecKey(t).Public()
	rsaPublic := &rsaKey(t, 2048).PublicKey
	edPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecJWK := publicJWK(t, "ec-1", ec)
	body := setJSON(t, ecJWK, publicJWK(t, "rsa-1", rsaPublic), publicJWK(t, "ed-1", edPublic))

	var mu sync.Mutex
	var seen []*http.Request
	p, dialer := jwksServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Clone(context.Background()))
		mu.Unlock()
		serveBody(body).ServeHTTP(w, r)
	}))
	got, err := fetchJWKS(p, "https://www.example.com/.well-known/jwks.json?v=1#ignored")
	if err != nil {
		t.Fatal(err)
	}

	if got.URL != "https://www.example.com/.well-known/jwks.json?v=1" || got.Address != publicAddr.String() || got.PrivateMembers {
		t.Errorf("result %+v", got)
	}
	want := []string{"ec-1 EC ES256 sig P-256 256", "rsa-1 RSA RS256 - - 2048", "ed-1 OKP - - Ed25519 -"}
	if len(got.Keys) != len(want) {
		t.Fatalf("keys %+v", got.Keys)
	}
	for i, key := range got.Keys {
		if line := keyLine(key); line != want[i] {
			t.Errorf("key %d: %s, want %s", i, line, want[i])
		}
	}
	// The answer holds no key material.
	answer, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{ecJWK["x"].(string), b64(rsaPublic.N.Bytes())} {
		if strings.Contains(string(answer), value) {
			t.Errorf("answer carries key material %.16s…", value)
		}
	}

	if len(seen) != 1 {
		t.Fatalf("%d requests", len(seen))
	}
	r := seen[0]
	if r.Method != http.MethodGet || r.Host != "www.example.com" || r.URL.RequestURI() != "/.well-known/jwks.json?v=1" || r.Header.Get("Accept") != "application/json" {
		t.Errorf("request %s %s %s accept %q", r.Method, r.Host, r.URL.RequestURI(), r.Header.Get("Accept"))
	}
	for _, header := range []string{"Authorization", "Cookie", "Proxy-Authorization"} {
		if r.Header.Get(header) != "" {
			t.Errorf("request carries %s", header)
		}
	}
	if len(dialer.dialed) != 1 || dialer.dialed[0] != "93.184.215.14:443" {
		t.Errorf("dialed %v", dialer.dialed)
	}
}

func keyLine(k api.JWK) string {
	text := func(s *string) string {
		if s == nil {
			return "-"
		}
		return *s
	}
	bits := "-"
	if k.KeyBits != nil {
		bits = fmt.Sprint(*k.KeyBits)
	}
	return strings.Join([]string{text(k.Kid), text(k.Kty), text(k.Alg), text(k.Use), text(k.Crv), bits}, " ")
}

func TestJWKSFlagsPrivateMembers(t *testing.T) {
	private := rsaKey(t, 2048)
	private.Precompute()
	rsaJWK := publicJWK(t, "rsa-1", &private.PublicKey)
	secret := map[string]string{
		"d":  b64(private.D.Bytes()),
		"p":  b64(private.Primes[0].Bytes()),
		"q":  b64(private.Primes[1].Bytes()),
		"dp": b64(private.Precomputed.Dp.Bytes()),
		"dq": b64(private.Precomputed.Dq.Bytes()),
		"qi": b64(private.Precomputed.Qinv.Bytes()),
	}
	for name, value := range secret {
		rsaJWK[name] = value
	}
	octValue := b64([]byte("a shared secret of the issuer"))

	for name, body := range map[string]string{
		"RSA private key":  setJSON(t, rsaJWK),
		"symmetric key":    setJSON(t, map[string]any{"kid": "hmac", "kty": "oct", "k": octValue}),
		"oct without k":    setJSON(t, map[string]any{"kty": "oct"}),
		"d on an EC key":   setJSON(t, map[string]any{"kty": "EC", "crv": "P-256", "d": "AAAA"}),
		"null d":           setJSON(t, map[string]any{"kty": "EC", "crv": "P-256", "d": nil}),
		"oth on a RSA key": setJSON(t, map[string]any{"kty": "RSA", "n": b64(private.N.Bytes()), "oth": []any{}}),
	} {
		p, _ := jwksServer(t, serveBody(body))
		got, err := fetchJWKS(p, "https://www.example.com/jwks")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !got.PrivateMembers {
			t.Errorf("%s: privateMembers false", name)
		}
		answer, err := json.Marshal(got)
		if err != nil {
			t.Fatal(err)
		}
		for _, value := range append([]string{octValue}, secret["d"], secret["p"], secret["q"], secret["dp"], secret["dq"], secret["qi"]) {
			if strings.Contains(string(answer), value) {
				t.Errorf("%s: answer carries a private value", name)
			}
		}
	}
}

func TestJWKSFailures(t *testing.T) {
	for _, tc := range []struct {
		name   string
		body   string
		status int
		reason api.ErrorReason
	}{
		{"not found", "", http.StatusNotFound, "status_404"},
		{"server error", "{}", http.StatusInternalServerError, "status_500"},
		{"html", "<html>login</html>", 0, api.ReasonNotJSON},
		{"empty", "", 0, api.ReasonNotJSON},
		{"array", "[]", 0, api.ReasonNotJWKS},
		{"no keys", `{"issuer":"x"}`, 0, api.ReasonNotJWKS},
		{"null keys", `{"keys":null}`, 0, api.ReasonNotJWKS},
		{"keys not an array", `{"keys":{}}`, 0, api.ReasonNotJWKS},
		{"key not an object", `{"keys":[1]}`, 0, api.ReasonNotJWKS},
		{"null key", `{"keys":[null]}`, 0, api.ReasonNotJWKS},
		{"other case", `{"Keys":[]}`, 0, api.ReasonNotJWKS},
		{"kid a number", `{"keys":[{"kty":"EC","kid":5}]}`, 0, api.ReasonNotJWKS},
		{"RSA without n", `{"keys":[{"kty":"RSA","e":"AQAB"}]}`, 0, api.ReasonBadKey},
		{"RSA with a null n", `{"keys":[{"kty":"RSA","n":null}]}`, 0, api.ReasonBadKey},
		{"RSA with an empty n", `{"keys":[{"kty":"RSA","n":""}]}`, 0, api.ReasonBadKey},
		{"RSA n not base64url", `{"keys":[{"kty":"RSA","n":"a+b/"}]}`, 0, api.ReasonBadKey},
		{"RSA n not a string", `{"keys":[{"kty":"RSA","n":5}]}`, 0, api.ReasonBadKey},
		{"too large", `{"keys":[]}` + strings.Repeat(" ", maxJWKSBytes), 0, api.ReasonTooLarge},
	} {
		p, _ := jwksServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if tc.status != 0 {
				w.WriteHeader(tc.status)
			}
			_, _ = w.Write([]byte(tc.body))
		}))
		_, err := fetchJWKS(p, "https://www.example.com/jwks")
		t.Run(tc.name, func(t *testing.T) { wantReason(t, err, api.CodeUpstreamError, tc.reason) })
	}

	// A body of exactly the cap is read.
	p, _ := jwksServer(t, serveBody(`{"keys":[]}`+strings.Repeat(" ", maxJWKSBytes-len(`{"keys":[]}`))))
	if got, err := fetchJWKS(p, "https://www.example.com/jwks"); err != nil || len(got.Keys) != 0 {
		t.Errorf("body at the cap: %+v %v", got, err)
	}
}

func TestJWKSDoesNotFollowRedirects(t *testing.T) {
	var mu sync.Mutex
	var paths []string
	p, dialer := jwksServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		http.Redirect(w, r, "https://www.example.com/elsewhere", http.StatusFound)
	}))
	_, err := fetchJWKS(p, "https://www.example.com/jwks")
	wantReason(t, err, api.CodeUpstreamError, "status_302")
	if len(paths) != 1 || len(dialer.dialed) != 1 {
		t.Errorf("requested %v, dialed %v", paths, dialer.dialed)
	}

	// A Location that does not parse is still the status.
	p, _ = jwksServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "https://[invalid")
		w.WriteHeader(http.StatusMovedPermanently)
	}))
	_, err = fetchJWKS(p, "https://www.example.com/jwks")
	wantReason(t, err, api.CodeUpstreamError, "status_301")
}

// A server that answers with the key set in place of an HTTP status line must not get it into
// the error, which Go's transport quotes.
func TestJWKSErrorsDoNotQuoteTheServer(t *testing.T) {
	config, roots := trustedTLS(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = conn.Read(make([]byte, 4096))
				_, _ = conn.Write([]byte(`{"keys":[{"kty":"oct","k":"SECRETVALUE"}]}` + "\r\n\r\n"))
			}()
		}
	}()
	p, _ := newProber(t, ln.Addr().String(), roots)
	_, err = fetchJWKS(p, "https://www.example.com/jwks")
	wantReason(t, err, api.CodeUpstreamError, api.ReasonConnectFailed)
	if err != nil && strings.Contains(err.Error(), "SECRETVALUE") {
		t.Errorf("error quotes the server: %v", err)
	}
}

func TestJWKSBoundsADecompressedBody(t *testing.T) {
	var compressed bytes.Buffer
	zw := gzip.NewWriter(&compressed)
	_, _ = zw.Write([]byte(`{"keys":[]}` + strings.Repeat(" ", 4*maxJWKSBytes)))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	p, _ := jwksServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(compressed.Bytes())
	}))
	_, err := fetchJWKS(p, "https://www.example.com/jwks")
	wantReason(t, err, api.CodeUpstreamError, api.ReasonTooLarge)
}

func TestJWKSConnectionFailures(t *testing.T) {
	// A chain the prober does not trust fails like a refused connection.
	untrusted := httptest.NewTLSServer(serveBody(`{"keys":[]}`))
	t.Cleanup(untrusted.Close)
	p, _ := newProber(t, untrusted.Listener.Addr().String(), nil)
	_, err := fetchJWKS(p, "https://www.example.com/jwks")
	wantReason(t, err, api.CodeUpstreamError, api.ReasonConnectFailed)
	if err != nil && !strings.Contains(err.Error(), "does not verify") {
		t.Errorf("untrusted chain: %v", err)
	}

	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := closed.Addr().String()
	closed.Close()
	p, _ = newProber(t, closedAddr, nil)
	_, err = fetchJWKS(p, "https://www.example.com/jwks")
	wantReason(t, err, api.CodeUpstreamError, api.ReasonConnectFailed)

	_, err = fetchJWKS(p, "https://missing.example.com/jwks")
	wantReason(t, err, api.CodeUpstreamError, api.ReasonDNSFailed)

	// A server that stalls in the TLS handshake, before its headers or in the body times out.
	release := make(chan struct{})
	defer close(release)
	stall := func() {
		select {
		case <-release:
		case <-time.After(5 * time.Second):
		}
	}
	silent := listen(t, func(conn net.Conn) {
		stall()
		conn.Close()
	})
	silentProber, _ := newProber(t, silent, nil)
	beforeHeaders, _ := jwksServer(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { stall() }))
	inBody, _ := jwksServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"keys":[`))
		w.(http.Flusher).Flush()
		stall()
	}))
	for name, p := range map[string]*Prober{"TLS handshake": silentProber, "before headers": beforeHeaders, "in body": inBody} {
		p.jwksTimeout = 300 * time.Millisecond
		start := time.Now()
		_, err = fetchJWKS(p, "https://www.example.com/jwks")
		t.Run(name, func(t *testing.T) { wantReason(t, err, api.CodeTimeout, api.ReasonTimeout) })
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Errorf("%s: timed out after %v, the bound is 300ms", name, elapsed)
		}
	}
}

func TestJWKSRefusesAddressesThatAreNotPublic(t *testing.T) {
	for _, addrs := range [][]netip.Addr{
		{netip.MustParseAddr("169.254.169.254")},
		{netip.MustParseAddr("10.0.0.1")},
		{publicAddr, netip.MustParseAddr("::1")},
	} {
		p := New(Options{Resolver: fakeResolver{"www.example.com.": addrs}, Dial: func(context.Context, string, string) (net.Conn, error) {
			t.Fatalf("dialed for %v", addrs)
			return nil, nil
		}})
		_, err := fetchJWKS(p, "https://www.example.com/jwks")
		wantReason(t, err, api.CodeInvalidRequest, api.ReasonNotPublic)
	}
	p := New(Options{Resolver: fakeResolver{"auth.example.com.": {publicAddr}}, SourceURLs: []string{"https://auth.example.com"}})
	_, err := fetchJWKS(p, "https://auth.example.com/jwks")
	wantReason(t, err, api.CodeInvalidRequest, api.ReasonNotPublic)
}

func TestParseJWKSURL(t *testing.T) {
	for _, raw := range []string{
		"",
		"http://www.example.com/jwks",
		"www.example.com/jwks",
		"https:www.example.com",
		"ftp://www.example.com/jwks",
		"https://user:secret@www.example.com/jwks",
		"https://user@www.example.com/jwks",
		"https://127.0.0.1/jwks",
		"https://[::1]/jwks",
		"https://127.1/jwks",
		"https://localhost/jwks",
		"https://www.example.com:0/jwks",
		"https://www.example.com:65536/jwks",
		"https://www.example.com:x/jwks",
		"https:///jwks",
	} {
		if _, err := ParseJWKSURL(raw); err == nil {
			t.Errorf("%q accepted", raw)
		} else {
			wantReason(t, err, api.CodeInvalidRequest, "")
		}
	}
	for _, tc := range []struct {
		raw, url string
		port     int
	}{
		{"HTTPS://WWW.Example.com./jwks?a=1#frag", "https://www.example.com/jwks?a=1", 443},
		{"https://www.example.com:443/jwks", "https://www.example.com/jwks", 443},
		{"https://www.example.com:8443/.well-known/jwks.json", "https://www.example.com:8443/.well-known/jwks.json", 8443},
		{"https://www.example.com", "https://www.example.com", 443},
	} {
		got, err := ParseJWKSURL(tc.raw)
		if err != nil || got.URL.String() != tc.url || got.Host != "www.example.com" || got.Port != tc.port {
			t.Errorf("%q: %+v %v", tc.raw, got, err)
		}
	}
}
