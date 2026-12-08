// Package handshake reads what a public TLS or SSH server presents in its handshake: the
// certificate chain and key exchange of TLS, the host keys and offered algorithms of SSH. It
// also reads a public JSON Web Key Set with one credential-free GET. It connects only to vetted
// public addresses and never authenticates. It is bound to no configured source; the hosts of
// the sources are refused.
package handshake

import (
	"context"
	"crypto"
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
)

const (
	connectTimeout = 5 * time.Second
	tlsTimeout     = 10 * time.Second
	sshTimeout     = 15 * time.Second
	sshConnTimeout = 5 * time.Second
	jwksTimeout    = 10 * time.Second

	maxChain       = 10
	maxNames       = 100
	maxListEntries = 64
	maxString      = 255
)

// Resolver resolves a host name; *net.Resolver implements it.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// DialFunc opens a TCP connection to an address that is already resolved and vetted.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

type Options struct {
	// Resolver defaults to net.DefaultResolver.
	Resolver Resolver
	// Dial defaults to a net.Dialer.
	Dial DialFunc
	// Roots verify served TLS chains; nil uses the system roots.
	Roots *x509.CertPool
	// SourceURLs are the URLs of Sonda's configured sources. Their hosts and addresses are
	// never probed.
	SourceURLs []string
}

type Prober struct {
	resolver    Resolver
	dial        DialFunc
	roots       *x509.CertPool
	sourceHosts []string
	now         func() time.Time

	connectTimeout time.Duration
	tlsTimeout     time.Duration
	sshTimeout     time.Duration
	sshConnTimeout time.Duration
	jwksTimeout    time.Duration
}

func New(o Options) *Prober {
	p := &Prober{
		resolver:       o.Resolver,
		dial:           o.Dial,
		roots:          o.Roots,
		now:            time.Now,
		connectTimeout: connectTimeout,
		tlsTimeout:     tlsTimeout,
		sshTimeout:     sshTimeout,
		sshConnTimeout: sshConnTimeout,
		jwksTimeout:    jwksTimeout,
	}
	if p.resolver == nil {
		p.resolver = net.DefaultResolver
	}
	if p.dial == nil {
		p.dial = (&net.Dialer{}).DialContext
	}
	for _, raw := range o.SourceURLs {
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			continue
		}
		host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
		if !slices.Contains(p.sourceHosts, host) {
			p.sourceHosts = append(p.sourceHosts, host)
		}
	}
	return p
}

// Target is a validated host and port.
type Target struct {
	Host string
	Port int
}

// ParseTLSTarget accepts a DNS name and port 443 (the default) or 8443.
func ParseTLSTarget(host, port string) (Target, error) {
	return parseTarget(host, port, 443, func(p int) bool { return p == 443 || p == 8443 }, "443 or 8443")
}

// ParseSSHTarget accepts a DNS name and any port; servers run on custom ports. The default is 22.
func ParseSSHTarget(host, port string) (Target, error) {
	return parseTarget(host, port, 22, func(p int) bool { return p >= 1 && p <= 65535 }, "1-65535")
}

func parseTarget(rawHost, rawPort string, defaultPort int, allowed func(int) bool, allowedText string) (Target, error) {
	host, err := parseHost(rawHost)
	if err != nil {
		return Target{}, err
	}
	port := defaultPort
	if rawPort != "" {
		port, err = strconv.Atoi(rawPort)
		if err != nil || !allowed(port) {
			return Target{}, apierr.InvalidRequest("port must be %s, got %q", allowedText, rawPort)
		}
	}
	return Target{Host: host, Port: port}, nil
}

// parseHost accepts a fully qualified DNS name, lowercased and without a trailing dot. An IP
// address is refused: the public check applies to resolved names only.
func parseHost(raw string) (string, error) {
	if raw == "" {
		return "", apierr.InvalidRequest("host is required")
	}
	host := strings.ToLower(strings.TrimSuffix(raw, "."))
	if _, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return "", apierr.InvalidRequest("host must be a DNS name, not an IP address")
	}
	labels := strings.Split(host, ".")
	if len(host) > 253 || len(labels) < 2 {
		return "", apierr.InvalidRequest("host must be a fully qualified DNS name, e.g. www.example.com")
	}
	for _, label := range labels {
		if !validLabel(label) {
			return "", apierr.InvalidRequest("host must be a DNS name of letters, digits, '-' and '_', e.g. www.example.com")
		}
	}
	// An all-numeric top label is an IPv4 form such as 127.1, not a name.
	if strings.Trim(labels[len(labels)-1], "0123456789") == "" {
		return "", apierr.InvalidRequest("host must be a DNS name, not an IP address")
	}
	return host, nil
}

func validLabel(label string) bool {
	if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for _, c := range label {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// nonPublic lists ranges outside the ones netip classifies that must not be reached: shared
// address space, special-purpose and reserved IPv4, IPv6 forms that embed an IPv4 address
// (NAT64, Teredo, 6to4) and IPv6 documentation.
var nonPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/96"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001::/32"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("fec0::/10"),
}

// globalIPv6 is the only IPv6 range allocated for global unicast.
var globalIPv6 = netip.MustParsePrefix("2000::/3")

// Public reports whether the address is a public unicast address. IPv4-mapped IPv6 addresses
// are judged by their IPv4 address.
func Public(addr netip.Addr) bool {
	a := addr.Unmap()
	if !a.IsValid() || a.Zone() != "" || !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	if a.Is6() && !globalIPv6.Contains(a) {
		return false
	}
	for _, prefix := range nonPublic {
		if prefix.Contains(a) {
			return false
		}
	}
	return true
}

// vet resolves the host once and returns the address to connect to. Every resolved address must
// be public and none may belong to a source, so a second answer cannot point inside.
func (p *Prober) vet(ctx context.Context, host string) (netip.Addr, error) {
	if slices.Contains(p.sourceHosts, host) {
		return netip.Addr{}, notPublic("host %q is a source of this Sonda", host)
	}
	// The trailing dot keeps the resolver from trying search domains.
	addrs, err := p.resolver.LookupNetIP(ctx, "ip", host+".")
	if err != nil {
		if isTimeout(ctx, err) {
			return netip.Addr{}, timedOut("resolving %q timed out", host)
		}
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return netip.Addr{}, failed(api.ReasonDNSFailed, "host %q has no address", host)
		}
		return netip.Addr{}, failed(api.ReasonDNSFailed, "resolving %q failed", host)
	}
	if len(addrs) == 0 {
		return netip.Addr{}, failed(api.ReasonDNSFailed, "host %q has no address", host)
	}
	for _, addr := range addrs {
		if !Public(addr) {
			return netip.Addr{}, notPublic("host %q resolves to an address that is not public", host)
		}
	}
	sources := p.sourceAddresses(ctx)
	for _, addr := range addrs {
		if sources[addr.Unmap()] {
			return netip.Addr{}, notPublic("host %q resolves to an address of a source of this Sonda", host)
		}
	}
	// IPv4 first: an IPv6 route out is less often available.
	for _, addr := range addrs {
		if addr.Unmap().Is4() {
			return addr.Unmap(), nil
		}
	}
	return addrs[0], nil
}

// sourceAddresses resolves the source hosts now, so a moved source is still recognized. A host
// that does not resolve is left out; its name is still refused.
func (p *Prober) sourceAddresses(ctx context.Context) map[netip.Addr]bool {
	var mu sync.Mutex
	var wg sync.WaitGroup
	result := map[netip.Addr]bool{}
	for _, host := range p.sourceHosts {
		if addr, err := netip.ParseAddr(host); err == nil {
			result[addr.Unmap()] = true
			continue
		}
		wg.Go(func() {
			addrs, err := p.resolver.LookupNetIP(ctx, "ip", host+".")
			if err != nil {
				return
			}
			mu.Lock()
			defer mu.Unlock()
			for _, addr := range addrs {
				result[addr.Unmap()] = true
			}
		})
	}
	wg.Wait()
	return result
}

// connect dials the vetted address itself, never the name, so a second DNS answer cannot
// redirect the connection.
func (p *Prober) connect(ctx context.Context, addr netip.Addr, port int) (net.Conn, error) {
	dialCtx, cancel := context.WithTimeout(ctx, p.connectTimeout)
	defer cancel()
	conn, err := p.dial(dialCtx, "tcp", netip.AddrPortFrom(addr, uint16(port)).String())
	if err != nil {
		if isTimeout(dialCtx, err) {
			return nil, timedOut("connecting to %s port %d timed out", addr, port)
		}
		return nil, failed(api.ReasonConnectFailed, "cannot connect to %s port %d", addr, port)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	return conn, nil
}

// isTimeout also counts an error at the context's deadline: the connection's deadline is the
// same instant and may fire before the context reports it.
func isTimeout(ctx context.Context, err error) bool {
	if ctx.Err() != nil || err != nil && (errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded)) {
		return true
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return true
	}
	var netErr net.Error
	return err != nil && errors.As(err, &netErr) && netErr.Timeout()
}

func notPublic(format string, args ...any) error {
	return apierr.WithReason(api.CodeInvalidRequest, api.ReasonNotPublic, format, args...)
}

func timedOut(format string, args ...any) error {
	return apierr.WithReason(api.CodeTimeout, api.ReasonTimeout, format, args...)
}

func failed(reason api.ErrorReason, format string, args ...any) error {
	return apierr.WithReason(api.CodeUpstreamError, reason, format, args...)
}

// keyInfo describes a public key: its algorithm, its size in bits (RSA modulus, DSA prime, EC
// curve) and the curve of an EC key.
func keyInfo(key crypto.PublicKey) (algorithm string, bits *int, curve *string) {
	switch k := key.(type) {
	case *rsa.PublicKey:
		return "RSA", ptr(k.N.BitLen()), nil
	case *ecdsa.PublicKey:
		params := k.Curve.Params()
		var name *string
		if slices.Contains([]string{"P-256", "P-384", "P-521"}, params.Name) {
			name = ptr(params.Name)
		}
		return "EC", ptr(params.BitSize), name
	case ed25519.PublicKey:
		return "Ed25519", nil, nil
	case *dsa.PublicKey:
		return "DSA", ptr(k.P.BitLen()), nil
	}
	return "other", nil, nil
}

func ptr[T any](v T) *T {
	return &v
}

// clean drops control characters and caps the length, for text a server chose.
func clean(s string) string {
	s = strings.ToValidUTF8(s, "")
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
	if utf8.RuneCountInString(s) > maxString {
		s = string([]rune(s)[:maxString])
	}
	return s
}
