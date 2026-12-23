package handshake

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
)

// publicAddr stands for the target in tests: the resolver returns it, and the dialer routes a
// connection to it to the in-process server on loopback.
var publicAddr = netip.MustParseAddr("93.184.215.14")

type fakeResolver map[string][]netip.Addr

func (r fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	addrs, ok := r[host]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return addrs, nil
}

// fakeDialer connects to the loopback listener instead of the vetted address and records which
// address it was asked for.
type fakeDialer struct {
	target string
	mu     sync.Mutex
	dialed []string
}

func (d *fakeDialer) dial(ctx context.Context, network, address string) (net.Conn, error) {
	d.mu.Lock()
	d.dialed = append(d.dialed, address)
	d.mu.Unlock()
	return (&net.Dialer{}).DialContext(ctx, network, d.target)
}

func newProber(t *testing.T, listener string, roots *x509.CertPool) (*Prober, *fakeDialer) {
	t.Helper()
	dialer := &fakeDialer{target: listener}
	p := New(Options{
		Resolver: fakeResolver{"www.example.com.": {publicAddr}},
		Dial:     dialer.dial,
		Roots:    roots,
	})
	return p, dialer
}

type issued struct {
	cert *x509.Certificate
	key  crypto.Signer
}

func issue(t *testing.T, template *x509.Certificate, key crypto.Signer, parent *issued) issued {
	t.Helper()
	template.SerialNumber = big.NewInt(time.Now().UnixNano())
	if template.NotBefore.IsZero() {
		template.NotBefore = time.Now().Add(-time.Hour)
		template.NotAfter = time.Now().Add(24 * time.Hour)
	}
	signer, parentCert := key, template
	if parent != nil {
		signer, parentCert = parent.key, parent.cert
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parentCert, key.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return issued{cert: cert, key: key}
}

func ecKey(t *testing.T) crypto.Signer {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func rsaKey(t *testing.T, bits int) *rsa.PrivateKey {
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func ca(t *testing.T, name string, key crypto.Signer, parent *issued) issued {
	return issue(t, &x509.Certificate{
		Subject:               pkix.Name{CommonName: name, Organization: []string{"Example"}},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}, key, parent)
}

func leaf(t *testing.T, key crypto.Signer, parent issued, template *x509.Certificate) issued {
	if template == nil {
		template = &x509.Certificate{}
	}
	template.Subject = pkix.Name{CommonName: "www.example.com"}
	template.DNSNames = []string{"www.example.com", "example.com"}
	template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	template.KeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
	return issue(t, template, key, &parent)
}

// serveTLS runs a TLS server on loopback that completes handshakes and closes.
func serveTLS(t *testing.T, config *tls.Config) string {
	t.Helper()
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
				_ = conn.(*tls.Conn).Handshake()
				_, _ = conn.Read(make([]byte, 1))
			}()
		}
	}()
	return ln.Addr().String()
}

func tlsCertificate(chain ...issued) tls.Certificate {
	c := tls.Certificate{PrivateKey: chain[0].key, Leaf: chain[0].cert}
	for _, link := range chain {
		c.Certificate = append(c.Certificate, link.cert.Raw)
	}
	return c
}

func probeTLS(t *testing.T, p *Prober) api.TLSHandshake {
	t.Helper()
	target, err := ParseTLSTarget("www.example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	result, err := p.TLS(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestTLSReportsPostQuantumGroupAndECKey(t *testing.T) {
	root := ca(t, "Example Root", ecKey(t), nil)
	server := leaf(t, ecKey(t), root, nil)
	addr := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{tlsCertificate(server)}})
	roots := x509.NewCertPool()
	roots.AddCert(root.cert)
	p, dialer := newProber(t, addr, roots)

	got := probeTLS(t, p)
	if got.Group == nil || *got.Group != "X25519MLKEM768" || got.Protocol != "TLSv1.3" {
		t.Errorf("group %v, protocol %s", got.Group, got.Protocol)
	}
	if !got.Verified || got.VerifyError != nil {
		t.Errorf("verified %v: %v", got.Verified, got.VerifyError)
	}
	if got.Address != publicAddr.String() || !slices.Equal(dialer.dialed, []string{"93.184.215.14:443"}) {
		t.Errorf("address %s, dialed %v", got.Address, dialer.dialed)
	}
	if len(got.Chain) != 1 {
		t.Fatalf("chain %+v", got.Chain)
	}
	c := got.Chain[0]
	if c.KeyAlgorithm != "EC" || c.KeyBits == nil || *c.KeyBits != 256 || c.Curve == nil || *c.Curve != "P-256" {
		t.Errorf("key %s %v %v", c.KeyAlgorithm, c.KeyBits, c.Curve)
	}
	if c.Subject != "CN=www.example.com" || c.Issuer != "CN=Example Root,O=Example" || c.SignatureAlgorithm != "ECDSA-SHA256" {
		t.Errorf("certificate %+v", c)
	}
	if !slices.Equal(c.Names, []string{"www.example.com", "example.com"}) || len(c.SHA256) != 64 {
		t.Errorf("names %v, sha256 %q", c.Names, c.SHA256)
	}
	if c.NotAfter != server.cert.NotAfter.UTC().Truncate(time.Second) || c.NotAfter.Location() != time.UTC {
		t.Errorf("notAfter %v", c.NotAfter)
	}
}

func TestTLSReportsTheNegotiatedGroup(t *testing.T) {
	root := ca(t, "Example Root", ecKey(t), nil)
	cert := tlsCertificate(leaf(t, ecKey(t), root, nil))
	for _, tc := range []struct {
		name     string
		config   *tls.Config
		group    string
		protocol string
	}{
		{"x25519", &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}, "X25519", "TLSv1.3"},
		{"p256", &tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP256}}, "secp256r1", "TLSv1.3"},
		{"tls12", &tls.Config{MaxVersion: tls.VersionTLS12, CurvePreferences: []tls.CurveID{tls.CurveP384}}, "secp384r1", "TLSv1.2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := tc.config.Clone()
			config.Certificates = []tls.Certificate{cert}
			p, _ := newProber(t, serveTLS(t, config), nil)
			got := probeTLS(t, p)
			if got.Group == nil || *got.Group != tc.group || got.Protocol != tc.protocol {
				t.Errorf("group %v, protocol %s; want %s, %s", got.Group, got.Protocol, tc.group, tc.protocol)
			}
		})
	}
}

func TestTLSReportsTheChainAsServed(t *testing.T) {
	root := ca(t, "Example Root", rsaKey(t, 2048), nil)
	intermediate := ca(t, "Example Intermediate", rsaKey(t, 2048), &root)
	server := leaf(t, rsaKey(t, 2048), intermediate, &x509.Certificate{SignatureAlgorithm: x509.SHA1WithRSA})
	addr := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{tlsCertificate(server, intermediate)}})
	roots := x509.NewCertPool()
	roots.AddCert(root.cert)
	p, _ := newProber(t, addr, roots)

	got := probeTLS(t, p)
	if len(got.Chain) != 2 {
		t.Fatalf("chain %+v", got.Chain)
	}
	if got.Chain[0].SignatureAlgorithm != "SHA1-RSA" || got.Chain[1].SignatureAlgorithm != "SHA256-RSA" {
		t.Errorf("signature algorithms %s, %s", got.Chain[0].SignatureAlgorithm, got.Chain[1].SignatureAlgorithm)
	}
	if got.Chain[0].KeyAlgorithm != "RSA" || *got.Chain[0].KeyBits != 2048 || got.Chain[0].Curve != nil {
		t.Errorf("leaf key %s %v", got.Chain[0].KeyAlgorithm, got.Chain[0].KeyBits)
	}
	if got.Chain[1].Subject != "CN=Example Intermediate,O=Example" || len(got.Chain[1].Names) != 0 || got.Chain[1].Names == nil {
		t.Errorf("intermediate %+v", got.Chain[1])
	}
	// A SHA-1 signature does not verify, but the chain is still reported.
	if got.Verified || got.VerifyError == nil {
		t.Errorf("verified %v", got.Verified)
	}
}

func TestTLSReportsAnExpiredCertificate(t *testing.T) {
	root := ca(t, "Example Root", ecKey(t), nil)
	notAfter := time.Now().Add(-48 * time.Hour).Truncate(time.Second)
	server := leaf(t, ecKey(t), root, &x509.Certificate{NotBefore: notAfter.Add(-90 * 24 * time.Hour), NotAfter: notAfter})
	addr := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{tlsCertificate(server)}})
	roots := x509.NewCertPool()
	roots.AddCert(root.cert)
	p, _ := newProber(t, addr, roots)

	got := probeTLS(t, p)
	if got.Verified || got.VerifyError == nil {
		t.Errorf("verified %v, error %v", got.Verified, got.VerifyError)
	}
	if !got.Chain[0].NotAfter.Equal(notAfter) {
		t.Errorf("notAfter %v, want %v", got.Chain[0].NotAfter, notAfter)
	}
}

func wantReason(t *testing.T, err error, code api.ErrorCode, reason api.ErrorReason) {
	t.Helper()
	e, ok := apierr.As(err)
	if !ok || e.Code != code || e.Reason != reason {
		t.Errorf("error %v, want %s/%s", err, code, reason)
	}
}

// listen accepts connections and hands each to handle.
func listen(t *testing.T, handle func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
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
			go handle(conn)
		}
	}()
	return ln.Addr().String()
}

func TestTLSFailures(t *testing.T) {
	target := Target{Host: "www.example.com", Port: 443}

	notTLS := listen(t, func(conn net.Conn) { conn.Close() })
	p, _ := newProber(t, notTLS, nil)
	_, err := p.TLS(context.Background(), target)
	wantReason(t, err, api.CodeUpstreamError, api.ReasonHandshakeFailed)

	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := closed.Addr().String()
	closed.Close()
	p, _ = newProber(t, closedAddr, nil)
	_, err = p.TLS(context.Background(), target)
	wantReason(t, err, api.CodeUpstreamError, api.ReasonConnectFailed)

	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	silent := listen(t, func(conn net.Conn) {
		<-release
		conn.Close()
	})
	p, _ = newProber(t, silent, nil)
	p.tlsTimeout = 300 * time.Millisecond
	start := time.Now()
	_, err = p.TLS(context.Background(), target)
	wantReason(t, err, api.CodeTimeout, api.ReasonTimeout)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("timed out after %v, the bound is 300ms", elapsed)
	}

	_, err = p.TLS(context.Background(), Target{Host: "missing.example.com", Port: 443})
	wantReason(t, err, api.CodeUpstreamError, api.ReasonDNSFailed)
}

// sshServer runs an x/crypto/ssh server on loopback and counts authentication attempts.
type sshServer struct {
	addr     string
	attempts atomic.Int32
}

func serveSSH(t *testing.T, signers ...ssh.Signer) *sshServer {
	t.Helper()
	s := &sshServer{}
	config := &ssh.ServerConfig{
		PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
			s.attempts.Add(1)
			return nil, errHostKeyRead
		},
		PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
			s.attempts.Add(1)
			return nil, errHostKeyRead
		},
		KeyboardInteractiveCallback: func(ssh.ConnMetadata, ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			s.attempts.Add(1)
			return nil, errHostKeyRead
		},
		// Counts every method, "none" included.
		AuthLogCallback: func(ssh.ConnMetadata, string, error) {
			s.attempts.Add(1)
		},
		ServerVersion: "SSH-2.0-OpenSSH_9.6",
	}
	for _, signer := range signers {
		config.AddHostKey(signer)
	}
	s.addr = listen(t, func(conn net.Conn) {
		defer conn.Close()
		_, _, _, _ = ssh.NewServerConn(conn, config)
	})
	return s
}

func signer(t *testing.T, key crypto.Signer) ssh.Signer {
	s, err := ssh.NewSignerFromSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func probeSSH(t *testing.T, addr string) api.SSHHandshake {
	t.Helper()
	p, _ := newProber(t, addr, nil)
	target, err := ParseSSHTarget("www.example.com", "2222")
	if err != nil {
		t.Fatal(err)
	}
	result, err := p.SSH(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestSSHReadsEachHostKey(t *testing.T) {
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ed, rsaSigner := signer(t, edKey), signer(t, rsaKey(t, 3072))
	server := serveSSH(t, ed, rsaSigner)

	got := probeSSH(t, server.addr)
	if got.Banner != "SSH-2.0-OpenSSH_9.6" || got.Port != 2222 {
		t.Errorf("banner %q, port %d", got.Banner, got.Port)
	}
	if !slices.Contains(got.Kex, "mlkem768x25519-sha256") || !slices.Contains(got.HostKeyAlgorithms, "rsa-sha2-512") {
		t.Errorf("kex %v, host key algorithms %v", got.Kex, got.HostKeyAlgorithms)
	}
	bits := 3072
	want := []api.HostKey{
		{Algorithm: "ssh-ed25519", KeyAlgorithm: "Ed25519", SHA256: ssh.FingerprintSHA256(ed.PublicKey())},
		{Algorithm: "rsa-sha2-512", KeyAlgorithm: "RSA", KeyBits: &bits, SHA256: ssh.FingerprintSHA256(rsaSigner.PublicKey())},
	}
	if len(got.HostKeys) != 2 || got.HostKeys[0] != want[0] || got.HostKeys[1].SHA256 != want[1].SHA256 ||
		got.HostKeys[1].Algorithm != want[1].Algorithm || *got.HostKeys[1].KeyBits != bits {
		t.Errorf("host keys %+v, want %+v", got.HostKeys, want)
	}
	if n := server.attempts.Load(); n != 0 {
		t.Errorf("the server saw %d authentication attempts", n)
	}
}

func TestSSHReadsALegacyRSAKey(t *testing.T) {
	rsaSigner := signer(t, rsaKey(t, 2048))
	legacy, err := ssh.NewSignerWithAlgorithms(rsaSigner.(ssh.AlgorithmSigner), []string{ssh.KeyAlgoRSA})
	if err != nil {
		t.Fatal(err)
	}
	server := serveSSH(t, legacy)

	got := probeSSH(t, server.addr)
	if !slices.Equal(got.HostKeyAlgorithms, []string{"ssh-rsa"}) {
		t.Errorf("host key algorithms %v", got.HostKeyAlgorithms)
	}
	if len(got.HostKeys) != 1 || got.HostKeys[0].Algorithm != "ssh-rsa" || got.HostKeys[0].SHA256 != ssh.FingerprintSHA256(rsaSigner.PublicKey()) {
		t.Errorf("host keys %+v", got.HostKeys)
	}
	if n := server.attempts.Load(); n != 0 {
		t.Errorf("the server saw %d authentication attempts", n)
	}
}

// rawSSH answers with a version line and then the packet that write produces.
func rawSSH(t *testing.T, lines string, packet []byte) string {
	return listen(t, func(conn net.Conn) {
		defer conn.Close()
		_, _ = conn.Write([]byte(lines))
		_, _ = conn.Write(packet)
		_, _ = conn.Read(make([]byte, 1))
	})
}

func kexInitPacket(kex, hostKeys string, padding int) []byte {
	payload := []byte{msgKexInit}
	payload = append(payload, make([]byte, 16)...)
	for _, list := range []string{kex, hostKeys} {
		payload = binary.BigEndian.AppendUint32(payload, uint32(len(list)))
		payload = append(payload, list...)
	}
	body := append([]byte{byte(padding)}, payload...)
	body = append(body, make([]byte, padding)...)
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...)
}

func TestSSHBannerAndKexInitAreBounded(t *testing.T) {
	target := Target{Host: "www.example.com", Port: 22}
	// Lines before the version are skipped; control characters are stripped.
	addr := rawSSH(t, "hello\r\nSSH-2.0-Evil\x1b[31m\r\n", kexInitPacket("curve25519-sha256,,x\x07y", "ssh-unknown", 4))
	p, _ := newProber(t, addr, nil)
	got, err := p.SSH(context.Background(), target)
	// No host key type Sonda reads is offered.
	wantReason(t, err, api.CodeUpstreamError, api.ReasonHandshakeFailed)
	if got.Banner != "SSH-2.0-Evil[31m" || !slices.Equal(got.Kex, []string{"curve25519-sha256", "xy"}) {
		t.Errorf("banner %q, kex %q", got.Banner, got.Kex)
	}

	oversized := binary.BigEndian.AppendUint32(nil, maxKexInit+1)
	p, _ = newProber(t, rawSSH(t, "SSH-2.0-Big\r\n", oversized), nil)
	_, err = p.SSH(context.Background(), target)
	wantReason(t, err, api.CodeUpstreamError, api.ReasonHandshakeFailed)

	p, _ = newProber(t, rawSSH(t, "HTTP/1.1 400 Bad Request\r\n\r\n", nil), nil)
	_, err = p.SSH(context.Background(), target)
	wantReason(t, err, api.CodeUpstreamError, api.ReasonHandshakeFailed)
}

func TestSSHSilentServerTimesOut(t *testing.T) {
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	silent := listen(t, func(conn net.Conn) {
		<-release
		conn.Close()
	})
	// The read deadline and the context's deadline are the same instant; run it often enough
	// that both orders occur.
	for range 20 {
		p, _ := newProber(t, silent, nil)
		p.sshConnTimeout = 20 * time.Millisecond
		_, err := p.SSH(context.Background(), Target{Host: "www.example.com", Port: 22})
		wantReason(t, err, api.CodeTimeout, api.ReasonTimeout)
	}
}

func TestSSHReadsAtMostFourHostKeys(t *testing.T) {
	offered := []string{"ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa", "rsa-sha2-256", "ssh-dss"}
	want := []string{"ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"}
	if got := chooseHostKeyAlgorithms(offered); !slices.Equal(got, want) {
		t.Errorf("chose %v, want %v", got, want)
	}
	if got := chooseHostKeyAlgorithms([]string{"ssh-rsa", "rsa-sha2-256", "ssh-dss"}); !slices.Equal(got, []string{"rsa-sha2-256", "ssh-dss"}) {
		t.Errorf("chose %v", got)
	}
}

func TestRefusesAddressesThatAreNotPublic(t *testing.T) {
	for _, raw := range []string{"::ffff:0:7f00:1", "2001::a00:1", "2001:db8::1", "4000::1", "127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1", "255.255.255.255", "::1", "::", "fd00::1", "fe80::1", "ff02::1", "::ffff:10.0.0.1", "::ffff:127.0.0.1", "64:ff9b::a00:1", "2002:a00:1::1"} {
		addr := netip.MustParseAddr(raw)
		if Public(addr) {
			t.Errorf("%s counts as public", raw)
		}
		p := New(Options{Resolver: fakeResolver{"www.example.com.": {addr}}, Dial: func(context.Context, string, string) (net.Conn, error) {
			t.Fatalf("dialed for %s", raw)
			return nil, nil
		}})
		_, err := p.TLS(context.Background(), Target{Host: "www.example.com", Port: 443})
		wantReason(t, err, api.CodeInvalidRequest, api.ReasonNotPublic)
	}
	for _, raw := range []string{"93.184.215.14", "1.1.1.1", "2606:4700:4700::1111", "::ffff:93.184.215.14"} {
		if !Public(netip.MustParseAddr(raw)) {
			t.Errorf("%s counts as not public", raw)
		}
	}

	// One private answer among public ones is enough to refuse.
	mixed := New(Options{Resolver: fakeResolver{"www.example.com.": {publicAddr, netip.MustParseAddr("10.0.0.1")}}})
	_, err := mixed.SSH(context.Background(), Target{Host: "www.example.com", Port: 22})
	wantReason(t, err, api.CodeInvalidRequest, api.ReasonNotPublic)
}

func TestRefusesTheSourcesOfThisSonda(t *testing.T) {
	p := New(Options{
		Resolver: fakeResolver{
			"logs.example.com.":    {netip.MustParseAddr("93.184.215.20")},
			"ipv4.example.com.":    {netip.MustParseAddr("93.184.215.21")},
			"mapped.example.com.":  {netip.MustParseAddr("::ffff:93.184.215.21")},
			"ipv4in6.example.com.": {netip.MustParseAddr("93.184.215.22")},
			"ipv6.example.com.":    {netip.MustParseAddr("2606:4700:4700::1111")},
			"mixed.example.com.":   {publicAddr, netip.MustParseAddr("93.184.215.21")},
		},
		Dial: func(_ context.Context, _, address string) (net.Conn, error) {
			t.Fatalf("dialed %s", address)
			return nil, nil
		},
		// down.example.com does not resolve: its name alone refuses it.
		SourceURLs: []string{"https://Logs.example.com./loki", "http://93.184.215.21:9090", "https://[2606:4700:4700::1111]:9090", "http://[::ffff:93.184.215.22]:9090", "https://down.example.com"},
	})
	for _, raw := range []string{"logs.example.com", "LOGS.example.com.", "down.example.com", "ipv4.example.com", "mapped.example.com", "ipv4in6.example.com", "ipv6.example.com", "mixed.example.com"} {
		target, err := ParseTLSTarget(raw, "")
		if err != nil {
			t.Fatal(err)
		}
		_, err = p.TLS(context.Background(), target)
		wantReason(t, err, api.CodeInvalidRequest, api.ReasonNotPublic)
		_, err = p.SSH(context.Background(), Target{Host: target.Host, Port: 22})
		wantReason(t, err, api.CodeInvalidRequest, api.ReasonNotPublic)
		_, err = fetchJWKS(p, "https://"+raw+"/jwks")
		wantReason(t, err, api.CodeInvalidRequest, api.ReasonNotPublic)
	}
}

// Hosts behind one ingress or CDN share its address, a source's name among them.
func TestReadsAHostThatSharesAnAddressWithANamedSource(t *testing.T) {
	dialed := ""
	p := New(Options{
		Resolver: fakeResolver{"logs.example.com.": {publicAddr}, "www.example.com.": {publicAddr}},
		Dial: func(_ context.Context, _, address string) (net.Conn, error) {
			dialed = address
			return nil, net.ErrClosed
		},
		SourceURLs: []string{"https://logs.example.com/loki"},
	})
	_, err := p.TLS(context.Background(), Target{Host: "www.example.com", Port: 443})
	wantReason(t, err, api.CodeUpstreamError, api.ReasonConnectFailed)
	if want := netip.AddrPortFrom(publicAddr, 443).String(); dialed != want {
		t.Errorf("dialed %q, want %q", dialed, want)
	}
}

func TestParseTarget(t *testing.T) {
	for _, tc := range []struct{ host, port string }{
		{"", ""},
		{"93.184.215.14", ""},
		{"::1", ""},
		{"[::1]", ""},
		{"127.1", ""},
		{"localhost", ""},
		{"www.example.com:443", ""},
		{"-bad.example.com", ""},
		{"www.example.com", "22"},
		{"www.example.com", "80"},
		{"www.example.com", "x"},
	} {
		if _, err := ParseTLSTarget(tc.host, tc.port); err == nil {
			t.Errorf("TLS target %q port %q accepted", tc.host, tc.port)
		} else {
			wantReason(t, err, api.CodeInvalidRequest, "")
		}
	}
	for _, tc := range []struct {
		host, port string
		want       Target
	}{
		{"WWW.Example.com.", "", Target{"www.example.com", 443}},
		{"www.example.com", "8443", Target{"www.example.com", 8443}},
	} {
		if got, err := ParseTLSTarget(tc.host, tc.port); err != nil || got != tc.want {
			t.Errorf("TLS target %q port %q: %+v, %v", tc.host, tc.port, got, err)
		}
	}
	if got, err := ParseSSHTarget("git.example.com", ""); err != nil || got.Port != 22 {
		t.Errorf("SSH default port: %+v, %v", got, err)
	}
	if got, err := ParseSSHTarget("git.example.com", "2222"); err != nil || got.Port != 2222 {
		t.Errorf("SSH custom port: %+v, %v", got, err)
	}
	for _, port := range []string{"0", "65536", "-1"} {
		if _, err := ParseSSHTarget("git.example.com", port); err == nil {
			t.Errorf("SSH port %s accepted", port)
		}
	}
}
