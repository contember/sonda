package handshake

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/contember/sonda/api"
)

// clientGroups are offered in Go's own preference order; Go ignores the order of the list.
var clientGroups = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}

// TLS runs one TLS handshake with the target and reports what the server presented. The chain
// is read without verification and verified afterwards, so an expired or untrusted chain is
// still reported. Nothing is sent after the handshake.
func (p *Prober) TLS(ctx context.Context, t Target) (api.TLSHandshake, error) {
	ctx, cancel := context.WithTimeout(ctx, p.tlsTimeout)
	defer cancel()
	result := api.TLSHandshake{Host: t.Host, Port: t.Port}
	addr, err := p.vet(ctx, t.Host)
	if err != nil {
		return result, err
	}
	result.Address = addr.String()
	raw, err := p.connect(ctx, addr, t.Port)
	if err != nil {
		return result, err
	}
	// Closing the TCP connection instead of the TLS one sends no close_notify either.
	defer raw.Close()
	conn := tls.Client(raw, &tls.Config{
		ServerName:         t.Host,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
		MaxVersion:         tls.VersionTLS13,
		CurvePreferences:   clientGroups,
		NextProtos:         []string{"http/1.1"},
	})
	if err := conn.HandshakeContext(ctx); err != nil {
		if isTimeout(ctx, err) {
			return result, timedOut("TLS handshake with %s port %d timed out", addr, t.Port)
		}
		return result, failed(api.ReasonHandshakeFailed, "TLS handshake with %s port %d failed: %s", addr, t.Port, clean(err.Error()))
	}
	state := conn.ConnectionState()
	result.Protocol = protocolName(state.Version)
	result.Group = groupName(state.CurveID)
	result.CipherSuite = tls.CipherSuiteName(state.CipherSuite)

	served := state.PeerCertificates[:min(len(state.PeerCertificates), maxChain)]
	result.Chain = make([]api.ChainCertificate, 0, len(served))
	for i, cert := range served {
		c := describeCertificate(cert)
		if i == 0 {
			for _, name := range cert.DNSNames[:min(len(cert.DNSNames), maxNames)] {
				c.Names = append(c.Names, clean(name))
			}
		}
		result.Chain = append(result.Chain, c)
	}
	if err := p.verify(t.Host, served); err != nil {
		result.VerifyError = ptr(clean(err.Error()))
	} else {
		result.Verified = true
	}
	return result, nil
}

func (p *Prober) verify(host string, chain []*x509.Certificate) error {
	intermediates := x509.NewCertPool()
	for _, cert := range chain[1:] {
		intermediates.AddCert(cert)
	}
	_, err := chain[0].Verify(x509.VerifyOptions{
		DNSName:       host,
		Roots:         p.roots,
		Intermediates: intermediates,
		CurrentTime:   p.now(),
	})
	return err
}

func describeCertificate(cert *x509.Certificate) api.ChainCertificate {
	sum := sha256.Sum256(cert.Raw)
	c := api.ChainCertificate{
		Subject:            clean(cert.Subject.String()),
		Issuer:             clean(cert.Issuer.String()),
		SignatureAlgorithm: cert.SignatureAlgorithm.String(),
		NotBefore:          cert.NotBefore.UTC().Truncate(time.Second),
		NotAfter:           cert.NotAfter.UTC().Truncate(time.Second),
		SHA256:             hex.EncodeToString(sum[:]),
		Names:              []string{},
	}
	c.KeyAlgorithm, c.KeyBits, c.Curve = keyInfo(cert.PublicKey)
	if c.KeyAlgorithm == "other" && isEd448(cert) {
		c.KeyAlgorithm = "Ed448"
	}
	return c
}

var oidEd448 = asn1.ObjectIdentifier{1, 3, 101, 113}

// isEd448 reads the key algorithm itself: Go does not parse Ed448 keys.
func isEd448(cert *x509.Certificate) bool {
	var spki struct {
		Algorithm struct {
			Algorithm asn1.ObjectIdentifier
		}
		PublicKey asn1.BitString
	}
	_, err := asn1.Unmarshal(cert.RawSubjectPublicKeyInfo, &spki)
	return err == nil && spki.Algorithm.Algorithm.Equal(oidEd448)
}

func protocolName(version uint16) string {
	switch version {
	case tls.VersionTLS12:
		return "TLSv1.2"
	case tls.VersionTLS13:
		return "TLSv1.3"
	}
	return fmt.Sprintf("0x%04x", version)
}

// groupName is the IANA TLS Supported Groups name of the key exchange, nil for none.
func groupName(id tls.CurveID) *string {
	var name string
	switch id {
	case 0:
		return nil
	case tls.X25519MLKEM768:
		name = "X25519MLKEM768"
	case tls.SecP256r1MLKEM768:
		name = "SecP256r1MLKEM768"
	case tls.SecP384r1MLKEM1024:
		name = "SecP384r1MLKEM1024"
	case tls.X25519:
		name = "X25519"
	case tls.CurveP256:
		name = "secp256r1"
	case tls.CurveP384:
		name = "secp384r1"
	case tls.CurveP521:
		name = "secp521r1"
	default:
		name = fmt.Sprintf("0x%04x", uint16(id))
	}
	return &name
}
