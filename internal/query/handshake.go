package query

import (
	"context"
	"fmt"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/audit"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/handshake"
)

// The server chooses these strings: names in certificates, the SSH banner and its name-lists.
var (
	tlsHandshakeUntrusted = []string{"data.chain[].subject", "data.chain[].issuer", "data.chain[].names", "data.verifyError"}
	sshHandshakeUntrusted = []string{"data.banner", "data.kex", "data.hostKeyAlgorithms"}
	jwksUntrusted         = []string{"data.keys[].kid", "data.keys[].kty", "data.keys[].alg", "data.keys[].use", "data.keys[].crv"}
)

// HandshakeTLS reports what a public TLS server presents in a handshake.
func (s *Service) HandshakeTLS(ctx context.Context, identity *authz.Identity, host, port string) (api.Response[api.TLSHandshake], error) {
	if err := s.authz.Handshake(identity); err != nil {
		return api.Response[api.TLSHandshake]{}, err
	}
	target, err := handshake.ParseTLSTarget(host, port)
	if err != nil {
		recordRefusedTarget(ctx, "tls", host, port)
		return api.Response[api.TLSHandshake]{}, err
	}
	result, err := s.connectors.Handshake.TLS(ctx, target)
	recordHandshake(ctx, "tls", target, result.Address, err)
	if err != nil {
		return api.Response[api.TLSHandshake]{}, err
	}
	return api.Response[api.TLSHandshake]{Data: result, Meta: api.Meta{Untrusted: tlsHandshakeUntrusted}}, nil
}

// HandshakeSSH reports the host keys and offered key exchange of a public SSH server.
func (s *Service) HandshakeSSH(ctx context.Context, identity *authz.Identity, host, port string) (api.Response[api.SSHHandshake], error) {
	if err := s.authz.Handshake(identity); err != nil {
		return api.Response[api.SSHHandshake]{}, err
	}
	target, err := handshake.ParseSSHTarget(host, port)
	if err != nil {
		recordRefusedTarget(ctx, "ssh", host, port)
		return api.Response[api.SSHHandshake]{}, err
	}
	result, err := s.connectors.Handshake.SSH(ctx, target)
	recordHandshake(ctx, "ssh", target, result.Address, err)
	if err != nil {
		return api.Response[api.SSHHandshake]{}, err
	}
	return api.Response[api.SSHHandshake]{Data: result, Meta: api.Meta{Untrusted: sshHandshakeUntrusted}}, nil
}

// JWKS reads a public JSON Web Key Set and describes its keys without their key material.
func (s *Service) JWKS(ctx context.Context, identity *authz.Identity, rawURL string) (api.Response[api.JWKS], error) {
	if err := s.authz.Handshake(identity); err != nil {
		return api.Response[api.JWKS]{}, err
	}
	target, err := handshake.ParseJWKSURL(rawURL)
	if err != nil {
		if record := audit.FromContext(ctx); record != nil {
			record.AddQuery("", "", fmt.Sprintf("jwks url=%.255q", rawURL))
		}
		return api.Response[api.JWKS]{}, err
	}
	result, err := s.connectors.Handshake.JWKS(ctx, target)
	recordFetch(ctx, fmt.Sprintf("jwks %.255q", target.URL), result.Address, err)
	if err != nil {
		return api.Response[api.JWKS]{}, err
	}
	return api.Response[api.JWKS]{Data: result, Meta: api.Meta{Untrusted: jwksUntrusted}}, nil
}

// recordRefusedTarget audits a host or port that was refused before any lookup, e.g. an IP
// address, quoted and cut to a bounded length.
func recordRefusedTarget(ctx context.Context, protocol, host, port string) {
	if record := audit.FromContext(ctx); record != nil {
		record.AddQuery("", "", fmt.Sprintf("%s host=%.255q port=%.16q", protocol, host, port))
	}
}

func recordHandshake(ctx context.Context, protocol string, target handshake.Target, address string, err error) {
	recordFetch(ctx, fmt.Sprintf("%s %s:%d", protocol, target.Host, target.Port), address, err)
}

// recordFetch audits the target, the address connected to and the failure reason. The request
// belongs to no service.
func recordFetch(ctx context.Context, line, address string, err error) {
	record := audit.FromContext(ctx)
	if record == nil {
		return
	}
	if address != "" {
		line += " address=" + address
	}
	if e, ok := apierr.As(err); ok && e.Reason != "" {
		line += " reason=" + string(e.Reason)
	}
	record.AddQuery("", "", line)
}
