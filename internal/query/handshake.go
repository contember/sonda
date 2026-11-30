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

// recordRefusedTarget audits a host or port that was refused before any lookup, e.g. an IP
// address, quoted and cut to a bounded length.
func recordRefusedTarget(ctx context.Context, protocol, host, port string) {
	if record := audit.FromContext(ctx); record != nil {
		record.AddQuery("", "", fmt.Sprintf("%s host=%.255q port=%.16q", protocol, host, port))
	}
}

// recordHandshake audits the host, port, the address connected to and the failure reason. The
// request belongs to no service.
func recordHandshake(ctx context.Context, protocol string, target handshake.Target, address string, err error) {
	record := audit.FromContext(ctx)
	if record == nil {
		return
	}
	line := fmt.Sprintf("%s %s:%d", protocol, target.Host, target.Port)
	if address != "" {
		line += " address=" + address
	}
	if e, ok := apierr.As(err); ok && e.Reason != "" {
		line += " reason=" + string(e.Reason)
	}
	record.AddQuery("", "", line)
}
