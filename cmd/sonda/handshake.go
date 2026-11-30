package main

import (
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/contember/sonda/api"
)

func (a *app) handshakeCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "handshake",
		Short: "Read what a public TLS or SSH server presents in its handshake",
		Long: "Read what a public TLS or SSH server presents in its handshake: the certificate chain and\n" +
			"key exchange, or the host keys and offered key exchange. Sonda connects only to public\n" +
			"addresses and never authenticates. Needs the handshake grant.",
	}
	cmd.AddCommand(
		handshakeProtocolCmd(a, "tls", "Show the certificate chain, protocol and key exchange group of a TLS server", "443 (or 8443)", renderTLSHandshake),
		handshakeProtocolCmd(a, "ssh", "Show the host keys, banner and offered key exchange of an SSH server", "22", renderSSHHandshake),
	)
	return cmd
}

func handshakeProtocolCmd[T any](a *app, protocol, short, defaultPort string, render func(io.Writer, api.Response[T])) *cobra.Command {
	var port int
	cmd := &cobra.Command{
		Use:   protocol + " <host>",
		Short: short,
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			params := url.Values{"host": {args[0]}}
			if port != 0 {
				params.Set("port", strconv.Itoa(port))
			}
			return fetch(a, cmd, "/v1/handshake/"+protocol, params, render)
		},
	}
	cmd.Flags().IntVarP(&port, "port", "p", 0, "port (default "+defaultPort+")")
	return cmd
}

func renderTLSHandshake(w io.Writer, resp api.Response[api.TLSHandshake]) {
	d := resp.Data
	group := "-"
	if d.Group != nil {
		group = *d.Group
	}
	fmt.Fprintf(w, "# %s:%d (%s)  %s  %s  %s\n", d.Host, d.Port, d.Address, d.Protocol, group, d.CipherSuite)
	if d.Verified {
		fmt.Fprintln(w, "verified")
	} else if d.VerifyError != nil {
		fmt.Fprintln(w, "not verified: "+*d.VerifyError)
	}
	t := table(w)
	fmt.Fprintln(t, "#\tSUBJECT\tISSUER\tKEY\tSIGNATURE\tNOT AFTER")
	for i, c := range d.Chain {
		fmt.Fprintf(t, "%d\t%s\t%s\t%s\t%s\t%s\n", i, valueOrDash(c.Subject), valueOrDash(c.Issuer), keyText(c.KeyAlgorithm, c.KeyBits, c.Curve), c.SignatureAlgorithm, c.NotAfter.Format(time.RFC3339))
	}
	t.Flush()
	if len(d.Chain) > 0 && len(d.Chain[0].Names) > 0 {
		fmt.Fprintln(w, "names: "+strings.Join(d.Chain[0].Names, ", "))
	}
}

func renderSSHHandshake(w io.Writer, resp api.Response[api.SSHHandshake]) {
	d := resp.Data
	fmt.Fprintf(w, "# %s:%d (%s)  %s\n", d.Host, d.Port, d.Address, d.Banner)
	fmt.Fprintln(w, "kex: "+listOrDash(d.Kex))
	fmt.Fprintln(w, "host key algorithms: "+listOrDash(d.HostKeyAlgorithms))
	t := table(w)
	fmt.Fprintln(t, "ALGORITHM\tKEY\tFINGERPRINT")
	for _, k := range d.HostKeys {
		fmt.Fprintf(t, "%s\t%s\t%s\n", k.Algorithm, keyText(k.KeyAlgorithm, k.KeyBits, nil), k.SHA256)
	}
	t.Flush()
}

// keyText shows a key as e.g. "RSA 2048", "EC P-256" or "Ed25519".
func keyText(algorithm string, bits *int, curve *string) string {
	switch {
	case curve != nil:
		return algorithm + " " + *curve
	case bits != nil:
		return algorithm + " " + strconv.Itoa(*bits)
	}
	return algorithm
}
