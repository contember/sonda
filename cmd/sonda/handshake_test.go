package main

import (
	"bytes"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/contember/sonda/api"
)

const tlsHandshakeJSON = `{"data":{"host":"www.example.com","port":443,"address":"93.184.215.14","protocol":"TLSv1.3",
"group":"X25519MLKEM768","cipherSuite":"TLS_AES_128_GCM_SHA256","verified":false,"verifyError":"x509: certificate has expired",
"chain":[{"subject":"CN=www.example.com","issuer":"CN=Example CA,O=Example,C=US","keyAlgorithm":"EC","keyBits":256,"curve":"P-256",
"signatureAlgorithm":"ECDSA-SHA256","notBefore":"2026-09-01T00:00:00Z","notAfter":"2027-03-01T23:59:59Z","sha256":"ab","names":["www.example.com","example.com"]},
{"subject":"CN=Example CA,O=Example,C=US","issuer":"CN=Example Root","keyAlgorithm":"RSA","keyBits":2048,"curve":null,
"signatureAlgorithm":"SHA1-RSA","notBefore":"2020-01-01T00:00:00Z","notAfter":"2030-01-01T00:00:00Z","sha256":"cd","names":[]}]},
"meta":{"untrusted":["data.chain[].subject"]}}`

const sshHandshakeJSON = `{"data":{"host":"git.example.com","port":2222,"address":"93.184.215.14","banner":"SSH-2.0-OpenSSH_9.6",
"kex":["mlkem768x25519-sha256","curve25519-sha256"],"hostKeyAlgorithms":["ssh-ed25519","rsa-sha2-512"],
"hostKeys":[{"algorithm":"ssh-ed25519","keyAlgorithm":"Ed25519","keyBits":null,"sha256":"SHA256:abc"},
{"algorithm":"rsa-sha2-512","keyAlgorithm":"RSA","keyBits":3072,"sha256":"SHA256:def"}]},"meta":{"untrusted":["data.banner"]}}`

func TestRenderTLSHandshake(t *testing.T) {
	want := []string{
		"# www.example.com:443 (93.184.215.14)  TLSv1.3  X25519MLKEM768  TLS_AES_128_GCM_SHA256",
		"not verified: x509: certificate has expired",
		"#  SUBJECT                       ISSUER                        KEY       SIGNATURE     NOT AFTER",
		"0  CN=www.example.com            CN=Example CA,O=Example,C=US  EC P-256  ECDSA-SHA256  2027-03-01T23:59:59Z",
		"1  CN=Example CA,O=Example,C=US  CN=Example Root               RSA 2048  SHA1-RSA      2030-01-01T00:00:00Z",
		"names: www.example.com, example.com",
	}
	got := renderBoth(t, tlsHandshakeJSON, renderTLSHandshake)
	if !slices.Equal(got, want) {
		t.Errorf("output:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestRenderSSHHandshake(t *testing.T) {
	want := []string{
		"# git.example.com:2222 (93.184.215.14)  SSH-2.0-OpenSSH_9.6",
		"kex: mlkem768x25519-sha256,curve25519-sha256",
		"host key algorithms: ssh-ed25519,rsa-sha2-512",
		"ALGORITHM     KEY       FINGERPRINT",
		"ssh-ed25519   Ed25519   SHA256:abc",
		"rsa-sha2-512  RSA 3072  SHA256:def",
	}
	got := renderBoth(t, sshHandshakeJSON, renderSSHHandshake)
	if !slices.Equal(got, want) {
		t.Errorf("output:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// renderBoth checks that JSON output is the response unchanged and returns the text output.
func renderBoth[T any](t *testing.T, body string, render func(io.Writer, api.Response[T])) []string {
	t.Helper()
	var out bytes.Buffer
	if err := output(&app{format: "json"}, &out, []byte(body), render); err != nil || out.String() != body {
		t.Errorf("JSON output changed the response: %v", err)
	}
	out.Reset()
	if err := output(&app{format: "text"}, &out, []byte(body), render); err != nil {
		t.Fatal(err)
	}
	return trimLines(out.String())
}
