package handshake

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/contember/sonda/api"
)

const (
	clientVersion = "SSH-2.0-sonda"
	// maxKexInit bounds the first packet; OpenSSH's KEXINIT is about 1.5 KB.
	maxKexInit         = 35000
	msgKexInit         = 20
	maxPreVersionLines = 20
	// maxHostKeys keeps a request at five connections, the KEXINIT read included.
	maxHostKeys = 4
)

// hostKeyTypes are read in this order, one connection each, the first maxHostKeys the server
// offers. RSA is read once, with the strongest RSA algorithm the server offers.
var hostKeyTypes = [][]string{
	{ssh.KeyAlgoED25519},
	{ssh.KeyAlgoECDSA256},
	{ssh.KeyAlgoECDSA384},
	{ssh.KeyAlgoECDSA521},
	{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA},
	{ssh.InsecureKeyAlgoDSA},
}

var errHostKeyRead = errors.New("host key read")

// SSH reads the server's banner and its first, unencrypted KEXINIT, then the host key of each
// type the server offers, aborting each handshake in the host key callback. It never sends a
// user name, password or key.
func (p *Prober) SSH(ctx context.Context, t Target) (api.SSHHandshake, error) {
	ctx, cancel := context.WithTimeout(ctx, p.sshTimeout)
	defer cancel()
	result := api.SSHHandshake{Host: t.Host, Port: t.Port}
	addr, err := p.vet(ctx, t.Host)
	if err != nil {
		return result, err
	}
	result.Address = addr.String()
	banner, kex, hostKeyAlgorithms, err := p.readKexInit(ctx, addr, t.Port)
	if err != nil {
		return result, err
	}
	result.Banner, result.Kex, result.HostKeyAlgorithms = banner, kex, hostKeyAlgorithms

	var lastErr error
	for _, algorithm := range chooseHostKeyAlgorithms(hostKeyAlgorithms) {
		key, err := p.readHostKey(ctx, addr, t.Port, algorithm)
		if err != nil {
			lastErr = err
			if ctx.Err() != nil {
				break
			}
			continue
		}
		result.HostKeys = append(result.HostKeys, describeHostKey(algorithm, key))
	}
	if len(result.HostKeys) == 0 {
		if lastErr != nil {
			return result, lastErr
		}
		return result, failed(api.ReasonHandshakeFailed, "%s port %d offers no host key type Sonda reads", addr, t.Port)
	}
	return result, nil
}

// chooseHostKeyAlgorithms picks one algorithm per host key type the server offers.
func chooseHostKeyAlgorithms(offered []string) []string {
	var chosen []string
	for _, candidates := range hostKeyTypes {
		for _, algorithm := range candidates {
			if slices.Contains(offered, algorithm) {
				chosen = append(chosen, algorithm)
				break
			}
		}
	}
	return chosen[:min(len(chosen), maxHostKeys)]
}

// readKexInit reads the server's version line and its first KEXINIT, then closes the
// connection without sending a KEXINIT of its own.
func (p *Prober) readKexInit(ctx context.Context, addr netip.Addr, port int) (banner string, kex, hostKeyAlgorithms []string, err error) {
	ctx, cancel := context.WithTimeout(ctx, p.sshConnTimeout)
	defer cancel()
	conn, err := p.connect(ctx, addr, port)
	if err != nil {
		return "", nil, nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	timeout := func() error {
		return timedOut("SSH handshake with %s port %d timed out", addr, port)
	}
	fail := func(format string, args ...any) error {
		if isTimeout(ctx, nil) {
			return timeout()
		}
		return failed(api.ReasonHandshakeFailed, "SSH handshake with %s port %d failed: "+format, append([]any{addr, port}, args...)...)
	}
	// A server may wait for the client's version before it sends its KEXINIT.
	if _, err := conn.Write([]byte(clientVersion + "\r\n")); err != nil {
		return "", nil, nil, classifyIO(ctx, err, fail, timeout)
	}
	r := bufio.NewReader(conn)
	banner, err = readVersion(r)
	if err != nil {
		return "", nil, nil, classifyIO(ctx, err, fail, timeout)
	}
	payload, err := readPacket(r)
	if err != nil {
		return "", nil, nil, classifyIO(ctx, err, fail, timeout)
	}
	kex, hostKeyAlgorithms, err = parseKexInit(payload)
	if err != nil {
		return "", nil, nil, fail("%s", err)
	}
	return banner, kex, hostKeyAlgorithms, nil
}

func classifyIO(ctx context.Context, err error, fail func(string, ...any) error, timeout func() error) error {
	if isTimeout(ctx, err) {
		return timeout()
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return fail("connection closed")
	}
	var protocolErr *protocolError
	if errors.As(err, &protocolErr) {
		return fail("%s", protocolErr.message)
	}
	return fail("connection error")
}

type protocolError struct {
	message string
}

func (e *protocolError) Error() string { return e.message }

// readVersion returns the server's version line. RFC 4253 allows other lines before it.
func readVersion(r *bufio.Reader) (string, error) {
	for range maxPreVersionLines {
		line, err := readLine(r)
		if err != nil {
			return "", err
		}
		if strings.HasPrefix(line, "SSH-") {
			if !strings.HasPrefix(line, "SSH-2.0-") && !strings.HasPrefix(line, "SSH-1.99-") {
				return "", &protocolError{"server does not speak SSH 2"}
			}
			return clean(line), nil
		}
	}
	return "", &protocolError{"no SSH version line"}
}

// readLine reads one line of at most 255 bytes, its CR LF included.
func readLine(r *bufio.Reader) (string, error) {
	var line []byte
	for len(line) < maxString {
		c, err := r.ReadByte()
		if err != nil {
			return "", err
		}
		if c == '\n' {
			return strings.TrimSuffix(string(line), "\r"), nil
		}
		line = append(line, c)
	}
	return "", &protocolError{"version line longer than 255 bytes"}
}

// readPacket reads one unencrypted binary packet and returns its payload.
func readPacket(r *bufio.Reader) ([]byte, error) {
	var length [4]byte
	if _, err := io.ReadFull(r, length[:]); err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint32(length[:])
	if size > maxKexInit {
		return nil, &protocolError{"first packet larger than 35000 bytes"}
	}
	body := make([]byte, size)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	if len(body) < 2 || int(body[0]) >= len(body)-1 {
		return nil, &protocolError{"malformed packet"}
	}
	return body[1 : len(body)-int(body[0])], nil
}

// parseKexInit returns the kex and server_host_key_algorithms name-lists of a KEXINIT payload.
func parseKexInit(payload []byte) (kex, hostKeyAlgorithms []string, err error) {
	if len(payload) < 17 || payload[0] != msgKexInit {
		return nil, nil, errors.New("first packet is not KEXINIT")
	}
	rest := payload[17:]
	kex, rest, ok := nameList(rest)
	if !ok {
		return nil, nil, errors.New("malformed KEXINIT")
	}
	hostKeyAlgorithms, _, ok = nameList(rest)
	if !ok {
		return nil, nil, errors.New("malformed KEXINIT")
	}
	return kex, hostKeyAlgorithms, nil
}

func nameList(data []byte) (names []string, rest []byte, ok bool) {
	if len(data) < 4 {
		return nil, nil, false
	}
	size := binary.BigEndian.Uint32(data)
	data = data[4:]
	if uint64(size) > uint64(len(data)) {
		return nil, nil, false
	}
	names = []string{}
	for name := range strings.SplitSeq(string(data[:size]), ",") {
		if name = clean(name); name != "" && len(names) < maxListEntries {
			names = append(names, name)
		}
	}
	return names, data[size:], true
}

// readHostKey runs one handshake offering only the algorithm and aborts it in the host key
// callback, before any authentication.
func (p *Prober) readHostKey(ctx context.Context, addr netip.Addr, port int, algorithm string) (ssh.PublicKey, error) {
	ctx, cancel := context.WithTimeout(ctx, p.sshConnTimeout)
	defer cancel()
	conn, err := p.connect(ctx, addr, port)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	// x/crypto/ssh takes no context; closing the connection ends the handshake.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	// Old key exchanges and ciphers are offered too: the key is read, nothing is protected.
	supported, insecure := ssh.SupportedAlgorithms(), ssh.InsecureAlgorithms()
	var key ssh.PublicKey
	config := &ssh.ClientConfig{
		Config: ssh.Config{
			KeyExchanges: append(supported.KeyExchanges, insecure.KeyExchanges...),
			Ciphers:      append(supported.Ciphers, insecure.Ciphers...),
			MACs:         append(supported.MACs, insecure.MACs...),
		},
		HostKeyAlgorithms: []string{algorithm},
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
			key = k
			return errHostKeyRead
		},
		ClientVersion: clientVersion,
	}
	_, _, _, err = ssh.NewClientConn(conn, netip.AddrPortFrom(addr, uint16(port)).String(), config)
	if key != nil {
		return key, nil
	}
	if isTimeout(ctx, err) {
		return nil, timedOut("SSH handshake with %s port %d timed out", addr, port)
	}
	return nil, failed(api.ReasonHandshakeFailed, "SSH handshake with %s port %d for %s failed: %s", addr, port, algorithm, clean(err.Error()))
}

func describeHostKey(algorithm string, key ssh.PublicKey) api.HostKey {
	k := api.HostKey{Algorithm: algorithm, KeyAlgorithm: "other", SHA256: ssh.FingerprintSHA256(key)}
	if crypto, ok := key.(ssh.CryptoPublicKey); ok {
		k.KeyAlgorithm, k.KeyBits, _ = keyInfo(crypto.CryptoPublicKey())
	}
	return k
}
