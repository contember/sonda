// Package token makes Sonda's bearer tokens and the request that asks a signed-in person to
// approve one. The CLI and the server share it, so it imports nothing of either.
package token

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"
)

const maxNameLength = 64

// codeAlphabet leaves out I, O, 0 and 1, which are easy to misread.
const codeAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

// Hash is the SHA-256 of a token, the only form Sonda stores.
type Hash = [sha256.Size]byte

// New returns a random bearer token and its hash.
func New() (token string, hash Hash) {
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	token = "sonda_" + base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secret)
	return token, sha256.Sum256([]byte(token))
}

// Request asks a person to approve a token that the CLI made and keeps to itself. It travels in
// a link, so it carries only the hash, and the name the person will know the token by.
type Request struct {
	Hash Hash
	Name string
}

// Values are the request as query or form parameters.
func (r Request) Values() url.Values {
	return url.Values{"hash": {r.EncodedHash()}, "name": {r.Name}}
}

func (r Request) EncodedHash() string {
	return base64.RawURLEncoding.EncodeToString(r.Hash[:])
}

// ParseRequest reads what Values wrote.
func ParseRequest(encodedHash, name string) (Request, error) {
	hash, err := ParseHash(encodedHash)
	if err != nil {
		return Request{}, err
	}
	if err := ValidateName(name); err != nil {
		return Request{}, err
	}
	return Request{Hash: hash, Name: name}, nil
}

func ParseHash(encoded string) (Hash, error) {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil || len(raw) != sha256.Size {
		return Hash{}, errors.New("invalid token hash")
	}
	return Hash(raw), nil
}

// A server that a person signs in to by mistake learns the code the terminal shows. It must not
// have another token with the same code at the real server, not even from a table made in advance:
// 60 bits, each guess slowed down.
const (
	codeLength     = 12
	codeIterations = 200_000
)

// Code is what the terminal shows and the person types in the browser. It proves that they see
// the terminal that asks, and that the terminal talks to the server at origin: a code made for
// another server does not match, so that server cannot have its request approved at this one.
func (r Request) Code(origin string) (string, error) {
	key, err := pbkdf2.Key(sha256.New, string(r.Hash[:]), []byte("sonda sign-in code "+origin), codeIterations, codeLength)
	if err != nil {
		return "", err
	}
	code := make([]byte, 0, codeLength+2)
	for i, b := range key {
		if i > 0 && i%4 == 0 {
			code = append(code, '-')
		}
		code = append(code, codeAlphabet[int(b)%len(codeAlphabet)])
	}
	return string(code), nil
}

// MatchesCode ignores case, spaces and dashes in what the person typed.
func (r Request) MatchesCode(origin, typed string) (bool, error) {
	code, err := r.Code(origin)
	return err == nil && cleanCode(typed) == cleanCode(code), err
}

func cleanCode(s string) string {
	return strings.Map(func(c rune) rune {
		if c == '-' || unicode.IsSpace(c) {
			return -1
		}
		return unicode.ToUpper(c)
	}, s)
}

// Origin is the scheme, host and port of an http or https address, in one form for the CLI and
// the server. It refuses letters outside ASCII: lowering İ gives i, but it is another host.
func Origin(address string) (string, error) {
	u, err := url.Parse(address)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" {
		return "", fmt.Errorf("%q is not an http or https address", address)
	}
	if strings.ContainsFunc(u.Host, notASCII) {
		return "", fmt.Errorf("the host of %q has letters outside ASCII; use its xn-- form", address)
	}
	host := strings.ToLower(u.Host)
	if port := u.Port(); port == "" || (u.Scheme == "https" && port == "443") || (u.Scheme == "http" && port == "80") {
		host = strings.TrimSuffix(strings.TrimSuffix(host, port), ":")
	}
	return u.Scheme + "://" + host, nil
}

// ValidateName accepts printable text only: the name comes from a link and is shown in the
// browser and the audit log.
func ValidateName(name string) error {
	if name == "" || strings.TrimSpace(name) != name || utf8.RuneCountInString(name) > maxNameLength || strings.ContainsFunc(name, notPrintable) || !utf8.ValidString(name) {
		return fmt.Errorf("a token's name must be 1-%d printable characters without spaces around them", maxNameLength)
	}
	return nil
}

// CleanName makes a valid name of any text, or returns fallback when nothing is left of it.
func CleanName(text, fallback string) string {
	text = strings.Map(func(c rune) rune {
		if notPrintable(c) {
			return -1
		}
		return c
	}, strings.ToValidUTF8(text, ""))
	if runes := []rune(text); len(runes) > maxNameLength {
		text = string(runes[:maxNameLength])
	}
	if text = strings.TrimSpace(text); text == "" {
		return fallback
	}
	return text
}

func notASCII(c rune) bool { return c > unicode.MaxASCII }

func notPrintable(c rune) bool { return !unicode.IsPrint(c) }
