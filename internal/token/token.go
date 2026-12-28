// Package token makes Sonda's bearer tokens and the request that asks a signed-in person to
// approve one. The CLI and the server share it, so it imports nothing of either.
package token

import (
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

// Code is what the terminal shows and the person types in the browser. It proves that they see
// the terminal that asks; it is derived from the hash in the link and is no secret.
func (r Request) Code() string {
	code := make([]byte, 0, 9)
	for i, b := range r.Hash[:8] {
		if i == 4 {
			code = append(code, '-')
		}
		code = append(code, codeAlphabet[int(b)%len(codeAlphabet)])
	}
	return string(code)
}

// MatchesCode ignores case, spaces and dashes in what the person typed.
func (r Request) MatchesCode(typed string) bool {
	clean := func(s string) string {
		return strings.Map(func(c rune) rune {
			if c == '-' || unicode.IsSpace(c) {
				return -1
			}
			return unicode.ToUpper(c)
		}, s)
	}
	return clean(typed) == clean(r.Code())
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

func notPrintable(c rune) bool { return !unicode.IsPrint(c) }
