package token

import (
	"crypto/sha256"
	"regexp"
	"strings"
	"testing"
)

func TestRequestSurvivesALink(t *testing.T) {
	secret, hash := New()
	if hash != sha256.Sum256([]byte(secret)) {
		t.Fatal("the hash is not the token's")
	}
	want := Request{Hash: hash, Name: "alice & bob's laptop"}
	if strings.Contains(want.Values().Encode(), secret) {
		t.Error("the link carries the token")
	}
	got, err := ParseRequest(want.Values().Get("hash"), want.Values().Get("name"))
	if err != nil || got != want {
		t.Errorf("got %+v, %v", got, err)
	}
}

func TestParseRequestRefuses(t *testing.T) {
	_, hash := New()
	good := Request{Hash: hash}.EncodedHash()
	for name, request := range map[string][2]string{
		"no hash":            {"", "laptop"},
		"short hash":         {good[:20], "laptop"},
		"long hash":          {good + good, "laptop"},
		"no name":            {good, ""},
		"long name":          {good, strings.Repeat("a", 65)},
		"line break":         {good, "lap\ntop"},
		"direction override": {good, "lap\u202etop"},
		"padded name":        {good, " laptop"},
		"broken UTF-8":       {good, "lap\xfftop"},
	} {
		if got, err := ParseRequest(request[0], request[1]); err == nil {
			t.Errorf("%s: accepted %+v", name, got)
		}
	}
}

func TestCode(t *testing.T) {
	const origin = "https://sonda.example.com"
	_, hash := New()
	request := Request{Hash: hash}
	codeOf := func(r Request, origin string) string {
		t.Helper()
		code, err := r.Code(origin)
		if err != nil {
			t.Fatal(err)
		}
		return code
	}
	code := codeOf(request, origin)
	if !regexp.MustCompile(`^[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}$`).MatchString(code) {
		t.Errorf("code %q", code)
	}
	for _, typed := range []string{code, strings.ToLower(code), " " + strings.ReplaceAll(code, "-", " ") + " "} {
		if ok, err := request.MatchesCode(origin, typed); !ok || err != nil {
			t.Errorf("%q does not match %q: %v", typed, code, err)
		}
	}
	other := request
	other.Hash[0]++
	for _, typed := range []string{"", "-", code[:9], code[:13], code + "A", codeOf(other, origin), codeOf(request, "https://sonda.evil.example")} {
		if ok, _ := request.MatchesCode(origin, typed); ok {
			t.Errorf("%q matches %q", typed, code)
		}
	}
}

func TestOrigin(t *testing.T) {
	for address, want := range map[string]string{
		"https://Sonda.Example.com/":      "https://sonda.example.com",
		"https://sonda.example.com:443/x": "https://sonda.example.com",
		"http://localhost:80":             "http://localhost",
		"http://localhost:8080/?a=b":      "http://localhost:8080",
		"http://sonda.example.com:443":    "http://sonda.example.com:443",
		"http://[::1]:8080":               "http://[::1]:8080",
		"http://[::1]":                    "http://[::1]",
		"https://me@sonda.example.com":    "https://sonda.example.com",
	} {
		if got, err := Origin(address); err != nil || got != want {
			t.Errorf("Origin(%q) = %q, %v, want %q", address, got, err, want)
		}
	}
	for _, address := range []string{"", "sonda.example.com", "file:///etc/passwd", "https://", "https://:443", "https://sonda.İnternal.example"} {
		if got, err := Origin(address); err == nil {
			t.Errorf("Origin(%q) = %q", address, got)
		}
	}
}

func TestCleanName(t *testing.T) {
	for text, want := range map[string]string{
		"laptop":                       "laptop",
		" lap\ntop\u202e ":             "laptop",
		"":                             "computer",
		"\x00":                         "computer",
		strings.Repeat("a", 63) + " b": strings.Repeat("a", 63),
	} {
		got := CleanName(text, "computer")
		if got != want {
			t.Errorf("CleanName(%q) = %q, want %q", text, got, want)
		}
		if err := ValidateName(got); err != nil {
			t.Errorf("CleanName(%q): %v", text, err)
		}
	}
}
