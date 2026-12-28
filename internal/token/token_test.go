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
	_, hash := New()
	request := Request{Hash: hash}
	code := request.Code()
	if !regexp.MustCompile(`^[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}$`).MatchString(code) {
		t.Errorf("code %q", code)
	}
	for _, typed := range []string{code, strings.ToLower(code), " " + strings.ReplaceAll(code, "-", " ") + " "} {
		if !request.MatchesCode(typed) {
			t.Errorf("%q does not match %q", typed, code)
		}
	}
	other := request
	other.Hash[0]++
	for _, typed := range []string{"", "-", code[:8], code + "A", other.Code()} {
		if request.MatchesCode(typed) {
			t.Errorf("%q matches %q", typed, code)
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
