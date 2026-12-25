package shape

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestRedact(t *testing.T) {
	r, err := NewRedactor([]string{`cust-[0-9]+`})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct{ in, want string }{
		{`Authorization: Bearer abc.def-123`, `Authorization: Bearer [REDACTED]`},
		{`connecting to postgres://app:s3cret@db:5432/main`, `connecting to postgres://[REDACTED]@db:5432/main`},
		{`key AKIAIOSFODNN7EXAMPLE used`, `key [REDACTED] used`},
		{`password=hunter2 user=bob`, `password=[REDACTED] user=bob`},
		{`{"api_key": "xyz123", "n": 1}`, `{"api_key": "[REDACTED]", "n": 1}`},
		{`jwt eyJhbGciOiJIUzI1.eyJzdWIiOiIxMjM0.SflKxwRJSMeKKF2QT4`, `jwt [REDACTED]`},
		{`customer cust-42 failed`, `customer [REDACTED] failed`},

		// Prefixed and suffixed names.
		{`db_password=hunter2 user=bob`, `db_password=[REDACTED] user=bob`},
		{`POSTGRES_PASSWORD=hunter2`, `POSTGRES_PASSWORD=[REDACTED]`},
		{`PGPASSWORD=hunter2 psql`, `PGPASSWORD=[REDACTED] psql`},
		{`GET /cb?access_token=abc123&state=1`, `GET /cb?access_token=[REDACTED]&state=1`},
		{`{"refreshToken":"abc123","accessToken":"def456"}`, `{"refreshToken":"[REDACTED]","accessToken":"[REDACTED]"}`},
		{`aws_secret_access_key = abc/123+x`, `aws_secret_access_key = [REDACTED]`},
		{`SECRET_KEY_BASE=abc123`, `SECRET_KEY_BASE=[REDACTED]`},
		{`API_KEY_PRODUCTION=abc123`, `API_KEY_PRODUCTION=[REDACTED]`},
		{`password2=abc password_confirmation=abc`, `password2=[REDACTED] password_confirmation=[REDACTED]`},
		{`{"passwordHash":"$2b$10$abc"}`, `{"passwordHash":"[REDACTED]"}`},
		{`latest(db_password)=hunter2 n=1`, `latest(db_password)=[REDACTED] n=1`},
		{`{'db_password': 'hunter2'}`, `{'db_password': '[REDACTED]'}`},
		{`:db_password=>"hunter2"`, `:db_password=>"[REDACTED]"`},
		{`otp_token=482913`, `otp_token=[REDACTED]`},

		// A quoted value is redacted to its closing quote.
		{`{"password":"p&s,s;w}rd","user":"bob"}`, `{"password":"[REDACTED]","user":"bob"}`},
		{`{"password":"ab\"cd ef","user":"bob"}`, `{"password":"[REDACTED]","user":"bob"}`},
		{`password="two words" user=bob`, `password="[REDACTED]" user=bob`},

		{`{"password":"]a, b","n":1}`, `{"password":"[REDACTED]","n":1}`},
		{`{"password":" abc"}`, `{"password":"[REDACTED]"}`},
		{`{"password":"abc\\","n":1}`, `{"password":"[REDACTED]","n":1}`},
		{`{"password":"none"}`, `{"password":"[REDACTED]"}`},
		{`password='\Hunter2' n=1`, `password='[REDACTED]' n=1`},
		{`password="}abc" n=1`, `password="[REDACTED]" n=1`},
		{`password=")]abc" n=1`, `password="[REDACTED]" n=1`},
		{`user="bob" token="::secret" n=1`, `user="bob" token="[REDACTED]" n=1`},
		{`password=" abc" n=1`, `password="[REDACTED]" n=1`},
		{`{'password': 'a"b c', 'n': 1}`, `{'password': '[REDACTED]', 'n': 1}`},
		{`DB_PASSWORD='"abc"' n=1`, `DB_PASSWORD='[REDACTED]' n=1`},
		{`{"msg":"password='a\"b c'"}`, `{"msg":"password='[REDACTED]'"}`},
		{`admin-token=12345678`, `admin-token=[REDACTED]`},
		{`password="cut off`, `password="[REDACTED]`},

		// A JSON line stays valid.
		{`{"otp_token":482913,"n":1}`, `{"otp_token":"[REDACTED]","n":1}`},
		{`{"log":"{\"otp_token\":482913}"}`, `{"log":"{\"otp_token\":\"[REDACTED]\"}"}`},
		{`{"msg":"password='abc","status":"failed"}`, `{"msg":"password='[REDACTED]","status":"failed"}`},
		{`{"msg":"password=\"abc","status":"failed"}`, `{"msg":"password=\"[REDACTED]","status":"failed"}`},

		{`{"log":"{\"password\":\"abc\\","u":"bob"}`, `{"log":"{\"password\":\"[REDACTED]","u":"bob"}`},

		// JSON nested in a string keeps its quotes, so the line stays valid JSON.
		{`{"log":"{\"password\":\"hunter2\",\"user\":\"bob\"}"}`, `{"log":"{\"password\":\"[REDACTED]\",\"user\":\"bob\"}"}`},
		{`{"log":"{\"db_password\": \"p&s w\"}"}`, `{"log":"{\"db_password\": \"[REDACTED]\"}"}`},
		{`{"log":"{\"password\":\"a\\\"b tail\",\"n\":1}"}`, `{"log":"{\"password\":\"[REDACTED]\",\"n\":1}"}`},
		{`"{\\\"access_token\\\":\\\"abc\\\"}"`, `"{\\\"access_token\\\":\\\"[REDACTED]\\\"}"`},
		{`{"msg":"password=hunter2"}`, `{"msg":"password=[REDACTED]"}`},

		// URLs without a user.
		{`redis://:hunter2@cache:6379/0`, `redis://[REDACTED]@cache:6379/0`},
	}
	for _, tt := range tests {
		if got := r.Redact(tt.in); got != tt.want {
			t.Errorf("Redact(%q) = %q, want %q", tt.in, got, tt.want)
		}
		if got := r.Redact(tt.want); got != tt.want {
			t.Errorf("Redact(%q) = %q, want it unchanged", tt.want, got)
		}
	}
}

// TestRedactKeepsJSONValid puts pieces of quoted text into a JSON field.
func TestRedactKeepsJSONValid(t *testing.T) {
	r, err := NewRedactor(nil)
	if err != nil {
		t.Fatal(err)
	}
	pieces := []string{`password=`, `"token":`, `"`, `'`, `\`, `\"`, ` `, `,`, `}`, `:`, `abc`, `12`}
	for i := range 40_000 {
		var text strings.Builder
		for n := i; n > 0; n /= len(pieces) {
			text.WriteString(pieces[n%len(pieces)])
		}
		line, err := json.Marshal(map[string]string{"msg": text.String(), "user": "bob"})
		if err != nil {
			t.Fatal(err)
		}
		if got := r.Redact(string(line)); !json.Valid([]byte(got)) || !strings.HasSuffix(got, `"user":"bob"}`) {
			t.Fatalf("Redact(%q) = %q, want valid JSON with the user", line, got)
		}
	}
}

func TestRedactTimeIsLinear(t *testing.T) {
	r, err := NewRedactor(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, piece := range []string{`token::`, `token:" `, `"token:",`, `token='"`, `token=\`, `"token":[`, `token=true `, `password.`} {
		start := time.Now()
		r.Redact(strings.Repeat(piece, 200_000/len(piece)))
		// Linear is about 0.1 s, quadratic over a minute.
		if took := time.Since(start); took > 5*time.Second {
			t.Errorf("200 kB of %q took %s", piece, took)
		}
	}
}

func TestRedactLeavesLookAlikes(t *testing.T) {
	r, err := NewRedactor(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{
		`plain message`,
		`token_count=5`,
		`tokens=1200 max_tokens=4096 {"input_tokens":12,"output_tokens": 34}`,
		`{"usage":{"promptTokens":12,"total_tokens":46}}`,
		`time_to_first_token=230ms ms_per_token=12.5 {"max_token": 4096}`,
		`token_ttl=3600 token_expires_in=60 token_type=bearer`,
		`tokenizer=cl100k_base`,
		`password_reset=requested password_length=12 passwordless=yes`,
		`secret_name=tls-cert secretName: tls-cert`,
		`api_key_id=42 access_key_id=7`,
		`has_password=true is_token: false {"accessToken":null}`,
		`{"access_token":{"id":5},"refresh_token":[],"password":""}`,
		`{"msg":"Invalid access_token:","user":"bob"}`,
		`{"msg":"Invalid access_token:"}`,
		`["Invalid access_token:", "bob"] msg="no password:" user="bob"`,
		`{"log":"{\"msg\":\"no password:\",\"user\":\"bob\"}"}`,
		`{"db_password":[1,2],"ok":true}`,
		`errors.New("missing token:") at main.go:12 status=500`,
		`msg="invalid api_key:"; upstream=a err="timeout"`,
		`{"cost_per_token":1.5e-05,"reasoning_token":12} max_token=128K time_to_first_token=-1`,
		`{"msg":"redis://:6379","email":"a@b"}`,
		`max_token=4096. (time_to_first_token=230ms), has_password=true.`,
		`App\Security\AccessToken::decode() at JwtToken::parse`,
		`http://cache:6379/0 http://[::1]:8080/a`,
		`mail bob@example.com at 10:30`,
		`if accessToken == "" || db_password := ""`,
	} {
		if got := r.Redact(line); got != line {
			t.Errorf("Redact(%q) = %q, want it unchanged", line, got)
		}
	}
}

func TestRedactValue(t *testing.T) {
	r, err := NewRedactor([]string{`cust-[0-9]+`, `^internal .*`, `^account=.*$`})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct{ key, value, want string }{
		{"db_password", `two "words", more`, "[REDACTED]"},
		{"password_extracted", "hunter2", "[REDACTED]"},
		{"latest(access_token)", "abc", "[REDACTED]"},
		{"password", "=true", "[REDACTED]"},
		{"password", "", ""},
		{"account", "abc", "[REDACTED]"},
		{"input_token", "12", "12"},
		{"input_token", "12ab", "[REDACTED]"},
		{"avg(time_to_first_token)", "230.5", "230.5"},
		{"costPerToken", "0.002", "0.002"},
		{"admin-token", "12345678", "[REDACTED]"},
		{"token_count", "5", "5"},
		{"has_password", "true", "true"},
		{"url", "redis://:hunter2@cache:6379", "redis://[REDACTED]@cache:6379"},
		{"body", `{"password":"hunter2"}`, `{"password":"[REDACTED]"}`},
		{"customer", "cust-42", "[REDACTED]"},
		{"note", "internal only", "[REDACTED]"},
		{"cust-1", "kept", "kept"},
		{"app", "web", "web"},
	}
	for _, tt := range tests {
		if got := r.RedactValue(tt.key, tt.value); got != tt.want {
			t.Errorf("RedactValue(%q, %q) = %q, want %q", tt.key, tt.value, got, tt.want)
		}
	}
}
