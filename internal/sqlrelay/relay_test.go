package sqlrelay

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/contember/sonda/internal/issuer"
	"github.com/contember/sonda/internal/sqlguard"
)

// The Postgres tests run when SONDA_TEST_POSTGRES_URL points to a Postgres whose user may
// create databases and roles, e.g. the one of dev/docker-compose.yml:
//
//	SONDA_TEST_POSTGRES_URL=postgres://sonda:sonda@localhost:15432/sonda go test ./internal/sqlrelay

const function = "relay-test"

type memKeys struct{ keys []issuer.Key }

func (m *memKeys) SigningKeys(context.Context) ([]issuer.Key, error) { return m.keys, nil }
func (m *memKeys) AddSigningKey(_ context.Context, k issuer.Key) error {
	m.keys = append(m.keys, k)
	return nil
}
func (m *memKeys) DeleteSigningKey(context.Context, string) error { return nil }

// newIssuer serves a Sonda issuer's JWKS and returns the issuer and a verifier of it.
func newIssuer(t *testing.T) (*issuer.Issuer, *Verifier) {
	t.Helper()
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	iss, err := issuer.Open(context.Background(), srv.URL, &memKeys{})
	if err != nil {
		t.Fatal(err)
	}
	if err := iss.Mount(mux); err != nil {
		t.Fatal(err)
	}
	return iss, NewVerifier(srv.URL, function, srv.Client())
}

func signed(t *testing.T, iss *issuer.Issuer, req Request, edit func(*Claims)) Request {
	t.Helper()
	claims := NewClaims(iss.URL(), function, "req-1", "agent-a", "db-svc", "production", req, time.Now())
	if edit != nil {
		edit(&claims)
	}
	token, err := iss.Sign(claims)
	if err != nil {
		t.Fatal(err)
	}
	req.Token = token
	return req
}

func TestVerify(t *testing.T) {
	iss, verifier := newIssuer(t)
	other, _ := newIssuer(t)
	req := Request{Database: "app", SQL: "SELECT 1", Limit: 10, MaxBytes: 1000}
	claims, err := verifier.Verify(context.Background(), signed(t, iss, req, nil))
	if err != nil {
		t.Fatalf("valid token: %v", err)
	}
	if claims.Identity != "agent-a" || claims.ID != "req-1" {
		t.Errorf("claims = %+v", claims)
	}
	// Signed for the same request: only the token is changed afterwards.
	stsToken, err := iss.Token("sts.amazonaws.com")
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]struct {
		req  Request
		want string
	}{
		"no token":           {req, "no request token"},
		"another issuer":     {signed(t, other, req, nil), "not in the issuer's key set"},
		"an STS token":       {Request{Database: "app", SQL: "SELECT 1", Limit: 10, MaxBytes: 1000, Token: stsToken}, "audience"},
		"another function":   {signed(t, iss, req, func(c *Claims) { c.Audience = AudiencePrefix + "other" }), "audience"},
		"expired":            {signed(t, iss, req, func(c *Claims) { c.IssuedAt -= 120; c.NotBefore -= 120; c.Expiry -= 120 }), "expired"},
		"long lifetime":      {signed(t, iss, req, func(c *Claims) { c.Expiry += 3600 }), "lifetime"},
		"no identity":        {signed(t, iss, req, func(c *Claims) { c.Identity = "" }), "no ID or identity"},
		"another subject":    {signed(t, iss, req, func(c *Claims) { c.Subject = "agent" }), "subject"},
		"another issuer url": {signed(t, iss, req, func(c *Claims) { c.Issuer = "https://evil.example" }), "issuer"},
	}
	for name, c := range cases {
		if _, err := verifier.Verify(context.Background(), c.req); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", name, err, c.want)
		}
	}
	// A valid token for one request does not run another.
	tampered := signed(t, iss, req, nil)
	for name, edit := range map[string]func(*Request){
		"sql":      func(r *Request) { r.SQL = "SELECT 2" },
		"limit":    func(r *Request) { r.Limit = 500 },
		"maxBytes": func(r *Request) { r.MaxBytes = 2000 },
		"database": func(r *Request) { r.Database = "other" },
	} {
		r := tampered
		edit(&r)
		if _, err := verifier.Verify(context.Background(), r); err == nil || !strings.Contains(err.Error(), "another request") {
			t.Errorf("changed %s: err = %v", name, err)
		}
	}
	// A forged signature with a known key ID.
	parts := strings.Split(tampered.Token, ".")
	forged := tampered
	forged.Token = parts[0] + "." + parts[1] + "." + strings.Repeat("A", len(parts[2]))
	if _, err := verifier.Verify(context.Background(), forged); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Errorf("forged signature: err = %v", err)
	}
}

func TestParseConfig(t *testing.T) {
	valid := `{"issuer":"https://sonda.example.com","host":"db.example.com","port":5432,"tls":"rds","databases":[{"name":"app","user":"reader","secret_arn":"arn:x","secret_key":"password"}]}`
	cfg, err := ParseConfig([]byte(valid))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Databases[0].StatementTimeout != 15 {
		t.Errorf("default statement timeout = %d", cfg.Databases[0].StatementTimeout)
	}
	for name, c := range map[string]struct{ from, to, want string }{
		"http issuer":     {`"https://sonda.example.com"`, `"http://sonda.example.com"`, "issuer"},
		"tls off remote":  {`"rds"`, `"disable"`, "loopback"},
		"timeout too big": {`"password"}`, `"password","statement_timeout":61}`, "statement_timeout"},
		"unknown field":   {`"port":5432`, `"port":5432,"sslmode":"disable"`, "unknown field"},
		"duplicate name":  {`}]}`, `},{"name":"app","user":"r","secret_arn":"a","secret_key":"k"}]}`, "unique"},
	} {
		if _, err := ParseConfig([]byte(strings.Replace(valid, c.from, c.to, 1))); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", name, err, c.want)
		}
	}
}

type fixedPasswords map[string]string

func (p fixedPasswords) Password(_ context.Context, db Database) (string, error) {
	return p[db.User], nil
}

type pgFixture struct {
	admin    string // URL of the test user, for setup
	db       string
	host     string
	port     int
	roles    map[string]string // role → password
	reader   string
	writer   string
	monitor  string
	loose    string
	relay    *Relay
	iss      *issuer.Issuer
	logLines *bytes.Buffer
}

func setupPostgres(t *testing.T) *pgFixture {
	t.Helper()
	base := os.Getenv("SONDA_TEST_POSTGRES_URL")
	if base == "" {
		t.Skip("SONDA_TEST_POSTGRES_URL is not set")
	}
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	suffix := make([]byte, 4)
	_, _ = rand.Read(suffix)
	s := hex.EncodeToString(suffix)
	f := &pgFixture{admin: base, db: "sqlrelay_" + s, host: u.Hostname(), roles: map[string]string{}}
	f.port, _ = strconv.Atoi(u.Port())
	f.reader, f.writer, f.monitor, f.loose = "reader_"+s, "writer_"+s, "monitor_"+s, "loose_"+s
	for _, role := range []string{f.reader, f.writer, f.monitor, f.loose} {
		f.roles[role] = "pw-" + role + "-x"
	}
	exec(t, base, "CREATE DATABASE "+f.db)
	for role, pw := range f.roles {
		exec(t, base, fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD '%s'", role, pw))
	}
	t.Cleanup(func() {
		exec(t, base, "DROP DATABASE IF EXISTS "+f.db+" WITH (FORCE)")
		for role := range f.roles {
			exec(t, base, "DROP ROLE IF EXISTS "+role)
		}
	})
	dbURL := *u
	dbURL.Path = "/" + f.db
	setup := []string{
		"CREATE SCHEMA app",
		"CREATE TABLE app.t (id int PRIMARY KEY, name text, data bytea, n numeric, big bigint, f float8, ok bool, doc jsonb, at timestamptz)",
		`INSERT INTO app.t SELECT g, 'row ' || g, '\x0102'::bytea, 1.50, 9007199254740993, 'NaN', g % 2 = 0, '{"a":[1,2]}', '2026-12-21T10:00:00Z' FROM generate_series(1, 30) g`,
		"REVOKE ALL ON DATABASE " + f.db + " FROM PUBLIC",
		"REVOKE CREATE ON SCHEMA public FROM PUBLIC",
	}
	for role := range f.roles {
		setup = append(setup,
			"GRANT CONNECT ON DATABASE "+f.db+" TO "+role,
			"GRANT USAGE ON SCHEMA app TO "+role,
			"GRANT SELECT ON ALL TABLES IN SCHEMA app TO "+role)
		if role != f.loose {
			setup = append(setup, "ALTER ROLE "+role+" SET default_transaction_read_only = on")
		}
	}
	setup = append(setup, "GRANT INSERT, DELETE ON app.t TO "+f.writer, "GRANT pg_read_all_stats TO "+f.monitor)
	for _, stmt := range setup {
		exec(t, dbURL.String(), stmt)
	}
	iss, verifier := newIssuer(t)
	f.iss = iss
	var dbs []Database
	for role := range f.roles {
		dbs = append(dbs, Database{Name: f.db, User: role, SecretARN: "arn:test", SecretKey: "pw", StatementTimeout: 2})
	}
	f.logLines = &bytes.Buffer{}
	f.relay = New(Config{Issuer: iss.URL(), Host: f.host, Port: f.port, TLS: "disable", Databases: dbs[:1]}, verifier, fixedPasswords(f.roles), slog.New(slog.NewJSONHandler(f.logLines, nil)))
	return f
}

func exec(t *testing.T, connURL, stmt string) {
	t.Helper()
	conn, err := pgx.Connect(context.Background(), connURL)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	if _, err := conn.Exec(context.Background(), stmt); err != nil {
		t.Fatalf("%s: %v", stmt, err)
	}
}

// as runs a request through the relay as role.
func (f *pgFixture) as(t *testing.T, role, sql string, limit int) Response {
	t.Helper()
	f.relay.cfg.Databases = []Database{{Name: f.db, User: role, SecretARN: "arn:test", SecretKey: "pw", StatementTimeout: 2}}
	req := signed(t, f.iss, Request{Database: f.db, SQL: sql, Limit: limit, MaxBytes: 1 << 20}, nil)
	resp, err := f.relay.Handle(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// direct runs a checked-looking query past the guard, to test the layers below it.
func (f *pgFixture) direct(t *testing.T, role string, q sqlguard.Query) (Response, error) {
	t.Helper()
	db := Database{Name: f.db, User: role, StatementTimeout: 2}
	conn, err := f.relay.connect(context.Background(), db, f.roles[role])
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	return runQuery(context.Background(), conn, db, q, 5, 1<<20)
}

func (f *pgFixture) count(t *testing.T) int {
	t.Helper()
	u, _ := url.Parse(f.admin)
	u.Path = "/" + f.db
	conn, err := pgx.Connect(context.Background(), u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	var n int
	if err := conn.QueryRow(context.Background(), "SELECT count(*) FROM app.t").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestRelayAgainstPostgres(t *testing.T) {
	f := setupPostgres(t)

	t.Run("reads through a cursor capped at the limit, cells as JSON", func(t *testing.T) {
		resp := f.as(t, f.reader, "SELECT id, data, n, big, f, ok, doc, at, name FROM app.t ORDER BY id", 5)
		if resp.Error != nil {
			t.Fatal(resp.Error)
		}
		if !resp.Truncated || len(resp.Rows) != 5 {
			t.Fatalf("rows = %d, truncated = %v", len(resp.Rows), resp.Truncated)
		}
		want := `[1,"\\x0102","1.50","9007199254740993","NaN",false,{"a": [1, 2]},"2026-12-21 10:00:00+00","row 1"]`
		if got := string(resp.Rows[0]); got != want {
			t.Errorf("row = %s, want %s", got, want)
		}
		if resp.Columns[0] != (Column{Name: "id", Type: "int4"}) || resp.Columns[3].Type != "int8" {
			t.Errorf("columns = %+v", resp.Columns)
		}
		all := f.as(t, f.reader, "SELECT count(*) AS n FROM app.t", 5)
		if all.Truncated || len(all.Rows) != 1 || string(all.Rows[0]) != `["30"]` {
			t.Errorf("count = %+v", all)
		}
	})

	t.Run("EXPLAIN ANALYZE runs and returns the plan", func(t *testing.T) {
		resp := f.as(t, f.reader, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) SELECT * FROM app.t WHERE id = 3", 5)
		if resp.Error != nil {
			t.Fatal(resp.Error)
		}
		if len(resp.Columns) != 1 || resp.Columns[0].Name != "QUERY PLAN" || !strings.Contains(string(resp.Rows[0]), "Actual Total Time") {
			t.Errorf("plan = %+v", resp)
		}
		if resp.ExecutionMs <= 0 {
			t.Errorf("executionMs = %v", resp.ExecutionMs)
		}
	})

	t.Run("the guard refuses EXPLAIN of a write before the database sees it", func(t *testing.T) {
		resp := f.as(t, f.reader, "EXPLAIN ANALYZE CREATE TABLE app.copy AS SELECT * FROM app.t", 5)
		if resp.Error == nil || resp.Error.Code != ErrInvalidQuery || !strings.Contains(resp.Error.Message, "EXPLAIN only of a SELECT") {
			t.Errorf("resp = %+v", resp.Error)
		}
	})

	t.Run("a role that can write, is in a monitoring role or lacks the read-only default is refused", func(t *testing.T) {
		for role, want := range map[string]string{
			f.writer:  "write on app.t",
			f.monitor: "member of pg_read_all_stats",
			f.loose:   "no role setting default_transaction_read_only=on",
		} {
			resp := f.as(t, role, "SELECT 1", 5)
			if resp.Error == nil || resp.Error.Code != ErrForbidden || !strings.Contains(resp.Error.Message, want) {
				t.Errorf("%s: %+v, want %q", role, resp.Error, want)
			}
		}
	})

	// As the reader, which passes the role check: the protocol and the transaction stop these
	// on their own.
	t.Run("a write that slips past the guard fails on the protocol and the transaction", func(t *testing.T) {
		for _, q := range []sqlguard.Query{
			{Kind: sqlguard.KindExplain, Text: "EXPLAIN SELECT 1; COMMIT; SET TRANSACTION READ WRITE; DELETE FROM app.t"},
			{Kind: sqlguard.KindSelect, Text: "SELECT 1 AS a$x$; COMMIT; BEGIN READ WRITE; DELETE FROM app.t; COMMIT; SELECT 1 AS b$x$"},
		} {
			if _, err := f.direct(t, f.reader, q); err == nil || !strings.Contains(err.Error(), "cannot insert multiple commands into a prepared statement") {
				t.Errorf("%s: err = %v", q.Text, err)
			}
		}
		if _, err := f.direct(t, f.reader, sqlguard.Query{Kind: sqlguard.KindSelect, Text: "WITH x AS (DELETE FROM app.t RETURNING 1) SELECT * FROM x"}); err == nil || !strings.Contains(err.Error(), "data-modifying") {
			t.Errorf("CTE: err = %v", err)
		}
		if _, err := f.direct(t, f.reader, sqlguard.Query{Kind: sqlguard.KindExplain, Text: "EXPLAIN ANALYZE CREATE TABLE app.copy AS SELECT 1"}); err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Errorf("CREATE TABLE AS: err = %v", err)
		}
		if n := f.count(t); n != 30 {
			t.Errorf("rows after the attempts = %d, want 30", n)
		}
	})

	t.Run("a slow query stops at the statement timeout", func(t *testing.T) {
		resp := f.as(t, f.reader, "SELECT pg_sleep(5)", 5)
		if resp.Error == nil || resp.Error.Code != ErrTimeout {
			t.Errorf("resp = %+v", resp.Error)
		}
	})

	t.Run("a result over the byte cap is refused", func(t *testing.T) {
		f.relay.cfg.Databases = []Database{{Name: f.db, User: f.reader, StatementTimeout: 2}}
		req := signed(t, f.iss, Request{Database: f.db, SQL: "SELECT name FROM app.t", Limit: 30, MaxBytes: 50}, nil)
		resp, _ := f.relay.Handle(context.Background(), req)
		if resp.Error == nil || resp.Error.Code != ErrLimitExceeded {
			t.Errorf("resp = %+v", resp.Error)
		}
	})

	t.Run("an unsigned request or another database runs nothing", func(t *testing.T) {
		resp, _ := f.relay.Handle(context.Background(), Request{Database: f.db, SQL: "SELECT 1", Limit: 1, MaxBytes: 100})
		if resp.Error == nil || resp.Error.Code != ErrUnauthorized {
			t.Errorf("unsigned: %+v", resp.Error)
		}
		other := signed(t, f.iss, Request{Database: "postgres", SQL: "SELECT 1", Limit: 1, MaxBytes: 100}, nil)
		resp, _ = f.relay.Handle(context.Background(), other)
		if resp.Error == nil || resp.Error.Code != ErrForbidden {
			t.Errorf("other database: %+v", resp.Error)
		}
	})

	t.Run("the log names the verified identity and never the password or rows", func(t *testing.T) {
		logs := f.logLines.String()
		if !strings.Contains(logs, `"identity":"agent-a"`) || !strings.Contains(logs, `"msg":"query start"`) {
			t.Errorf("log lacks the identity or the start line:\n%s", logs)
		}
		for _, secret := range []string{f.roles[f.reader], "row 1"} {
			if strings.Contains(logs, secret) {
				t.Errorf("log contains %q", secret)
			}
		}
		for _, line := range strings.Split(strings.TrimSpace(logs), "\n") {
			var entry map[string]any
			if err := json.Unmarshal([]byte(line), &entry); err != nil {
				t.Errorf("log line is not JSON: %s", line)
			}
			if entry["msg"] == "refused" && entry["reason"] != nil && strings.Contains(fmt.Sprint(entry["reason"]), "no request token") && entry["identity"] != nil {
				t.Errorf("an unsigned request is logged with an identity: %s", line)
			}
		}
	})
}
