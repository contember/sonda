package sqlrelay

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/contember/sonda/internal/sqlguard"
)

// rdsBundle holds the certificate authorities of RDS and Aurora in every region
// (https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem).
//
//go:embed rds-global-bundle.pem
var rdsBundle []byte

const (
	defaultStatementTimeout = 15
	maxStatementTimeout     = 60
	lockTimeoutMs           = 5000
	idleInTransactionMs     = 30000
	connectTimeout          = 10 * time.Second
	cursorName              = "sonda_sql"
	// messageHeadroom is what one protocol message may carry beyond the response's byte cap:
	// a row description of a wide result or a long error.
	messageHeadroom = 1 << 20
	// maxErrorMessage caps a database error, which can quote a whole value.
	maxErrorMessage = 1024
)

// Config is the relay's configuration, the JSON of SONDA_SQL_RELAY_CONFIG.
type Config struct {
	// Issuer is Sonda's identity issuer URL; request tokens must be signed by its keys.
	Issuer string `json:"issuer"`
	Host   string `json:"host"`
	Port   int    `json:"port"`
	// TLS is "rds" (verify the server against the RDS certificate authorities and its host
	// name) or "disable", allowed only for a loopback host.
	TLS       string     `json:"tls"`
	Databases []Database `json:"databases"`
}

// Database is one database the relay serves, with the read-only role it connects as.
type Database struct {
	Name string `json:"name"`
	User string `json:"user"`
	// SecretARN and SecretKey locate the role's password: a key of the secret's JSON object.
	SecretARN string `json:"secret_arn"`
	SecretKey string `json:"secret_key"`
	// StatementTimeout in seconds, 1 to 60; 15 when 0.
	StatementTimeout int `json:"statement_timeout"`
}

// ParseConfig parses and validates the relay configuration.
func ParseConfig(data []byte) (Config, error) {
	var cfg Config
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("relay config: %w", err)
	}
	issuer, err := url.Parse(cfg.Issuer)
	loopback := isLoopback(cfg.Host)
	switch {
	case err != nil || issuer.Host == "" || (issuer.Scheme != "https" && !(issuer.Scheme == "http" && isLoopback(issuer.Hostname()))):
		return Config{}, fmt.Errorf("relay config: issuer must be an https URL, got %q", cfg.Issuer)
	case cfg.Host == "":
		return Config{}, errors.New("relay config: host is required")
	case cfg.Port < 1 || cfg.Port > 65535:
		return Config{}, fmt.Errorf("relay config: port %d is not a port", cfg.Port)
	case cfg.TLS != "rds" && cfg.TLS != "disable":
		return Config{}, fmt.Errorf(`relay config: tls must be "rds" or "disable", got %q`, cfg.TLS)
	case cfg.TLS == "disable" && !loopback:
		return Config{}, errors.New("relay config: tls disable is allowed only for a loopback host")
	case len(cfg.Databases) == 0:
		return Config{}, errors.New("relay config: at least one database is required")
	}
	seen := map[string]bool{}
	for i := range cfg.Databases {
		db := &cfg.Databases[i]
		switch {
		case db.Name == "" || seen[db.Name]:
			return Config{}, fmt.Errorf("relay config: database %q must have a unique name", db.Name)
		case db.User == "" || db.SecretARN == "" || db.SecretKey == "":
			return Config{}, fmt.Errorf("relay config: database %s needs user, secret_arn and secret_key", db.Name)
		case db.StatementTimeout < 0 || db.StatementTimeout > maxStatementTimeout:
			return Config{}, fmt.Errorf("relay config: database %s: statement_timeout is 1 to %d seconds", db.Name, maxStatementTimeout)
		}
		if db.StatementTimeout == 0 {
			db.StatementTimeout = defaultStatementTimeout
		}
		seen[db.Name] = true
	}
	return cfg, nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Passwords returns the password of a database's role.
type Passwords interface {
	Password(ctx context.Context, db Database) (string, error)
}

// Relay serves the requests of one function.
type Relay struct {
	cfg       Config
	verifier  *Verifier
	passwords Passwords
	log       *slog.Logger
	used      usedTokens
}

func New(cfg Config, verifier *Verifier, passwords Passwords, log *slog.Logger) *Relay {
	return &Relay{cfg: cfg, verifier: verifier, passwords: passwords, log: log}
}

// Handle answers one request to the function (its unqualified ARN). Errors are in the
// response, never returned: a function error would hide the reason from Sonda.
func (r *Relay) Handle(ctx context.Context, functionARN string, req Request) (Response, error) {
	claims, err := r.verifier.Verify(ctx, functionARN, req)
	if err != nil {
		r.log.Warn("refused", "reason", err.Error(), "database", req.Database)
		return fail(ErrUnauthorized, "request token: "+err.Error()), nil
	}
	if !r.used.claim(claims.ID, claims.Expiry, r.verifier.now()) {
		r.log.Warn("refused", "reason", "token replayed", "id", claims.ID, "identity", claims.Identity, "database", req.Database)
		return fail(ErrUnauthorized, "request token: already used"), nil
	}
	log := r.log.With("id", claims.ID, "identity", claims.Identity, "service", claims.Service, "environment", claims.Environment, "database", req.Database)
	i := slices.IndexFunc(r.cfg.Databases, func(db Database) bool { return db.Name == req.Database })
	if i < 0 {
		log.Warn("refused", "reason", "database not served")
		return fail(ErrForbidden, fmt.Sprintf("database %q is not served by this relay", req.Database)), nil
	}
	db := r.cfg.Databases[i]
	if req.Limit < 1 || req.Limit > MaxRows || req.MaxBytes < 1 || req.MaxBytes > MaxBytes {
		log.Warn("refused", "reason", "limits out of range", "limit", req.Limit, "maxBytes", req.MaxBytes)
		return fail(ErrInvalidQuery, fmt.Sprintf("limit is 1 to %d and maxBytes 1 to %d", MaxRows, MaxBytes)), nil
	}
	query, err := sqlguard.Check(req.SQL)
	if err != nil {
		log.Warn("refused", "reason", err.Error(), "sql", req.SQL)
		return fail(ErrInvalidQuery, err.Error()), nil
	}
	log.Info("query start", "sql", query.Text, "limit", req.Limit)
	started := time.Now()
	resp := r.run(ctx, db, query, req.Limit, req.MaxBytes)
	attrs := []any{"ms", time.Since(started).Milliseconds(), "executionMs", resp.ExecutionMs, "rows", len(resp.Rows), "truncated", resp.Truncated}
	switch {
	case resp.Error != nil && resp.Error.SQLState != "":
		// The database's message may quote row values; the log keeps only its code.
		log.Warn("query end", append(attrs, "outcome", resp.Error.Code, "sqlstate", resp.Error.SQLState)...)
	case resp.Error != nil:
		log.Warn("query end", append(attrs, "outcome", resp.Error.Code, "error", resp.Error.Message)...)
	default:
		log.Info("query end", append(attrs, "outcome", "ok")...)
	}
	return resp, nil
}

func (r *Relay) run(ctx context.Context, db Database, query sqlguard.Query, limit, maxBytes int) Response {
	password, err := r.passwords.Password(ctx, db)
	if err != nil {
		return fail(ErrDatabase, err.Error())
	}
	conn, err := r.connect(ctx, db, password, maxBytes)
	if err != nil {
		return fail(ErrDatabase, scrub(err.Error(), password))
	}
	defer conn.Close(context.Background())
	resp, err := runQuery(ctx, conn, db, query, limit, maxBytes)
	if err != nil {
		return databaseError(err, password)
	}
	return resp
}

func (r *Relay) connect(ctx context.Context, db Database, password string, maxBytes int) (*pgx.Conn, error) {
	cfg, err := pgx.ParseConfig("")
	if err != nil {
		return nil, err
	}
	cfg.Host, cfg.Port, cfg.Database, cfg.User, cfg.Password = r.cfg.Host, uint16(r.cfg.Port), db.Name, db.User, password
	cfg.ConnectTimeout = connectTimeout
	cfg.Fallbacks = nil
	cfg.RuntimeParams = map[string]string{"application_name": "sonda-sql-relay"}
	cfg.TLSConfig = nil
	// One huge cell must fail before it is read into memory, not after.
	cfg.BuildFrontend = func(r io.Reader, w io.Writer) *pgproto3.Frontend {
		frontend := pgproto3.NewFrontend(r, w)
		frontend.SetMaxBodyLen(maxBytes + messageHeadroom)
		return frontend
	}
	if r.cfg.TLS == "rds" {
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(rdsBundle) {
			return nil, errors.New("the RDS certificate bundle has no certificates")
		}
		cfg.TLSConfig = &tls.Config{RootCAs: roots, ServerName: r.cfg.Host, MinVersion: tls.VersionTLS12}
	}
	return pgx.ConnectConfig(ctx, cfg)
}

// runQuery runs the role check and the query in one read-only transaction and rolls it back.
func runQuery(ctx context.Context, conn *pgx.Conn, db Database, query sqlguard.Query, limit, maxBytes int) (Response, error) {
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return Response{}, err
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	for _, set := range []string{
		"SET LOCAL statement_timeout = " + strconv.Itoa(db.StatementTimeout*1000),
		"SET LOCAL lock_timeout = " + strconv.Itoa(lockTimeoutMs),
		"SET LOCAL idle_in_transaction_session_timeout = " + strconv.Itoa(idleInTransactionMs),
		// The guard reads backslashes in '...' as Postgres does with this on, its default.
		"SET LOCAL standard_conforming_strings = on",
	} {
		if _, err := tx.Exec(ctx, set); err != nil {
			return Response{}, err
		}
	}
	problems, err := roleProblems(ctx, tx)
	if err != nil {
		return Response{}, fmt.Errorf("role check: %w", err)
	}
	if len(problems) > 0 {
		return fail(ErrForbidden, fmt.Sprintf("role %s is not read-only: %s", db.User, strings.Join(problems, "; "))), nil
	}
	// The query text goes through the extended protocol, so Postgres refuses a second
	// statement in it whatever the guard missed.
	pg := conn.PgConn()
	started := time.Now()
	text, rowCap := query.Text, -1
	if query.Kind == sqlguard.KindSelect {
		if _, err := pg.ExecParams(ctx, "DECLARE "+cursorName+" NO SCROLL CURSOR FOR "+query.Text, nil, nil, nil, nil).Close(); err != nil {
			return Response{}, err
		}
		text, rowCap = "FETCH "+strconv.Itoa(limit+1)+" FROM "+cursorName, limit
	}
	result := pg.ExecParams(ctx, text, nil, nil, nil, nil)
	resp, encodeErr := encode(conn.TypeMap(), result, rowCap, maxBytes)
	// Close reads what is left of FETCH limit+1; its error must not hide the byte cap's.
	_, closeErr := result.Close()
	if encodeErr != nil {
		return Response{}, encodeErr
	}
	if closeErr != nil {
		return Response{}, closeErr
	}
	resp.ExecutionMs = float64(time.Since(started).Microseconds()) / 1000
	return resp, nil
}

var errTooLarge = errors.New("too large")

// encode reads the rows in text format into JSON arrays: booleans, small integers, finite
// floats and JSON as JSON values, everything else (int8, numeric, timestamps, bytea as \x hex,
// arrays) as the string Postgres prints. rowCap < 0 reads every row.
func encode(types *pgtype.Map, result *pgconn.ResultReader, rowCap, maxBytes int) (Response, error) {
	var resp Response
	fields := result.FieldDescriptions()
	for _, f := range fields {
		name := "oid:" + strconv.FormatUint(uint64(f.DataTypeOID), 10)
		if t, ok := types.TypeForOID(f.DataTypeOID); ok {
			name = t.Name
		}
		resp.Columns = append(resp.Columns, Column{Name: f.Name, Type: name})
	}
	size := 0
	for result.NextRow() {
		if rowCap >= 0 && len(resp.Rows) == rowCap {
			resp.Truncated = true
			break
		}
		row := []byte{'['}
		for i, value := range result.Values() {
			if i > 0 {
				row = append(row, ',')
			}
			row = appendCell(row, fields[i].DataTypeOID, value)
		}
		row = append(row, ']')
		size += len(row) + 1
		if size > maxBytes {
			return Response{}, fmt.Errorf("%w: the rows are over %d bytes; select fewer rows or columns", errTooLarge, maxBytes)
		}
		resp.Rows = append(resp.Rows, row)
	}
	return resp, nil
}

func appendCell(dst []byte, oid uint32, value []byte) []byte {
	if value == nil {
		return append(dst, "null"...)
	}
	text := string(value)
	switch oid {
	case pgtype.BoolOID:
		return append(dst, strconv.FormatBool(text == "t")...)
	case pgtype.Int2OID, pgtype.Int4OID, pgtype.OIDOID:
		return append(dst, text...)
	case pgtype.Float4OID, pgtype.Float8OID:
		if f, err := strconv.ParseFloat(text, 64); err == nil && !isNonFinite(text) {
			return strconv.AppendFloat(dst, f, 'g', -1, 64)
		}
	case pgtype.JSONOID, pgtype.JSONBOID:
		if json.Valid(value) {
			return append(dst, value...)
		}
	}
	quoted, err := json.Marshal(text)
	if err != nil {
		// A string always marshals; invalid UTF-8 becomes U+FFFD.
		panic(err)
	}
	return append(dst, quoted...)
}

func isNonFinite(text string) bool {
	return text == "NaN" || text == "Infinity" || text == "-Infinity"
}

// databaseError maps a failure of the transaction or query to a response, never quoting the
// password.
func databaseError(err error, password string) Response {
	if errors.Is(err, errTooLarge) {
		return fail(ErrLimitExceeded, err.Error())
	}
	var tooLong *pgproto3.ExceededMaxBodyLenErr
	if errors.As(err, &tooLong) {
		return fail(ErrLimitExceeded, fmt.Sprintf("a row is over %d bytes; select fewer or shorter columns", tooLong.MaxExpectedBodyLen-messageHeadroom))
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		code := ErrDatabase
		switch {
		case pgErr.Code == "57014", pgErr.Code == "55P03":
			code = ErrTimeout
		case strings.HasPrefix(pgErr.Code, "42"), strings.HasPrefix(pgErr.Code, "22"), pgErr.Code == "25006", pgErr.Code == "0A000", pgErr.Code == "34000":
			code = ErrInvalidQuery
		}
		resp := fail(code, fmt.Sprintf("%s (SQLSTATE %s)", truncate(scrub(pgErr.Message, password), maxErrorMessage), pgErr.Code))
		resp.Error.SQLState = pgErr.Code
		return resp
	}
	return fail(ErrDatabase, scrub(err.Error(), password))
}

func truncate(text string, max int) string {
	if len(text) <= max {
		return text
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return text[:cut] + "…"
}

func scrub(text, password string) string {
	if len(password) < 4 {
		return text
	}
	for _, form := range []string{password, url.QueryEscape(password), url.PathEscape(password)} {
		text = strings.ReplaceAll(text, form, "***")
	}
	return text
}

// usedTokens remembers the IDs of the tokens this instance ran until they expire, so a token
// runs once per warm instance. Another instance of the function does not see them.
type usedTokens struct {
	mu  sync.Mutex
	ids map[string]int64
}

func (u *usedTokens) claim(id string, expiry int64, now time.Time) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.ids == nil {
		u.ids = map[string]int64{}
	}
	// A token is valid until clockSkew past its expiry, so it is kept as long.
	cutoff := now.Add(-clockSkew).Unix()
	for seen, exp := range u.ids {
		if exp <= cutoff {
			delete(u.ids, seen)
		}
	}
	if _, ok := u.ids[id]; ok {
		return false
	}
	u.ids[id] = expiry
	return true
}
