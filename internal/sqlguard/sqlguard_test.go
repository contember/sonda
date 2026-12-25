package sqlguard

import (
	"errors"
	"strings"
	"testing"
)

func TestCheckAllows(t *testing.T) {
	cases := []struct {
		sql  string
		kind Kind
	}{
		{"SELECT 1", KindSelect},
		{"  with x as (select 1) select * from x ;  ", KindSelect},
		{"SELECT 'a; DELETE FROM t' AS s", KindSelect},
		{"SELECT 1 -- ; drop table t", KindSelect},
		{"SELECT /* ; /* nested ; */ insert */ 1", KindSelect},
		{"SELECT $$; update$$, $tag$ into $tag$", KindSelect},
		{`SELECT "update" FROM t WHERE e = E'it\'s; into'`, KindSelect},
		{"SELECT CASE WHEN a THEN 1 END FROM t", KindSelect},
		{"SELECT 'é$$' || $ž$ ; delete $ž$ AS x", KindSelect},
		{"SELECT a$1 FROM t", KindSelect},
		{"EXPLAIN SELECT * FROM t", KindExplain},
		{"EXPLAIN ANALYZE SELECT * FROM t", KindExplain},
		{"explain analyse verbose with x as (select 1) select * from x", KindExplain},
		{"EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) SELECT * FROM t", KindExplain},
		{"EXPLAIN (ANALYZE true, TIMING off, SETTINGS, WAL, SUMMARY, MEMORY, SERIALIZE text, COSTS 1) SELECT 1", KindExplain},
		{"EXPLAIN /* plan */ (ANALYZE) SELECT 1", KindExplain},
		{"EXPLAIN (FORMAT 'json') SELECT 1", KindExplain},
		{`SELECT lo_orderkey, "lo_price", lo_quantity FROM lineorder`, KindSelect},
		{"SELECT 'a',\n'b', E'c'\n, 'd'", KindSelect},
		{"SELECT * FROM t WHERE a = 'x'\nAND b = 'it''s'", KindSelect},
		{"SELECT \"text\"\n'abc'", KindSelect},
	}
	for _, c := range cases {
		q, err := Check(c.sql)
		if err != nil {
			t.Errorf("Check(%q): %v", c.sql, err)
			continue
		}
		if q.Kind != c.kind {
			t.Errorf("Check(%q).Kind = %s, want %s", c.sql, q.Kind, c.kind)
		}
	}
	q, _ := Check("  SELECT 1 ;  ")
	if q.Text != "SELECT 1" {
		t.Errorf("Text = %q, want the query without whitespace and semicolon", q.Text)
	}
}

func TestCheckRefuses(t *testing.T) {
	cases := []struct{ sql, reason string }{
		{"", "empty query"},
		{"SELECT 1; SELECT 2", "one statement only"},
		{"SELECT 1; SET SESSION CHARACTERISTICS AS TRANSACTION READ WRITE", "one statement only"},
		{"DELETE FROM t", "only SELECT"},
		{"SET default_transaction_read_only = off", "only SELECT"},
		{"VALUES (1)", "only SELECT"},
		{"TABLE t", "only SELECT"},
		{"WITH x AS (DELETE FROM t RETURNING *) SELECT * FROM x", "refused word: DELETE"},
		{"SELECT * INTO copy_t FROM t", "refused word: INTO"},
		{"SELECT * FROM t FOR UPDATE", "refused word: UPDATE"},
		{"SELECT * FROM t FOR NO KEY UPDATE", "refused word: UPDATE"},
		{"SELECT * FROM t FOR KEY SHARE", "refused row lock"},
		{"SELECT * FROM t FOR SHARE", "refused row lock"},
		{"SELECT set_config('default_transaction_read_only', 'off', false)", "refused function: set_config"},
		{"SELECT pg_terminate_backend(123)", "refused function"},
		{"SELECT nextval('s')", "refused function: nextval"},
		{"SELECT pg_advisory_lock (1)", "refused function: pg_advisory_lock"},
		{"SELECT pg_notify('c', 'x')", "refused function: pg_notify"},
		{"SELECT 'unterminated", "unterminated"},
		{"SELECT $a$ x", "unterminated"},
		{"SELECT /* x", "unterminated comment"},
		// Lexed as Postgres does: $x$ inside an identifier and e'…' after one start no string.
		{"SELECT 1 AS a$x$; COMMIT; BEGIN READ WRITE; DELETE FROM t; COMMIT; SELECT 1 AS b$x$", "one statement only"},
		{`SELECT 1 AS a$e'\'; COMMIT; DELETE FROM t; --'`, "one statement only"},
		{`SELECT 1 AS ée'\'; COMMIT; --'`, "one statement only"},
		{`SELECT "pg_advisory_lock"(42)`, "refused function: pg_advisory_lock"},
		{`SELECT "set_config"('statement_timeout', '0', false)`, "refused function: set_config"},
		{"SELECT query_to_xml('select pg_advisory_lock(1)', true, true, '')", "refused function: query_to_xml"},
		{"SELECT * FROM ts_stat('select to_tsvector(pg_try_advisory_lock(42)::text)')", "refused function: ts_stat"},
		{`SELECT U&"set\005fconfig"('work_mem', '1MB', false)`, "refused U&"},
		{"SELECT * FROM t WHERE id = $1", "parameters"},
		// A one-argument function called as an attribute, and a line comment ended by CR.
		{"SELECT (42::bigint).pg_advisory_lock", "refused function: pg_advisory_lock"},
		{"SELECT (pg_backend_pid()).pg_cancel_backend", "refused function: pg_cancel_backend"},
		{`SELECT ('x')."dblink_connect"`, "refused function: dblink_connect"},
		{"SELECT ('select 1').ts_stat", "refused function: ts_stat"},
		{"SELECT pg_catalog.set_config('a', 'b', false)", "refused function: set_config"},
		{"SELECT (1::oid).lo_unlink", "refused function: lo_unlink"},
		{"SELECT lowrite(0, 'x')", "refused function: lowrite"},
		{"SELECT 1 -- c\r, pg_advisory_lock(1)", "refused function: pg_advisory_lock"},
		{"SELECT 1 -- c\n, pg_advisory_lock(1)", "refused function: pg_advisory_lock"},
		{"SELECT 1 -- c\r\n, pg_advisory_lock(1)", "refused function: pg_advisory_lock"},
		{"SELECT 1 -- c\r; SELECT 2", "one statement only"},
		{"EXPLAIN ANALYZE SELECT 1 --\r, (1::bigint).pg_advisory_lock", "refused function: pg_advisory_lock"},
		// Postgres joins literals separated by a newline and reads the second part with the escapes
		// of the first.
		{"SELECT E'a'\n'\\' ', pg_advisory_lock(1) --'", "string literal"},
		{"SELECT E'a'\r\n'\\' ', pg_advisory_lock(1) --'", "string literal"},
		{"SELECT E'a'\r'\\' ', pg_advisory_lock(1) --'", "string literal"},
		{"SELECT E'a' -- c\n'\\' ', pg_advisory_lock(1) --'", "string literal"},
		{"SELECT E'a'\n -- c\n  -- d\n\t'\\' ', pg_advisory_lock(1) --'", "string literal"},
		{"SELECT e'a'\n'b'\n'\\' ', pg_advisory_lock(1) --'", "string literal"},
		{"SELECT 'a'\n'b'", "string literal"},
		// EXPLAIN of anything but a SELECT or WITH, whatever the explained statement does.
		{"EXPLAIN ANALYZE CREATE TABLE x AS SELECT 1", "EXPLAIN only of a SELECT or WITH"},
		{"EXPLAIN ANALYZE CREATE MATERIALIZED VIEW v AS SELECT 1", "EXPLAIN only of a SELECT or WITH"},
		{"EXPLAIN (ANALYZE) CREATE TABLE x AS SELECT 1", "EXPLAIN only of a SELECT or WITH"},
		{"EXPLAIN ANALYZE EXECUTE p", "EXPLAIN only of a SELECT or WITH"},
		{"EXPLAIN ANALYZE DECLARE c CURSOR FOR SELECT 1", "EXPLAIN only of a SELECT or WITH"},
		{"EXPLAIN ANALYZE INSERT INTO t VALUES (1)", "EXPLAIN only of a SELECT or WITH"},
		{"EXPLAIN VALUES (1)", "EXPLAIN only of a SELECT or WITH"},
		{"EXPLAIN", "EXPLAIN only of a SELECT or WITH"},
		{"EXPLAIN (GENERIC_PLAN) SELECT * FROM t WHERE id = $1", `EXPLAIN option "generic_plan" is not allowed`},
		{"EXPLAIN (ANALYZE, BOGUS) SELECT 1", `EXPLAIN option "bogus" is not allowed`},
		{"EXPLAIN (ANALYZE SELECT 1", "EXPLAIN options are not closed"},
		{"EXPLAIN (ANALYZE) (SELECT 1)", "EXPLAIN only of a SELECT or WITH"},
		{"EXPLAIN ANALYZE VERBOSE ANALYZE SELECT 1", "EXPLAIN only of a SELECT or WITH"},
		{"EXPLAIN SELECT * FROM t FOR UPDATE", "refused word: UPDATE"},
	}
	for _, c := range cases {
		_, err := Check(c.sql)
		var refusal *Refusal
		if !errors.As(err, &refusal) {
			t.Errorf("Check(%q) = %v, want a refusal", c.sql, err)
			continue
		}
		if !strings.Contains(refusal.Reason, c.reason) {
			t.Errorf("Check(%q) refused with %q, want %q", c.sql, refusal.Reason, c.reason)
		}
	}
}

func TestBlankKeepsOnlySQL(t *testing.T) {
	got, err := blank("a 'x' \"y\" -- z\nb /* c */ $$d$$ e", false)
	if err != nil {
		t.Fatal(err)
	}
	if want := "a      \nb     e"; got != want {
		t.Errorf("blank = %q, want %q", got, want)
	}
	kept, err := blank(`a "y" 'x'`, true)
	if err != nil {
		t.Fatal(err)
	}
	if want := `a "y"  `; kept != want {
		t.Errorf("blank keeping identifiers = %q, want %q", kept, want)
	}
}

func FuzzCheck(f *testing.F) {
	for _, seed := range []string{"SELECT 1", "EXPLAIN (ANALYZE) SELECT 1", "SELECT $a$x$a$", `SELECT E'\''`, "SELECT /* /* */ */ 1"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, sql string) {
		q, err := Check(sql)
		if err != nil {
			return
		}
		// An accepted query is accepted again as it will run, and keeps no second statement.
		again, err := Check(q.Text)
		if err != nil || again != q {
			t.Fatalf("Check(%q) accepted %q, which checks as %v, %v", sql, q.Text, again, err)
		}
	})
}
