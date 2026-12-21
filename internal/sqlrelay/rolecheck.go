package sqlrelay

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// roleCheckSQL lists what lets the connected role write, read other sessions' SQL or read
// password hashes; empty when it is read-only. It runs inside the query's read-only
// transaction, so a role changing its own settings (which Postgres allows every role) cannot
// happen in between.
const roleCheckSQL = `
WITH me AS (SELECT * FROM pg_roles WHERE rolname = current_user),
privs AS (SELECT CASE WHEN current_setting('server_version_num')::int >= 170000
	THEN 'INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER, MAINTAIN'
	ELSE 'INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER' END AS p)
SELECT problem FROM (
	SELECT 'attribute ' || a AS problem FROM me, LATERAL (VALUES
		(CASE WHEN rolsuper THEN 'SUPERUSER' END), (CASE WHEN rolcreaterole THEN 'CREATEROLE' END),
		(CASE WHEN rolcreatedb THEN 'CREATEDB' END), (CASE WHEN rolreplication THEN 'REPLICATION' END),
		(CASE WHEN rolbypassrls THEN 'BYPASSRLS' END)) v(a) WHERE a IS NOT NULL
	UNION ALL
	-- Any membership: the monitoring roles too, since pg_read_all_stats shows every session's
	-- SQL text, other databases' and users' included, with its literal values.
	SELECT 'member of ' || g.rolname FROM me JOIN pg_auth_members m ON m.member = me.oid JOIN pg_roles g ON g.oid = m.roleid
	UNION ALL
	-- pg_authid holds every role's password hash; an md5 one logs in by itself. A grant on its
	-- rolpassword column alone is enough, and pg_shadow shows the same hashes. A view of the
	-- role's own over them cannot be found: catalogs record no dependencies on pinned objects.
	SELECT 'SELECT on pg_catalog.' || t FROM unnest(ARRAY['pg_authid', 'pg_shadow']) t
		WHERE has_any_column_privilege('pg_catalog.' || t, 'SELECT')
	UNION ALL
	-- An owner may ALTER or DROP its objects whatever its grants say.
	(SELECT 'owns ' || pg_describe_object(d.classid, d.objid, d.objsubid) FROM me JOIN pg_shdepend d ON d.refobjid = me.oid
		AND d.refclassid = 'pg_authid'::regclass AND d.deptype = 'o'
		AND d.dbid IN (0, (SELECT oid FROM pg_database WHERE datname = current_database())) ORDER BY 1 LIMIT 5)
	UNION ALL
	-- A SECURITY DEFINER function runs as its owner, so one that writes escapes the role.
	(SELECT 'EXECUTE on SECURITY DEFINER ' || p.oid::regprocedure FROM me, pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
		WHERE p.prosecdef AND p.proowner <> me.oid AND n.nspname NOT IN ('pg_catalog', 'information_schema')
			AND has_function_privilege(p.oid, 'EXECUTE') ORDER BY 1 LIMIT 5)
	UNION ALL
	SELECT 'CREATE on database ' || current_database() WHERE has_database_privilege(current_database(), 'CREATE')
	UNION ALL
	(SELECT 'CREATE on schema ' || nspname FROM pg_namespace
		WHERE nspname !~ '^pg_(toast_)?temp_' AND has_schema_privilege(oid, 'CREATE') ORDER BY nspname LIMIT 5)
	UNION ALL
	(SELECT 'write on ' || n.nspname || '.' || c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace, privs
		WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S') AND n.nspname !~ '^pg_(toast_)?temp_'
			AND c.oid <> 'pg_catalog.pg_settings'::regclass -- PUBLIC may UPDATE it: that is SET, local to the session
			AND (has_table_privilege(c.oid, privs.p) OR has_any_column_privilege(c.oid, 'INSERT, UPDATE, REFERENCES')
				OR (c.relkind = 'S' AND has_sequence_privilege(c.oid, 'USAGE, UPDATE')))
		ORDER BY 1 LIMIT 5)
	UNION ALL
	-- The database-specific setting wins over the role-wide one.
	SELECT 'no role setting default_transaction_read_only=on' WHERE coalesce((
		SELECT lower(substr(c, length('default_transaction_read_only=') + 1)) FROM me JOIN pg_db_role_setting s ON s.setrole = me.oid
			AND s.setdatabase IN (0, (SELECT oid FROM pg_database WHERE datname = current_database())), unnest(s.setconfig) c
		WHERE c LIKE 'default_transaction_read_only=%' ORDER BY s.setdatabase DESC LIMIT 1), 'off') NOT IN ('on', 'true', 'yes', '1')
) problems`

func roleProblems(ctx context.Context, tx pgx.Tx) ([]string, error) {
	rows, err := tx.Query(ctx, roleCheckSQL)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}
