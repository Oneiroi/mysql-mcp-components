#!/usr/bin/env bash
# Tests component_mcp_guard (RFC 0001 in askdba/mysql-mcp-server, Phases 0 and 2) against an
# official MySQL image: lifecycle (install, restart, uninstall), MCP session identity,
# read-only and schema enforcement, the mcp.* system variables and status variables.
#
# Usage: scripts/test-mcp-guard.sh <mysql-image-tag> <artifact-dir>
#   e.g. scripts/test-mcp-guard.sh 9.7 dist/mcp-guard-9.7.2
# The artifact dir holds component_mcp_guard.so and the test-only component_mcp_session_probe.so
# (both built by scripts/build-components-docker.sh).
# Requires Docker. bash 3.2+.
set -u

TAG=${1:?mysql image tag, e.g. 9.7}
ART=${2:?artifact dir containing component_mcp_guard.so}
SO=$ART/component_mcp_guard.so
[ -f "$SO" ] || { echo "missing $SO"; exit 1; }
# Test-only component that opens command-service sessions as component_mcp does.
PROBE=$ART/component_mcp_session_probe.so
[ -f "$PROBE" ] || { echo "missing $PROBE"; exit 1; }
REPO=$(cd "$(dirname "$0")/.." && pwd)
CNAME=mcp-guard-test-$(printf '%s' "$TAG" | tr -c 'a-zA-Z0-9.-' '-')-$$
# Per-launch random test password for mcp from /dev/urandom (32 hex chars: no SQL/argv
# quoting hazards); avoids hardcoded password literals in test source and sidecars.
MCP_PASS=$(LC_ALL=C od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
[ "${#MCP_PASS}" -eq 32 ] || { echo "failed to generate random MCP test password"; exit 1; }
PASS=0
FAIL=0
SKIP=0
ok() { PASS=$((PASS + 1)); printf '  PASS  %s\n' "$1"; }
bad() { FAIL=$((FAIL + 1)); printf '  FAIL  %s  -- %s\n' "$1" "$2"; }
# skip LABEL REASON: a block that cannot run against this build (it is not a failure).
skip() { SKIP=$((SKIP + 1)); printf '  SKIP  %s  -- %s\n' "$1" "$2"; }
CNAME_LCTN=$CNAME-lctn
# F5 guarantee: no exit path leaves mcp.enabled=OFF behind. The F5 block sets F5_OFF=1
# before closing admission and clears it after restoring; the trap restores on any exit.
# The LC-4 block toggles mcp.read_only OFF for a few statements; the trap restores it
# unconditionally so an abort inside that window cannot leave it off.
F5_OFF=0
cleanup() {
	[ "$F5_OFF" = 1 ] && sql "SET GLOBAL mcp.enabled = ON" >/dev/null 2>&1
	sql "SET GLOBAL mcp.read_only = ON" >/dev/null 2>&1
	sql "SET GLOBAL mcp.test_kill_identity_mismatch = OFF" >/dev/null 2>&1
	sql "SET GLOBAL mcp.test_drop_statement_end = OFF" >/dev/null 2>&1
	sql "SET GLOBAL mcp.test_kill_delay_ms = 0" >/dev/null 2>&1
	if [ -n "${ASAN_LOG_DIR:-}" ]; then
		mkdir -p "$ASAN_LOG_DIR"
		for ac in "${CNAME_LCTN%-lctn}" "$CNAME_LCTN"; do
			at="main"; [ "$ac" = "$CNAME_LCTN" ] && at="lctn"
			docker logs "$ac" >"$ASAN_LOG_DIR/docker-logs-$at.log" 2>&1 || true
			st=$(mktemp -d /tmp/mcp-guard-asan.XXXXXX 2>/dev/null || true)
			if [ -n "${st:-}" ] && docker cp "$ac:/tmp" "$st/tmp" >/dev/null 2>&1; then
				for af in "$st"/tmp/asan*; do
					[ -f "$af" ] && cp "$af" "$ASAN_LOG_DIR/${at}-$(basename "$af")" 2>/dev/null || true
				done
			fi
			case "${st:-}" in
				/tmp/mcp-guard-asan.*) [ -d "$st" ] && rm -rf -- "$st" ;;
			esac
		done
	fi
	docker rm -f -v "$CNAME" "$CNAME_LCTN" >/dev/null 2>&1
}
trap cleanup EXIT

# as USER PASS SQL: run SQL over TCP; prints rows (tab-separated) or the client error.
# The client charset is named: in the image's C locale the mysql client would pick latin1,
# and the guard refuses every statement an MCP client sends under anything but utf8mb4.
as() { docker exec -i "$CNAME" mysql --default-character-set=utf8mb4 -h127.0.0.1 -u"$1" -p"$2" -N --batch -e "$3" 2>&1 | grep -v "Using a password"; }
sql() { as root testpass "$1"; }
# Over the unix socket: root@localhost carries the PROXY privilege, root@'%' (TCP) does not.
sqllocal() { docker exec -i "$CNAME" mysql -uroot -ptestpass -N --batch -e "$1" 2>&1 | grep -v "Using a password"; }
# Over TCP, so readiness cannot be reported by the entrypoint's temporary init server.
wait_ready() {
	for _ in $(seq 1 90); do
		docker exec "$CNAME" mysql -h127.0.0.1 -uroot -ptestpass -e 'select 1' >/dev/null 2>&1 && return 0
		sleep 2
	done
	return 1
}
# expect LABEL OUTPUT PATTERN: PATTERN is a grep -E regex; "^$" means no output.
expect() {
	if printf '%s\n' "$2" | grep -Eq -- "$3"; then ok "$1"; else bad "$1" "got: $(printf '%s' "$2" | head -c 200)"; fi
}
denied() { expect "$1" "$2" "ERROR 1290 .*$3"; }
# has_test_hook NAME: the guard was built with MCP_GUARD_TEST_HOOKS=ON and registered the
# test-only variable mcp.NAME (release builds and the ASAN build have neither).
has_test_hook() { [ -n "$(sql "SHOW GLOBAL VARIABLES LIKE 'mcp.$1'")" ]; }

echo "== mysql:$TAG"
docker run -d --name "$CNAME" -e MYSQL_ROOT_PASSWORD=testpass "mysql:$TAG" >/dev/null || exit 1
wait_ready || { echo "server did not start"; exit 1; }
echo "   server: $(sql 'select version()')"

PLUGIN_DIR=$(sql 'select @@plugin_dir')
docker cp "$SO" "$CNAME:$PLUGIN_DIR/component_mcp_guard.so" &&
	docker exec -u 0 "$CNAME" chmod 0644 "$PLUGIN_DIR/component_mcp_guard.so"
docker cp "$PROBE" "$CNAME:$PLUGIN_DIR/component_mcp_session_probe.so" &&
	docker exec -u 0 "$CNAME" chmod 0644 "$PLUGIN_DIR/component_mcp_session_probe.so"
out=$(docker exec -i "$CNAME" mysql -h127.0.0.1 -uroot -ptestpass <"$REPO/sql/mcp/mysql_mcp.sql" 2>&1 | grep -v "Using a password")
[ -z "$out" ] && [ "$(sql "CALL mysql_mcp.version()")" = "1.0.0" ] || { echo "tool pack import failed: $out"; exit 1; }

# --- lifecycle -----------------------------------------------------------------------------
expect "INSTALL COMPONENT" "$(sql "INSTALL COMPONENT 'file://component_mcp_guard'")" "^$"
privs=$(sql "SHOW PRIVILEGES" | awk '$1=="MCP_USER" || $1=="MCP_ADMIN" {print $1}' | sort | tr '\n' ',')
expect "SHOW PRIVILEGES lists MCP_ADMIN, MCP_USER" "$privs" "^MCP_ADMIN,MCP_USER,$"
expect "registered in mysql.component" "$(sql "SELECT component_urn FROM mysql.component")" "component_mcp_guard"
expect "system variables with defaults" "$(sql "SELECT CONCAT_WS(',', @@mcp.enabled, @@mcp.read_only, @@mcp.deny_system_schemas, IFNULL(@@mcp.allowed_schemas, ''))")" "^1,1,1,$"

# --- fixtures ------------------------------------------------------------------------------
# mcp: an MCP account that (wrongly) also has write grants, so the guard must stop writes.
# dba: MCP_USER and MCP_ADMIN (as after GRANT ALL): never treated as an MCP session.
# app: no MCP_USER: unaffected.
out=$(sql "
CREATE DATABASE d1; CREATE DATABASE d2;
CREATE TABLE d1.t (i INT); CREATE TABLE d2.t (i INT); INSERT INTO d1.t VALUES (1);
CREATE USER mcp@'%' IDENTIFIED BY '${MCP_PASS}';
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, EXECUTE, LOCK TABLES ON d1.* TO mcp@'%';
GRANT SELECT ON d2.* TO mcp@'%'; GRANT SELECT ON mysql.* TO mcp@'%';
GRANT EXECUTE ON mysql_mcp.* TO mcp@'%'; GRANT MCP_USER ON *.* TO mcp@'%';
CREATE USER dba@'%' IDENTIFIED BY 'dbapass1'; GRANT ALL ON *.* TO dba@'%';
CREATE USER app@'%' IDENTIFIED BY 'apppass1'; GRANT ALL ON d1.* TO app@'%';")
out="$out$(printf 'DELIMITER $$\nCREATE FUNCTION d1.f_write() RETURNS INT DETERMINISTIC MODIFIES SQL DATA BEGIN INSERT INTO d1.t VALUES (99); RETURN 1; END$$\n' |
	docker exec -i "$CNAME" mysql -h127.0.0.1 -uroot -ptestpass 2>&1 | grep -v "Using a password")"
expect "fixtures" "$out" "^$"
expect "GRANT ALL after install includes MCP_USER and MCP_ADMIN" "$(sql "SHOW GRANTS FOR dba@'%'")" "MCP_ADMIN.*MCP_USER|MCP_USER.*MCP_ADMIN"
mcp() { as mcp "${MCP_PASS}" "$1"; }
# The same over a utf8mb4 connection: the image's client has no locale and connects as
# latin1, under which the guard refuses any non-ASCII statement text.
mcpu() { docker exec -i "$CNAME" mysql --default-character-set=utf8mb4 -h127.0.0.1 -umcp -p${MCP_PASS} -N --batch -e "$1" 2>&1 | grep -v "Using a password"; }

# --- MCP sessions: what is allowed --------------------------------------------------------
expect "mcp: SELECT" "$(mcp "SELECT COUNT(*) FROM d1.t")" "^1$"
expect "mcp: SHOW TABLES" "$(mcp "SHOW TABLES FROM d1")" "^t$"
expect "mcp: information_schema" "$(mcp "SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA='d1'")" "^t$"
expect "mcp: performance_schema.global_status" "$(mcp "SELECT VARIABLE_NAME FROM performance_schema.global_status WHERE VARIABLE_NAME='Uptime'")" "^Uptime$"
expect "mcp: session SET" "$(mcp "SET SESSION sql_mode = ''; SELECT 1")" "^1$"
expect "mcp: CALL mysql_mcp tool pack" "$(mcp "CALL mysql_mcp.list_tables('d1')")" "^t	"
# The pack is created under utf8mb4 (mysql_mcp.sql sets it), so an argument with non-ASCII
# text is not refused as text a routine of another charset prepared.
expect "mcp: tool pack call with a non-ASCII argument" "$(mcpu "CALL mysql_mcp.list_tables('$(printf '\346\225\260\346\215\256')'); SELECT 'done'")" "^done$"
expect "tool pack routines are created under utf8mb4" "$(sql "SELECT COUNT(*) FROM information_schema.routines WHERE routine_schema = 'mysql_mcp' AND character_set_client <> 'utf8mb4'")" "^0$"
expect "mcp: EXPLAIN" "$(mcp "EXPLAIN SELECT * FROM d1.t")" "SIMPLE|Table scan"
expect "mcp: session counted while connected" "$(mcp "SHOW GLOBAL STATUS LIKE 'mcp.sessions_connected'")" "	1$"

# --- MCP sessions: what mcp.read_only denies, even with write grants -----------------------
denied "mcp: INSERT" "$(mcp "INSERT INTO d1.t VALUES (2)")" "mcp.read_only"
denied "mcp: UPDATE" "$(mcp "UPDATE d1.t SET i = 3")" "mcp.read_only"
denied "mcp: DELETE" "$(mcp "DELETE FROM d1.t")" "mcp.read_only"
denied "mcp: CREATE TABLE" "$(mcp "CREATE TABLE d1.x (i INT)")" "mcp.read_only"
denied "mcp: DROP TABLE" "$(mcp "DROP TABLE d1.t")" "mcp.read_only"
denied "mcp: TRUNCATE" "$(mcp "TRUNCATE d1.t")" "mcp.read_only"
denied "mcp: SELECT ... FOR UPDATE" "$(mcp "SELECT * FROM d1.t FOR UPDATE")" "mcp.read_only"
denied "mcp: FOR SHARE in an executable comment" "$(mcp "SELECT * FROM d1.t /*!80000 FOR SHARE */")" "mcp.read_only"
denied "mcp: SELECT ... INTO OUTFILE" "$(mcp "SELECT * FROM d1.t INTO OUTFILE '/tmp/x'")" "mcp.read_only"
sql "GRANT FILE ON *.* TO mcp@'%'" >/dev/null
denied "mcp: SELECT LOAD_FILE" "$(mcp "SELECT LOAD_FILE('/etc/hostname')")" "mcp.read_only"
denied "mcp: LOAD_FILE into a session variable" "$(mcp "SET @contents = LOAD_FILE('/etc/hostname'); SELECT @contents")" "mcp.read_only"
sql "REVOKE FILE ON *.* FROM mcp@'%'" >/dev/null
denied "mcp: SET GLOBAL" "$(mcp "SET GLOBAL max_connections = 10")" "mcp.read_only"
denied "mcp: CALL outside mysql_mcp" "$(mcp "CALL d1.nope()")" "mcp.read_only"
denied "mcp: DELETE through PREPARE/EXECUTE" "$(mcp "PREPARE s FROM 'DELETE FROM d1.t'; EXECUTE s")" "mcp.read_only"
denied "mcp: write inside a stored function" "$(mcp "SELECT d1.f_write()")" "mcp.read_only"
denied "mcp: LOCK TABLES" "$(mcp "LOCK TABLES d1.t READ")" "mcp.read_only"
# With NO_BACKSLASH_ESCAPES, '\' is a complete string, so FOR UPDATE / INTO OUTFILE below are code.
denied "mcp: FOR UPDATE behind '\\' with NO_BACKSLASH_ESCAPES" "$(mcp "SET SESSION sql_mode = 'NO_BACKSLASH_ESCAPES'; SELECT '\\', 1 FROM d1.t FOR UPDATE -- '")" "mcp.read_only"
denied "mcp: INTO OUTFILE behind '\\' with NO_BACKSLASH_ESCAPES" "$(mcp "SET SESSION sql_mode = 'NO_BACKSLASH_ESCAPES'; SELECT '\\' INTO OUTFILE '/tmp/y' -- '")" "mcp.read_only"
expect "mcp: nothing was written" "$(sql "SELECT COUNT(*) FROM d1.t")" "^1$"

# --- schema rules ---------------------------------------------------------------------------
denied "mcp: mysql schema (deny_system_schemas)" "$(mcp "SELECT COUNT(*) FROM mysql.user")" "mcp.deny_system_schemas"
sql "GRANT SELECT ON performance_schema.* TO mcp@'%'" >/dev/null
denied "mcp: Performance Schema statement history" "$(mcp "SELECT SQL_TEXT FROM performance_schema.events_statements_current")" "mcp.deny_system_schemas"
denied "mcp: Performance Schema transaction history" "$(mcp "SELECT STATE FROM performance_schema.events_transactions_current")" "mcp.deny_system_schemas"
denied "mcp: Performance Schema stage history" "$(mcp "SELECT EVENT_NAME FROM performance_schema.events_stages_current")" "mcp.deny_system_schemas"
# While performance_schema is the current schema every statement is refused, but the USE
# that leaves it: the rule recognises no table positions, aliases or CTE scopes. (The
# denied cases below that start with USE performance_schema were written for a scanner
# that did; they stay as statements the rule must refuse.)
denied "mcp: any statement while performance_schema is the current schema" "$(mcp "USE performance_schema; SELECT 1")" "mcp.deny_system_schemas"
denied "mcp: an allow-listed table, unqualified, while performance_schema is current" "$(mcp "USE performance_schema; SELECT COUNT(*) FROM global_status")" "mcp.deny_system_schemas"
denied "mcp: a CTE while performance_schema is current" "$(mcp "USE performance_schema; WITH c AS (SELECT 1 AS n) SELECT n FROM c")" "mcp.deny_system_schemas"
denied "mcp: SHOW of another schema while performance_schema is current" "$(mcp "USE performance_schema; SHOW TABLES FROM d1")" "mcp.deny_system_schemas"
denied "mcp: PREPARE while performance_schema is current" "$(mcp "USE performance_schema; PREPARE s FROM 'SELECT 1'")" "mcp.deny_system_schemas"
denied "mcp: WITH nested in a CTE body cannot pass a PFS table off as a CTE" "$(mcp "USE performance_schema; WITH a AS (WITH threads AS (SELECT 1) SELECT 1) SELECT PROCESSLIST_INFO FROM threads")" "mcp.deny_system_schemas"
denied "mcp: the same in a later CTE of the list" "$(mcp "USE performance_schema; WITH a AS (SELECT 1), b AS (WITH threads AS (SELECT 1) SELECT 1) SELECT PROCESSLIST_INFO FROM threads")" "mcp.deny_system_schemas"
expect "mcp: USE leaves performance_schema again" "$(mcp "USE performance_schema; USE d1; SELECT 1")" "^1$"
expect "mcp: connecting with performance_schema as the default schema, then USE" "$(docker exec -i "$CNAME" mysql --default-character-set=utf8mb4 -h127.0.0.1 -umcp -p"$MCP_PASS" -N --batch -D performance_schema -e "USE d1; SELECT 1" 2>&1 | grep -v "Using a password")" "^1$"
expect "mcp: an allow-listed table by its qualified name" "$(mcp "USE d1; SELECT COUNT(*) > 0 FROM performance_schema.global_status g WHERE g.VARIABLE_NAME = 'Uptime'")" "^1$"
expect "mcp: a WITH nested in a CTE body, elsewhere" "$(mcp "USE d1; WITH a AS (WITH b AS (SELECT 1 AS n) SELECT n FROM b) SELECT n FROM a")" "^1$"
denied "mcp: SHOW COLUMNS with performance_schema as the schema operand" "$(mcp "USE d1; SHOW COLUMNS FROM threads FROM performance_schema")" "mcp.deny_system_schemas"
denied "mcp: SHOW TABLES FROM performance_schema" "$(mcp "USE d1; SHOW TABLES FROM performance_schema")" "mcp.deny_system_schemas"
# A performance_schema with no "." after it is refused in SHOW statements only: in any
# other statement it is a table, column or alias of that name. The literal
# 'performance_schema' is that identifier in a reading whose strings end elsewhere than
# the server's: the tool pack's search over every database runs ... LIKE 'it\'s' AND
# TABLE_SCHEMA NOT IN ('information_schema', 'performance_schema', ...), which was refused
# for every pattern with an apostrophe. The qualified name outside the allow-list stays
# refused in every statement and in every reading.
expect "mcp: tool pack search_tables, every database, an apostrophe in the pattern" "$(mcp "CALL mysql_mcp.search_tables('it''s%', NULL, 5); SELECT 'done'")" "^done$"
expect "mcp: tool pack search_columns, every database, an apostrophe in the pattern" "$(mcp "CALL mysql_mcp.search_columns('it''s%', NULL, 5); SELECT 'done'")" "^done$"
expect "mcp: 'performance_schema' in a list after a backslash-escaped apostrophe" "$(mcp "SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_NAME LIKE 'it\\'s' AND TABLE_SCHEMA NOT IN ('performance_schema')")" "^0$"
expect "mcp: an alias called performance_schema" "$(mcp "USE d1; SELECT 1 AS performance_schema")" "^1$"
denied "mcp: a qualified PFS table that only the NO_BACKSLASH_ESCAPES reading sees" "$(mcp "SET SESSION sql_mode = 'NO_BACKSLASH_ESCAPES'; SELECT '\\', COUNT(*) FROM performance_schema.threads -- '")" "mcp.deny_system_schemas"
# EXPLAIN ... FOR SCHEMA names a schema on its own too. The server makes it the current
# schema before it raises the statement's event, so the current-schema rule refuses it.
denied "mcp: EXPLAIN FOR SCHEMA performance_schema" "$(mcp "USE d1; EXPLAIN FOR SCHEMA performance_schema SELECT * FROM threads")" "mcp.deny_system_schemas"
# Statements above the scan's size cap (1 MiB) are refused while a text check is in effect.
expect "mcp: a statement just under the size cap runs" "$( { printf 'SELECT 1 /*'; head -c 1048000 /dev/zero | tr '\0' 'x'; printf '*/;\n'; } | docker exec -i "$CNAME" mysql --default-character-set=utf8mb4 --max-allowed-packet=16M -h127.0.0.1 -umcp -p"$MCP_PASS" -N --batch 2>&1 | grep -v "Using a password")" "^1$"
denied "mcp: a statement over the size cap is refused" "$( { printf 'SELECT 1 /*'; head -c 1100000 /dev/zero | tr '\0' 'x'; printf '*/;\n'; } | docker exec -i "$CNAME" mysql --default-character-set=utf8mb4 --max-allowed-packet=16M -h127.0.0.1 -umcp -p"$MCP_PASS" -N --batch 2>&1 | grep -v "Using a password" | cut -c1-300)" "mcp.read_only"
denied "mcp: unqualified history after USE performance_schema" "$(mcp "USE performance_schema; SELECT SQL_TEXT FROM events_statements_current")" "mcp.deny_system_schemas"
denied "mcp: ANSI-quoted Performance Schema history" "$(mcp "SET SESSION sql_mode='ANSI_QUOTES'; SELECT \"SQL_TEXT\" FROM \"performance_schema\".\"events_statements_current\"")" "mcp.deny_system_schemas"
expect "mcp: Performance Schema status remains readable" "$(mcp "SELECT VARIABLE_NAME FROM performance_schema.global_status WHERE VARIABLE_NAME='Uptime'")" "^Uptime$"
# The allow-list: only the tables the tool pack and mysql-mcp-server actually read stay
# available; everything else can carry other sessions' SQL text, variable values or lock data.
denied "mcp: threads (other sessions' PROCESSLIST_INFO)" "$(mcp "SELECT PROCESSLIST_INFO FROM performance_schema.threads LIMIT 1")" "mcp.deny_system_schemas"
denied "mcp: user_variables_by_thread" "$(mcp "SELECT VARIABLE_VALUE FROM performance_schema.user_variables_by_thread LIMIT 1")" "mcp.deny_system_schemas"
denied "mcp: prepared_statements_instances" "$(mcp "SELECT SQL_TEXT FROM performance_schema.prepared_statements_instances LIMIT 1")" "mcp.deny_system_schemas"
denied "mcp: data_locks" "$(mcp "SELECT LOCK_DATA FROM performance_schema.data_locks LIMIT 1")" "mcp.deny_system_schemas"
expect "mcp: tool pack list_status (global_status) works" "$(mcp "CALL mysql_mcp.list_status('Uptime')")" "^Uptime"
expect "mcp: mcp_tool_calls stays readable" "$(mcp "SELECT COUNT(*) >= 0 FROM performance_schema.mcp_tool_calls")" "^1$"
expect "mcp: a history-named alias is not a table reference" "$(mcp "SELECT 1 AS events_statements_x")" "^1$"
# STRAIGHT_JOIN introduces a table reference too (manager review): an unqualified
# non-allow-listed PFS table after it is denied.
denied "mcp: unqualified PFS table after STRAIGHT_JOIN" "$(mcp "USE performance_schema; SELECT COUNT(*) FROM d1.t STRAIGHT_JOIN threads")" "mcp.deny_system_schemas"

# --- CodeRabbit round 2: statement-text scan on a live server (chunk 1 policy) ----------------
# Parenthesized table factors are table references (live-verified on 8.4.11 via
# single_table_parens); scalar and function-call parens over a history-named alias are not.
denied "parenthesized PFS table factor" "$(mcp "USE performance_schema; SELECT SQL_TEXT FROM (events_statements_history_long)")" "mcp.deny_system_schemas"
denied "doubly parenthesized PFS table factor" "$(mcp "USE performance_schema; SELECT COUNT(*) FROM ((events_statements_current))")" "mcp.deny_system_schemas"
denied "parenthesized join over a PFS table" "$(mcp "USE performance_schema; SELECT COUNT(*) >= 0 FROM (global_status JOIN events_statements_current ON 1 = 1)")" "mcp.deny_system_schemas"
denied "table-list comma then parenthesized factor" "$(mcp "USE performance_schema; SELECT COUNT(*) >= 0 FROM d1.t g, (events_statements_current)")" "mcp.deny_system_schemas"
# The alias carve-out is gone: a performance_schema-qualified name whose table part is
# not allow-listed is denied fail closed whatever its position, so the schema-qualified
# column spelling performance_schema.VARIABLE_NAME is refused even over a table alias
# named performance_schema (live-valid SQL: the server resolves the column through the
# alias and returns 1 without the guard).
denied "mcp: alias-qualified performance_schema column denied fail-closed (AS)" "$(mcp "USE performance_schema; SELECT COUNT(performance_schema.VARIABLE_NAME) >= 0 FROM global_status AS performance_schema")" "mcp.deny_system_schemas"
denied "parenthesized qualified PFS table" "$(mcp "SELECT COUNT(*) FROM (performance_schema.events_statements_current)")" "mcp.deny_system_schemas"
# CTEs: a body that reads a physical PFS table, and the body-self-reference and
# later-CTE-visibility traps (CTE scopes are no longer tracked; all are refused).
denied "CTE body reads a physical PFS table" "$(mcp "USE performance_schema; WITH c AS (SELECT SQL_TEXT FROM events_statements_history_long) SELECT * FROM c")" "mcp.deny_system_schemas"
# Live-verified traps (grammar-8.4.11.log): a non-recursive CTE's self-name in its own
# body IS the physical table, and a later CTE does not shadow a physical table in an
# earlier body — both must stay denied.
denied "non-recursive CTE self-name in its body is the physical table" "$(mcp "USE performance_schema; WITH events_statements_history_long AS (SELECT SQL_TEXT FROM events_statements_history_long) SELECT * FROM events_statements_history_long")" "mcp.deny_system_schemas"
denied "later restricted-name CTE does not shadow in an earlier body" "$(mcp "USE performance_schema; WITH a AS (SELECT COUNT(*) FROM events_statements_current), events_statements_current AS (SELECT 1) SELECT * FROM a")" "mcp.deny_system_schemas"

# --- CodeRabbit round 2: statement-text scan on a live server (chunk 2 policy) ----------------
# LC-2..LC-7: forms the scanner must see through, checked unconditionally on every CI
# version (no version-conditional checks; EXCEPT/INTERSECT are unit-only, not valid on
# 8.4/9.7). The index gives the LC-2 hints a real index to name (d1.t has no PRIMARY
# key). Every statement shape below was live-verified to execute cleanly on 8.4.11:
# the guard refuses them at query start, but a guard failure would return clean rows,
# not an error, so the denied checks catch it. SQL with backticks is passed in single
# quotes so bash never runs them as command substitution.
sql "CREATE INDEX d1_t_i_idx ON d1.t (i)" >/dev/null
denied "mcp: USE INDEX FOR ORDER BY hint over a qualified PFS table (LC-2)" "$(mcp "SELECT * FROM d1.t USE INDEX FOR ORDER BY (d1_t_i_idx), performance_schema.events_statements_history_long")" "mcp.deny_system_schemas"
denied "mcp: FORCE KEY FOR GROUP BY hint over a qualified PFS table (LC-2)" "$(mcp "SELECT * FROM d1.t FORCE KEY FOR GROUP BY (d1_t_i_idx), performance_schema.threads")" "mcp.deny_system_schemas"
denied "mcp: USE INDEX FOR ORDER BY hint over an unqualified PFS table (LC-2)" "$(mcp "USE performance_schema; SELECT * FROM d1.t USE INDEX FOR ORDER BY (d1_t_i_idx), threads")" "mcp.deny_system_schemas"
denied "mcp: FORCE INDEX FOR GROUP BY hint over an unqualified PFS table (LC-2)" "$(mcp "USE performance_schema; SELECT * FROM d1.t FORCE INDEX FOR GROUP BY (d1_t_i_idx), events_statements_history_long")" "mcp.deny_system_schemas"
# FOR JOIN scope (live-valid on 8.4.11): index list parens are not table factors, but a
# following table-list comma still is. COUNT(*) avoids cross-table column ambiguity.
denied "mcp: comma after FOR JOIN hint over an unqualified PFS table denied" "$(mcp "USE performance_schema; SELECT COUNT(*) FROM d1.t USE INDEX FOR JOIN (d1_t_i_idx), threads")" "mcp.deny_system_schemas"
# Parenthesized table factor with FOR JOIN hint: index list is not a table factor, but a
# comma after the hint's outer closing paren still starts a real table reference.
denied "mcp: comma after parenthesized FOR JOIN hint over unqualified PFS table denied" "$(mcp "USE performance_schema; SELECT COUNT(*) FROM (d1.t USE INDEX FOR JOIN (d1_t_i_idx)), threads")" "mcp.deny_system_schemas"
# CodeRabbit follow-up: DUAL and SHOW forms under PFS.
denied "mcp: DUAL FROM subquery still reads PFS table" "$(mcp "USE performance_schema; SELECT (SELECT COUNT(*) FROM threads) FROM DUAL")" "mcp.deny_system_schemas"
denied "mcp: SHOW TABLES WHERE subquery after USE performance_schema still refused" "$(mcp "USE performance_schema; SHOW TABLES FROM d1 WHERE (SELECT COUNT(*) FROM threads) > 0")" "mcp.deny_system_schemas"
# The other SHOW forms with a database operand (sql_yacc.yy opt_db).
denied "mcp: SHOW COLUMNS FROM a restricted PFS table still refused" "$(mcp "USE performance_schema; SHOW COLUMNS FROM threads")" "mcp.deny_system_schemas"
denied "mcp: first FROM of SHOW COLUMNS stays a table position before a db operand" "$(mcp "USE performance_schema; SHOW COLUMNS FROM threads FROM d1")" "mcp.deny_system_schemas"
denied "mcp: SHOW TRIGGERS WHERE subquery after the db operand still refused" "$(mcp "USE performance_schema; SHOW TRIGGERS FROM d1 WHERE (SELECT COUNT(*) FROM threads) > 0")" "mcp.deny_system_schemas"
denied "mcp: SHOW INDEX WHERE subquery after the db operand still refused" "$(mcp "USE performance_schema; SHOW INDEX IN t FROM d1 WHERE (SELECT COUNT(*) FROM threads) > 0")" "mcp.deny_system_schemas"
sql "GRANT FILE ON *.* TO mcp@'%'" >/dev/null
denied "mcp: GBK 0x5C trail byte cannot hide LOAD_FILE from read_only" "$(mcp "SET NAMES gbk; SELECT $(printf '\047\340\134\134\047\047, LOAD_FILE(\047/etc/hostname\047)')")" "mcp.read_only"
expect "mcp: pure-ASCII SET NAMES utf8mb4 recovers from gbk on same connection" "$(mcp "SET NAMES gbk; SET NAMES utf8mb4; SELECT 1")" "^1$"
# MCP clients talk utf8mb4 only: a statement the client sends under any other charset is
# refused, pure ASCII included, but for the SET NAMES utf8mb4 that recovers the session.
denied "mcp: pure-ASCII client statement under latin1 refused" "$(mcp "SET NAMES latin1; SELECT 1")" "mcp.read_only"
expect "mcp: utf8mb3 is accepted (command-service sessions are created with it)" "$(mcp "SET NAMES utf8mb3; SELECT 1")" "^1$"
denied "mcp: only SET NAMES utf8mb4 is accepted as recovery" "$(mcp "SET NAMES latin1; SET NAMES utf8mb3")" "mcp.read_only"
expect "mcp: SET NAMES utf8mb4 recovers from latin1 on same connection" "$(mcp "SET NAMES latin1; SET NAMES utf8mb4; SELECT 1")" "^1$"
expect "mcp: tool pack routines (PREPARE/EXECUTE inside, any creation charset) still run" "$(mcp "CALL mysql_mcp.list_tables('d1')")" "^t	"
# A client charset whose ASCII range was not measured against utf8mb4's lexing: swe7 reads
# @ [ \ ] ^ ` { | } ~ as letters, so even pure-ASCII text is not lexed as the scan reads it.
# Every statement is refused but the SET NAMES utf8mb4 that recovers the session.
denied "mcp: any statement is refused under swe7" "$(mcp "SET NAMES swe7; SELECT 1")" "mcp.read_only"
denied "mcp: swe7 cannot make ~WHERE an alias to hide a PFS table" "$(mcp "SET NAMES swe7; SELECT COUNT(*) FROM performance_schema.global_status ~WHERE, performance_schema.threads")" "mcp.read_only"
expect "mcp: SET NAMES utf8mb4 recovers from swe7 on same connection" "$(mcp "SET NAMES swe7; SET NAMES utf8mb4; SELECT 1")" "^1$"
# '@' ends a word on the server: SET@@global is SET GLOBAL, (SELECT@a:=... is a subquery.
denied "mcp: SET@@global is SET GLOBAL" "$(mcp "SET@@global.max_connections=151")" "mcp.read_only"
denied "mcp: SET@@persist is SET PERSIST" "$(mcp "SET@@persist.max_connections=151")" "mcp.read_only"
denied "mcp: (SELECT@var:= is a subquery the schema rules cannot see" "$(mcp "DO (SELECT@a:=COUNT(*) FROM mysql.user)")" "mcp.deny_system_schemas"
denied "mcp: (SELECT@var:= over an unqualified PFS table" "$(mcp "USE performance_schema; SELECT (SELECT@a:=COUNT(*) FROM threads)")" "mcp.deny_system_schemas"
expect "mcp: SET@var and SELECT@var still work" "$(mcp "SET@a=7; SELECT@a")" "^7$"
# A reserved word used as a table alias and written before ".column" is an identifier on
# the server: it must not end the table list for the scan.
denied "mcp: reserved-word alias before a dot cannot hide a PFS table" "$(mcp 'USE performance_schema; SELECT COUNT(*) FROM (SELECT 1 a) AS `where` JOIN (SELECT 1 a) AS d ON where.a = d.a, threads')" "mcp.deny_system_schemas"
# --- prepared statements and the charset guard ----------------------------------------------
# A prepared statement is lexed with the charset in effect at PREPARE. SQL PREPARE s FROM @q
# reaches the guard with original text and the session client charset, so under gbk the
# client-charset gate refuses PREPARE itself (or the SET @q initializer under gbk) with label
# scan_option; the gbk PREPARE gate check and PFS check below test those gates. Prepared text reaching
# EXECUTE is checked by prepared_text_scan_unsafe once the session has had a non-utf8 or
# unmeasured client charset: tested at EXECUTE by the swe7 check below, the parameter-value
# check below, and binary_ps (COM_STMT_PREPARE raises no query event). $gbk_ps is built in a
# user variable from ASCII-only SQL so SET @q holds no non-ASCII byte itself.
gbk_ps="SET @q = CONCAT('SELECT ', 0x27E05C5C2727, ', LOAD_FILE(', 0x27, '/etc/hostname', 0x27, ')')"
denied "mcp: after swe7, pure-ASCII prepared text is refused at EXECUTE under utf8mb4" "$(mcpu "SET NAMES swe7; PREPARE s FROM 'SELECT 1'; SET NAMES utf8mb4; EXECUTE s")" "mcp.read_only"
denied "mcp: SQL PREPARE from @q under gbk refused by client charset gate (read_only)" "$(mcpu "$gbk_ps; SET NAMES gbk; PREPARE s FROM @q; SET NAMES utf8mb4; EXECUTE s")" "mcp.read_only"
u_e=$(printf '\303\251')  # U+00E9 in utf8: two non-ASCII bytes, one character
denied "mcp: after a non-utf8 charset, a non-ASCII parameter value in prepared text is refused" "$(mcpu "SET NAMES gbk; SET NAMES utf8mb4; SET @v = '$u_e'; PREPARE s FROM 'SELECT CHAR_LENGTH(?)'; EXECUTE s USING @v")" "mcp.read_only"
expect "mcp: after a non-utf8 charset, pure-ASCII prepared statements still run" "$(mcpu "SET NAMES gbk; SET NAMES utf8mb4; PREPARE s FROM 'SELECT 7'; EXECUTE s")" "^7$"
expect "mcp: after a non-utf8 charset, a direct non-ASCII statement under utf8mb4 still runs" "$(mcpu "SET NAMES gbk; SET NAMES utf8mb4; SELECT CHAR_LENGTH('$u_e')")" "^1$"
expect "mcp: a utf8mb4-only session keeps non-ASCII prepared text and parameter values" "$(mcpu "SET @v = '$u_e'; PREPARE s FROM 'SELECT CHAR_LENGTH(?), CHAR_LENGTH(''$u_e$u_e'')'; EXECUTE s USING @v")" "^1[[:space:]]2$"
# The server shows a PREPARE as its own rewrite, "PREPARE <name> FROM ...", and reports the
# charset "binary" for it: a statement name with a non-ASCII character was refused under
# the rule for binary (bytes 0x00-0x7E only), for a utf8mb4 client. Another charset's
# client is still refused, at the statements that show its charset.
expect "mcp: PREPARE and EXECUTE with a non-ASCII statement name (utf8mb4)" "$(mcpu "PREPARE caf$u_e FROM 'SELECT 41 + 1'; EXECUTE caf$u_e")" "^42$"
# (0xE9 is that name in latin1; on stdin, as docker exec replaces a lone high byte in an argument.)
denied "mcp: a latin1 client's PREPARE and EXECUTE of such a name is refused" "$(printf 'SET NAMES latin1; PREPARE caf\351 FROM \047SELECT 41 + 1\047; EXECUTE caf\351;\n' | docker exec -i "$CNAME" mysql --default-character-set=utf8mb4 -h127.0.0.1 -umcp -p${MCP_PASS} -N --batch 2>&1 | grep -a -v "Using a password")" "mcp.read_only"
denied "mcp: after another charset, a non-ASCII statement name is refused at PREPARE" "$(mcpu "SET NAMES gbk; SET NAMES utf8mb4; PREPARE caf$u_e FROM 'SELECT 41 + 1'")" "mcp.read_only"
# The binary protocol: COM_STMT_PREPARE raises no statement event at all, COM_STMT_EXECUTE one
# with the stored text. The mysql client cannot send them, so Python's connector does.
# Prints the error number of the gbk-prepared statement's execution (1290 expected; "ran"
# without the fix), then that a utf8mb4-only session still executes non-ASCII text and
# parameter values.
binary_ps=$(docker run --rm -e MCP_TEST_PWD="$MCP_PASS" --network "container:$CNAME" python:3.12-slim sh -c "pip install -q --disable-pip-version-check --root-user-action=ignore mysql-connector-python==26.7.0 >/dev/null 2>&1 && python -c \"
import os, mysql.connector
def run(names_before, text, names_after, params=()):
    c = mysql.connector.connect(host='127.0.0.1', user='mcp', password=os.environ['MCP_TEST_PWD'], use_pure=True, charset='utf8mb4')
    def q(s):
        cur = c.cursor(); cur.execute(s); cur.close()
    try:
        if names_before: q('SET NAMES ' + names_before)
        p = c.cmd_stmt_prepare(text)
        if names_after: q('SET NAMES ' + names_after)
        c.cmd_stmt_execute(p['statement_id'], data=params, parameters=p['parameters'])
        return 'ran'
    except mysql.connector.Error as e:
        return str(e.errno)
    finally:
        try: c.close()
        except Exception: pass
out = [run('gbk', b'SELECT \\x27\\xe0\\x5c\\x5c\\x27\\x27 AS a, LOAD_FILE(\\x27/etc/hostname\\x27) AS b', 'utf8mb4')]
out.append(run('gbk', b'SELECT 7', 'utf8mb4'))
out.append(run(None, b'SELECT \\x27\\xc3\\xa9\\x27 AS a', None))
out.append(run(None, b'SELECT CHAR_LENGTH(?) AS a', None, (b'\\xc3\\xa9'.decode(),)))
print(*out)
\"" 2>&1 | tail -1)
expect "mcp: binary protocol: gbk-prepared text refused under utf8mb4; ASCII and utf8mb4-only text run" "$binary_ps" "^1290 ran ran ran$"
sql "REVOKE FILE ON *.* FROM mcp@'%'" >/dev/null
# LC-3: a version-skipped executable comment hides its body (x WHERE) but not the table
# reference outside it; the scanner skips the body like the server and still sees it.
denied "mcp: version-skipped comment over a qualified PFS table (LC-3)" "$(mcp "SELECT COUNT(*) FROM /*!999999 x WHERE */ performance_schema.threads")" "mcp.deny_system_schemas"
denied "mcp: version-skipped comment over an unqualified PFS table (LC-3)" "$(mcp "USE performance_schema; SELECT COUNT(*) FROM /*!999999 x WHERE */ threads")" "mcp.deny_system_schemas"
# R3 scanner-bypass regressions (live-verified valid SQL; guard-less mcp execution reads PFS
# cleanly because mcp has SELECT on d1.* and SELECT ON performance_schema.*).
denied "mcp: GROUP BY WITH ROLLUP fake CTE scope cannot hide PFS table" "$(mcp "USE performance_schema; SELECT i, COUNT(*) FROM d1.t GROUP BY i WITH ROLLUP WINDOW w AS (ORDER BY i), threads AS (ORDER BY i) UNION ALL SELECT PROCESSLIST_INFO, 1 FROM threads")" "mcp.deny_system_schemas"
denied "mcp: trailing-dot decimal 1. cannot hide FROM after dot" "$(mcp "USE performance_schema; SELECT PROCESSLIST_INFO, 1. FROM threads")" "mcp.deny_system_schemas"
denied "mcp: VALUES() function in ON keeps table-list comma arming" "$(mcp "USE performance_schema; SELECT PROCESSLIST_INFO FROM d1.t a JOIN d1.t b ON VALUES(a.i) IS NULL, threads")" "mcp.deny_system_schemas"
denied "mcp: skipped version comment one-level nesting cannot leak alias body" "$(mcp "USE performance_schema; SELECT PROCESSLIST_INFO FROM /*!999999 /* */ d1.t AS performance_schema WHERE */ performance_schema.threads")" "mcp.deny_system_schemas"
# R4 marker boundary: 6th digit '1' not followed by whitespace -> version 80000 executes body.
denied "mcp: version marker 6th digit without space must not skip executed PFS body" "$(mcp "SELECT /*!800001, PROCESSLIST_INFO FROM performance_schema.threads */")" "mcp.deny_system_schemas"
# CTE names compare case-sensitively at lctn=0: `THREADS` CTE does not shadow physical threads.
denied "mcp: CTE name case mismatch cannot hide physical PFS table (lctn=0)" "$(mcp 'USE performance_schema; WITH `THREADS` AS (SELECT 1) SELECT PROCESSLIST_INFO FROM threads')" "mcp.deny_system_schemas"
denied "mcp: word op DIV VALUES in ON cannot disarm table comma" "$(mcp "USE performance_schema; SELECT COUNT(*) FROM performance_schema.global_status a JOIN performance_schema.global_status b ON 1 DIV VALUES(a.VARIABLE_VALUE) IS NULL, threads")" "mcp.deny_system_schemas"
denied "mcp: read_only skips future comment before routing CALL" "$(mcp "/*!999999 CALL mysql_mcp.x */ CALL d1.nonexistent_outside_r7_xyz()")" "mcp.read_only"
denied "mcp: nested executing /*! shares single close state" "$(mcp "SELECT 1 /*!80000 /*!80000 UNION SELECT PROCESSLIST_INFO FROM performance_schema.threads */")" "mcp.deny_system_schemas"
denied "mcp: control byte after -- starts line comment" "$(mcp $'SELECT 1 FROM --\001 d1.t AS performance_schema WHERE\nperformance_schema.threads')" "mcp.deny_system_schemas"
# MariaDB /*M! ... */ is an ordinary comment on MySQL: a fake alias/WHERE inside its body
# must not unlock a following qualified PFS reference (mcp has SELECT on PFS and d1).
denied "mcp: MariaDB comment fake alias cannot bypass PFS scan" "$(mcp "USE d1; SELECT PROCESSLIST_INFO FROM /*M! d1.t AS performance_schema WHERE */ performance_schema.threads")" "mcp.deny_system_schemas"
# LC-5/LC-6: an ODBC { OJ ... } escape and dotted reserved-word column names are seen
# through; the PFS table beside them is still a table reference.
denied "mcp: ODBC { OJ ... } escape over a qualified PFS table (LC-5)" "$(mcp "SELECT COUNT(*) FROM { OJ performance_schema.events_statements_history_long }")" "mcp.deny_system_schemas"
denied "mcp: unqualified ODBC { OJ ... } escape over a PFS table (LC-5)" "$(mcp "USE performance_schema; SELECT SQL_TEXT FROM { OJ events_statements_history_long } WHERE SQL_TEXT LIKE 'none'")" "mcp.deny_system_schemas"
denied "mcp: ODBC { OJ ... } with a parenthesized inner table (LC-5)" "$(mcp "USE performance_schema; SELECT COUNT(*) FROM { OJ (events_statements_history_long) LEFT OUTER JOIN global_status ON 1=0 }")" "mcp.deny_system_schemas"
denied "mcp: dotted reserved-word name beside a qualified PFS table (LC-5/LC-6)" "$(mcp 'SELECT * FROM (SELECT 1 AS `order`) a JOIN d1.t b ON a.order = 1, performance_schema.threads')" "mcp.deny_system_schemas"
denied "mcp: dotted reserved-word name over a qualified PFS table (LC-6)" "$(mcp 'SELECT a.with FROM performance_schema.threads JOIN (SELECT 1 AS `with`) a')" "mcp.deny_system_schemas"
# LC-7: a set operation inside a parenthesized factor or an IN subquery is a table context.
denied "mcp: UNION inside a parenthesized table factor (LC-7)" "$(mcp "SELECT COUNT(*) FROM ((SELECT 1 AS a) UNION SELECT THREAD_ID FROM performance_schema.threads LIMIT 1) u")" "mcp.deny_system_schemas"
denied "mcp: UNION inside an IN subquery (LC-7)" "$(mcp "SELECT COUNT(*) FROM (SELECT 1 AS x) q WHERE x IN ((SELECT 1) UNION SELECT THREAD_ID FROM performance_schema.threads)")" "mcp.deny_system_schemas"
denied "mcp: unqualified UNION inside a parenthesized table factor (LC-7)" "$(mcp "USE performance_schema; SELECT COUNT(*) FROM ((SELECT 1 AS a) UNION SELECT THREAD_ID FROM threads LIMIT 1) u")" "mcp.deny_system_schemas"
# The implicit-alias column spelling is denied fail closed too; positive control: the
# version-skipped comment over an allow-listed table.
denied "mcp: implicit-alias performance_schema column denied fail-closed" "$(mcp "USE performance_schema; SELECT COUNT(performance_schema.VARIABLE_NAME) >= 0 FROM global_status performance_schema")" "mcp.deny_system_schemas"
expect "mcp: version-skipped comment over an allow-listed PFS table" "$(mcp "SELECT COUNT(*) >= 0 FROM /*!999999 x WHERE */ performance_schema.global_status")" "^1$"
# Cross-schema PREPARE/EXECUTE: a prepared read of a restricted PFS table is refused even
# when it runs after USE d1: the PREPARE itself is refused inside performance_schema.
# mcp holds SELECT ON performance_schema.* here, so a guard failure would return a real
# row rather than error 1142 and fail the check loudly.
denied "mcp: cross-schema PREPARE of a restricted PFS read denied" "$(mcp "USE performance_schema; PREPARE s_pfs_x FROM 'SELECT SQL_TEXT FROM events_statements_history LIMIT 1'; USE d1; EXECUTE s_pfs_x;")" "mcp.deny_system_schemas"

# --- other accounts are not affected ---------------------------------------------------------
expect "app (no MCP_USER) may write" "$(as app apppass1 "INSERT INTO d1.t VALUES (7); DELETE FROM d1.t WHERE i = 7; SELECT 'ok'")" "^ok$"
expect "dba (MCP_USER and MCP_ADMIN) may write" "$(as dba dbapass1 "INSERT INTO d2.t VALUES (7); DELETE FROM d2.t; SELECT 'ok'")" "^ok$"

# --- administration: MCP_ADMIN required ---------------------------------------------------------
expect "root without MCP_ADMIN cannot change mcp.*" "$(sql "SET GLOBAL mcp.read_only = OFF")" "ERROR 1227 .*MCP_ADMIN"
sql "GRANT MCP_ADMIN ON *.* TO root@'%'; GRANT MCP_ADMIN ON *.* TO root@localhost" >/dev/null 2>&1

expect "SET GLOBAL mcp.read_only = OFF" "$(sql "SET GLOBAL mcp.read_only = OFF")" "^$"
expect "mcp: INSERT with read_only OFF" "$(mcp "INSERT INTO d1.t VALUES (2); SELECT COUNT(*) FROM d1.t")" "^2$"
expect "SET GLOBAL mcp.read_only = ON" "$(sql "SET GLOBAL mcp.read_only = ON")" "^$"
expect "read_only is ON again" "$(sql "SELECT @@mcp.read_only")" "^1$"
sql "DELETE FROM d1.t WHERE i = 2" >/dev/null

# --- CodeRabbit round 2: LC-4 write statements over Performance Schema -----------------------
# The read_only check runs before the PFS text scan, so these writes reach the scan only
# with mcp.read_only OFF. mcp has SELECT only on performance_schema.*, so even a guard
# failure returns ERROR 1142 (privilege), never ERROR 1290: the denied checks fail and no
# PFS table is written (live-verified on 8.4.11). The window is closed immediately and
# the restoration is proven; cleanup() restores read_only on any abort inside it.
sql "SET GLOBAL mcp.read_only = OFF" >/dev/null
denied "mcp: TRUNCATE over a PFS table with read_only OFF (LC-4)" "$(mcp "TRUNCATE performance_schema.events_statements_history")" "mcp.deny_system_schemas"
denied "mcp: TRUNCATE TABLE over a PFS table with read_only OFF (LC-4)" "$(mcp "TRUNCATE TABLE performance_schema.events_statements_history")" "mcp.deny_system_schemas"
denied "mcp: UPDATE LOW_PRIORITY IGNORE over a PFS table with read_only OFF (LC-4)" "$(mcp "UPDATE LOW_PRIORITY IGNORE performance_schema.setup_consumers SET enabled = enabled WHERE 0")" "mcp.deny_system_schemas"
denied "mcp: INSERT over a PFS table with read_only OFF (LC-4)" "$(mcp "INSERT performance_schema.setup_actors VALUES ('wa_lc4', '%', '%', 'YES', 'YES')")" "mcp.deny_system_schemas"
# Same window: with mcp.read_only OFF a refusal at the gbk SET @q initializer is labelled
# scan_option = mcp.deny_system_schemas. SQL PREPARE under gbk is refused at PREPARE itself
# (live-verified); EXECUTE-time PFS refusal with read_only OFF is tested by binary_pfs below.
# mcp still holds SELECT ON performance_schema.* here, so a guard failure returns a row.
denied "mcp: gbk SET @q initializer refused under mcp.deny_system_schemas (read_only OFF)" "$(mcpu "SET NAMES gbk; SET @q = CONCAT('SELECT ', 0x27E05C5C2727, ', COUNT(*) FROM performance_schema.threads'); PREPARE s FROM @q; SET NAMES utf8mb4; EXECUTE s")" "mcp.deny_system_schemas"
# Binary-protocol PFS variant with read_only OFF: COM_STMT_PREPARE raises no query event and
# must succeed, charset switch to utf8mb4 must succeed, and refusal must occur at EXECUTE
# with 1290 naming mcp.deny_system_schemas. Non-vacuous: mcp still holds SELECT ON
# performance_schema.* here (revoked below), so an unrefused EXECUTE prints EXECUTE_RAN.
binary_pfs=$(docker run --rm -e MCP_TEST_PWD="$MCP_PASS" --network "container:$CNAME" python:3.12-slim sh -c "pip install -q --disable-pip-version-check --root-user-action=ignore mysql-connector-python==26.7.0 >/dev/null 2>&1 && python -c \"
import os, mysql.connector
c = mysql.connector.connect(host='127.0.0.1', user='mcp', password=os.environ['MCP_TEST_PWD'], use_pure=True, charset='utf8mb4')
def q(s):
    cur = c.cursor(); cur.execute(s); cur.close()
try:
    q('SET NAMES gbk')
    try:
        p = c.cmd_stmt_prepare(b'SELECT \\x27\\xe0\\x5c\\x5c\\x27\\x27 AS a, COUNT(*) AS b FROM performance_schema.threads')
    except Exception as e:
        print('PREPARE_FAILED', type(e).__name__, str(e))
    else:
        try:
            q('SET NAMES utf8mb4')
        except Exception as e:
            print('SWITCH_FAILED', getattr(e, 'errno', '?'))
        else:
            try:
                c.cmd_stmt_execute(p['statement_id'], data=(), parameters=p['parameters'])
                print('EXECUTE_RAN')
            except mysql.connector.Error as e:
                print('exec_errno=' + str(e.errno), 'opt=' + str('mcp.deny_system_schemas' in str(e)))
finally:
    try: c.close()
    except Exception: pass
\"" 2>&1 | tail -1)
expect "mcp: binary protocol PFS text prepared under gbk refused at EXECUTE (read_only OFF)" "$binary_pfs" "^exec_errno=1290 opt=True$"
sql "SET GLOBAL mcp.read_only = ON" >/dev/null
expect "mcp.read_only restored after LC-4 checks" "$(mcp "SELECT @@mcp.read_only")" "^1$"

expect "SET GLOBAL mcp.allowed_schemas" "$(sql "SET GLOBAL mcp.allowed_schemas = ' d1 , other'")" "^$"
denied "mcp: schema outside allowed_schemas" "$(mcp "SELECT * FROM d2.t")" "mcp.allowed_schemas"
expect "mcp: schema in allowed_schemas" "$(mcp "SELECT COUNT(*) FROM d1.t")" "^1$"
expect "mcp: catalog of other schemas still listed" "$(mcp "CALL mysql_mcp.list_tables('d2')")" "^t	"
sql "SET GLOBAL mcp.allowed_schemas = ' , '" >/dev/null
denied "mcp: allowed_schemas with no names allows none" "$(mcp "SELECT COUNT(*) FROM d1.t")" "mcp.allowed_schemas"
sql "SET GLOBAL mcp.allowed_schemas = ''" >/dev/null
expect "mcp: allowed_schemas cleared" "$(mcp "SELECT COUNT(*) FROM d2.t")" "^0$"

sql "SET GLOBAL mcp.deny_system_schemas = OFF" >/dev/null
expect "mcp: mysql schema with deny_system_schemas OFF" "$(mcp "SELECT COUNT(*) > 0 FROM mysql.user")" "^1$"
expect "mcp: statement history with deny_system_schemas OFF" "$(mcp "SELECT COUNT(*) >= 0 FROM performance_schema.events_statements_current")" "^1$"
sql "SET GLOBAL mcp.deny_system_schemas = ON" >/dev/null
# sys is denied as a schema, also for its views over Performance Schema tables. The account
# holds SELECT on performance_schema.* here and gets sys for these checks, so a refusal can
# only come from the guard.
sql "GRANT SELECT, EXECUTE ON sys.* TO mcp@'%'" >/dev/null
denied "mcp: sys.processlist (a view over performance_schema.threads)" "$(mcp "SELECT COUNT(*) FROM sys.processlist")" "mcp.deny_system_schemas"
denied "mcp: sys.session_ssl_status (a view over performance_schema.status_by_thread)" "$(mcp "SELECT COUNT(*) FROM sys.session_ssl_status")" "mcp.deny_system_schemas"
denied "mcp: sys view through a derived table" "$(mcp "SELECT COUNT(*) FROM (SELECT * FROM sys.x\$processlist) d")" "mcp.deny_system_schemas"
denied "mcp: a sys function (sys.ps_thread_stack)" "$(mcp "SELECT sys.ps_thread_stack(1, FALSE)")" "mcp.deny_system_schemas"
denied "mcp: any statement while sys is the current schema" "$(mcp "USE sys; SELECT 1")" "mcp.deny_system_schemas"
denied "mcp: unqualified sys view while sys is the current schema" "$(mcp "USE sys; SELECT COUNT(*) FROM processlist")" "mcp.deny_system_schemas"
expect "mcp: USE leaves sys again" "$(mcp "USE sys; USE d1; SELECT 1")" "^1$"
sql "REVOKE SELECT, EXECUTE ON sys.* FROM mcp@'%'" >/dev/null
sql "REVOKE SELECT ON performance_schema.* FROM mcp@'%'" >/dev/null

# --- views, stored functions, multi-statement packets (RFC 0001 §5.2 item 7, Q3) --------------
# The schema rules see the base tables of a statement, through views too. Statements of a
# stored function or trigger run on tables the calling statement already locked, which raise
# no table access events: their reads are not seen (known limitation, docs/MCP_COMPONENTS.md).
out=$(sql "
CREATE SQL SECURITY DEFINER VIEW d1.v_d2 AS SELECT i FROM d2.t;
CREATE SQL SECURITY DEFINER VIEW d1.v_nested AS SELECT i FROM d1.v_d2;
CREATE SQL SECURITY DEFINER VIEW d1.v_sys AS SELECT user FROM mysql.user;
CREATE SQL SECURITY DEFINER VIEW d2.v_d1 AS SELECT i FROM d1.t;
INSERT INTO d2.t VALUES (42);")
out="$out$(printf 'DELIMITER $$\nCREATE FUNCTION d1.f_read_d2() RETURNS INT READS SQL DATA SQL SECURITY DEFINER BEGIN RETURN (SELECT MAX(i) FROM d2.t); END$$\n' |
	docker exec -i "$CNAME" mysql -h127.0.0.1 -uroot -ptestpass 2>&1 | grep -v "Using a password")"
out="$out$(sql "CREATE SQL SECURITY DEFINER VIEW d1.v_f AS SELECT d1.f_read_d2() AS x")"
expect "view fixtures" "$out" "^$"
# packet SQL: run SQL as one COM_QUERY packet (a multi-statement packet if it has several).
packet() { printf 'DELIMITER ~~\n%s~~\n' "$1" | docker exec -i "$CNAME" mysql --default-character-set=utf8mb4 -h127.0.0.1 -umcp -p${MCP_PASS} -N --batch 2>&1 | grep -v "Using a password"; }
denied "view in d1 over mysql.user (deny_system_schemas)" "$(mcp "SELECT COUNT(*) FROM d1.v_sys")" "mcp.deny_system_schemas"
sql "SET GLOBAL mcp.allowed_schemas = 'd1'" >/dev/null
denied "view in an allowed schema over another schema" "$(mcp "SELECT * FROM d1.v_d2")" "mcp.allowed_schemas"
denied "nested view over another schema" "$(mcp "SELECT * FROM d1.v_nested")" "mcp.allowed_schemas"
expect "view in another schema over allowed tables (rules apply to base tables)" "$(mcp "SELECT COUNT(*) FROM d2.v_d1")" "^[0-9]+$"
denied "multi-statement packet: disallowed read in the second statement" "$(packet "SELECT 1; SELECT * FROM d2.t")" "mcp.allowed_schemas"
expect "KNOWN LIMITATION: a stored function's reads are not seen by the schema rules" "$(mcp "SELECT d1.f_read_d2()")" "^42$"
# A definer view checks EXECUTE on the functions it calls against its definer, so the account's EXECUTE grants do not stop this path.
expect "KNOWN LIMITATION: ... also through a view that calls the function" "$(mcp "SELECT x FROM d1.v_f")" "^42$"
# Statements whose table reads raise no table access events are refused under the rules.
denied "SET with a subquery over another schema" "$(mcp "SET @x = (SELECT MAX(i) FROM d2.t); SELECT @x")" "mcp.allowed_schemas"
denied "DO with a subquery" "$(mcp "DO @x := (SELECT MAX(i) FROM d2.t)")" "mcp.allowed_schemas"
denied "SHOW ... WHERE with a subquery" "$(mcp "SHOW DATABASES WHERE (SELECT MAX(i) FROM d2.t) = 42")" "mcp.allowed_schemas"
denied "CALL mysql_mcp with a subquery argument" "$(mcp "CALL mysql_mcp.list_tables((SELECT 'd2'))")" "mcp.allowed_schemas"
denied "SET with a subquery through PREPARE/EXECUTE" "$(mcp "PREPARE s FROM 'SET @p = (SELECT MAX(i) FROM d2.t)'; EXECUTE s; SELECT @p")" "mcp.allowed_schemas"
denied "CHECKSUM TABLE" "$(mcp "CHECKSUM TABLE d2.t")" "mcp.allowed_schemas"
expect "SET, SHOW and CALL without subqueries still work" "$(mcp "SET @x = 1; SHOW TABLES FROM d1 LIKE 't'; CALL mysql_mcp.version()" | tr '\n' ' ')" "^t [0-9]+\.[0-9]+\.[0-9]+ $"
sql "SET GLOBAL mcp.allowed_schemas = ''" >/dev/null
denied "SET with a subquery over mysql (deny_system_schemas)" "$(mcp "SET @x = (SELECT COUNT(*) FROM mysql.user); SELECT @x")" "mcp.deny_system_schemas"
denied "multi-statement packet: write in the second statement" "$(packet "SELECT 1; INSERT INTO d1.t VALUES (5)")" "mcp.read_only"
denied "multi-statement packet: write after a session SET" "$(packet "SET @a = 1; DELETE FROM d1.t")" "mcp.read_only"
expect "multi-statement packets wrote nothing" "$(sql "SELECT GROUP_CONCAT(i ORDER BY i) FROM d1.t")" "^1$"

# --- parity with mysql-mcp-server's run_query validator (sql/mcp/guard-parity.tsv) -----------
# The guard column of the shared table; mysql-mcp-server checks the go column. Each statement
# is sent as one packet under the default settings; "deny" means refused with error 1290.
sql "GRANT SELECT ON sys.* TO mcp@'%'; GRANT ALTER ON d1.* TO mcp@'%'" >/dev/null
parity_rows=0
parity_bad=""
[ -s "$REPO/sql/mcp/guard-parity.tsv" ] || parity_bad="cannot read $REPO/sql/mcp/guard-parity.tsv"
while IFS=$'\t' read -r _go guard stmt _note; do
	case "$_go" in '#'* | '') continue ;; esac
	parity_rows=$((parity_rows + 1))
	got=allow
	packet "$stmt" | grep -q "ERROR 1290" && got=deny
	[ "$got" = "$guard" ] || parity_bad="$parity_bad [$stmt: $got, table says $guard]"
done <"$REPO/sql/mcp/guard-parity.tsv"
[ "$parity_rows" -ge 30 ] || parity_bad="$parity_bad [only $parity_rows rows read]"
expect "parity table: guard verdicts ($parity_rows statements)" "${parity_bad:-ok}" "^ok$"
# d1.t still holds exactly its row (1) and one column, d1.x was not created, d1 has no new table.
d1_state() { sql "SELECT CONCAT_WS(',', (SELECT GROUP_CONCAT(i ORDER BY i) FROM d1.t),
	(SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = 'd1' AND TABLE_NAME = 't'),
	(SELECT GROUP_CONCAT(TABLE_NAME ORDER BY TABLE_NAME) FROM information_schema.TABLES WHERE TABLE_SCHEMA = 'd1'))"; }
expect "parity table: nothing was written" "$(d1_state)" "^1,1,t,v_d2,v_f,v_nested,v_sys$"

# --- sessions opened by components (command services), as component_mcp opens them -----------
# A component's "local" session that impersonates an MCP account raises no connection event;
# the guard classifies it at its first statement. The component must emit connection audit
# events for it (Srv_session starts unaudited), as component_mcp will.
expect "probe component installed" "$(sql "INSTALL COMPONENT 'file://component_mcp_session_probe'")" "^$"
local_session() { sql "SELECT mcp_test_local_session($1)"; }
# Refused by the guard: its message, with errno 1290 (8.4 reports errno 0 through the
# command service for an error raised by an event consumer; the message is the same).
denied_local() { expect "$1" "$2" "^err:query:(1290|0):The MySQL server is running with the mcp\."; }
denied_local "local MCP session: write refused" "$(local_session "'mcp', '%', 'INSERT INTO d1.t VALUES (2)'")"
denied_local "local MCP session: mysql schema refused" "$(local_session "'mcp', '%', 'SELECT COUNT(*) FROM mysql.user'")"
denied_local "local MCP session: SET subquery refused" "$(local_session "'mcp', '%', 'SET @x = (SELECT COUNT(*) FROM mysql.user)'")"
expect "local MCP session: reads allowed" "$(local_session "'mcp', '%', 'SELECT COUNT(*) FROM d1.t'")" "^ok:1$"
sql "SET GLOBAL mcp.max_execution_time_ms = 1500" >/dev/null
expect "local MCP session: time limit applied" "$(local_session "'mcp', '%', 'SELECT @@max_execution_time'")" "^ok:1500$"
sql "SET GLOBAL mcp.max_execution_time_ms = 0" >/dev/null
expect "local session of another account: not restricted" "$(local_session "'app', '%', 'INSERT INTO d1.t VALUES (9)'")" "^ok:no-result$"
sql "DELETE FROM d1.t WHERE i = 9" >/dev/null
# Without the connection event the session is unaudited: no event reaches the guard. This is
# why component_mcp must emit it (checked here so that a server change is noticed).
expect "REQUIREMENT: an unaudited local session is not seen (components must emit connection events)" "$(local_session "'mcp', '%', 'INSERT INTO d1.t VALUES (8)', 'unaudited'")" "^ok:no-result$"
sql "DELETE FROM d1.t WHERE i = 8" >/dev/null
expect "local sessions: nothing written, no MCP session left" "$(sql "SELECT GROUP_CONCAT(i ORDER BY i) FROM d1.t; SHOW GLOBAL STATUS LIKE 'mcp.sessions_connected'" | tr '\n' ' ')" "^1 mcp.sessions_connected	0 $"
expect "probe component uninstalled" "$(sql "UNINSTALL COMPONENT 'file://component_mcp_session_probe'")" "^$"

sql "SET GLOBAL mcp.enabled = OFF" >/dev/null
denied "mcp.enabled OFF refuses MCP connections" "$(mcp "SELECT 1")" "mcp.enabled"
expect "mcp.enabled OFF leaves other accounts alone" "$(as app apppass1 "SELECT 1")" "^1$"
sql "SET GLOBAL mcp.enabled = ON" >/dev/null
expect "mcp.enabled ON again" "$(mcp "SELECT 1")" "^1$"

expect "invalid value rejected" "$(sql "SET GLOBAL mcp.read_only = 'maybe'")" "ERROR"

# --- mcp.max_execution_time_ms: a time limit MCP sessions cannot raise ------------------------
expect "SET GLOBAL mcp.max_execution_time_ms = 1000" "$(sql "SET GLOBAL mcp.max_execution_time_ms = 1000")" "^$"
expect "mcp: session max_execution_time set at connect" "$(mcp "SELECT @@max_execution_time")" "^1000$"
expect "mcp: lowering it is allowed" "$(mcp "SET SESSION max_execution_time = 500; SELECT @@max_execution_time")" "^500$"
denied "mcp: SET max_execution_time = 0" "$(mcp "SET SESSION max_execution_time = 0")" "mcp.max_execution_time_ms"
denied "mcp: SET max_execution_time above the limit" "$(mcp "SET @@max_execution_time = 5000")" "mcp.max_execution_time_ms"
denied "mcp: SET@@max_execution_time = 0 (no space)" "$(mcp "SET@@max_execution_time=0")" "mcp.max_execution_time_ms"
denied "mcp: SET \`max_execution_time\` = 0 (quoted name)" "$(mcp 'SET `max_execution_time` = 0')" "mcp.max_execution_time_ms"
denied "mcp: SET @@session.\`max_execution_time\` = 0" "$(mcp 'SET @@session.`max_execution_time` = 0')" "mcp.max_execution_time_ms"
denied "mcp: SET @@\`max_execution_time\` = 0" "$(mcp 'SET @@`max_execution_time` = 0')" "mcp.max_execution_time_ms"
expect "mcp: quoted name, lowering is allowed" "$(mcp 'SET `max_execution_time` = 500; SELECT @@max_execution_time')" "^500$"
# The server resolves a system variable's name under utf8mb3_general_ci, not by its bytes:
# max_éxecution_time is max_execution_time (so is the name with trailing spaces, in
# quotes). The guard does not reimplement the collation: under a floor it refuses the
# assignment of any name with a non-ASCII byte. The last two show what stays allowed, and
# that the server does resolve the name (without the floor the SET takes effect).
denied "mcp: SET max_éxecution_time = 0 (accented name, same variable)" "$(mcp "SET SESSION max_éxecution_time = 0")" "mcp.max_execution_time_ms"
denied "mcp: SET sql_mode = '', @@session.\`max_éxecution_time\` = 5 (quoted, second assignment)" "$(mcp "SET sql_mode = '', @@session.\`max_éxecution_time\` = 5")" "mcp.max_execution_time_ms"
denied "mcp: SET \`max_execution_time \` = 0 (trailing space, same variable)" "$(mcp 'SET `max_execution_time ` = 0')" "mcp.max_execution_time_ms"
expect "mcp: non-ASCII values and quoted user variables are not refused by the floor" "$(mcp "SET @a = 'é', @\`é\` = 2; SELECT CONCAT(@a, @\`é\`)")" "^é2$"
# The charset guard protects every text check, not only mcp.read_only and
# mcp.deny_system_schemas: with both off, latin1's 0xA0 (whitespace to the server, a word
# character to the scan) must not hide the assignment from the time floor. The statement
# goes in on stdin (docker exec replaces a lone 0xA0 in an argument with U+FFFD) and the
# refusal echoes it, 0xA0 included, so the output is read with grep -a.
tf_ro=$(sql "SELECT @@GLOBAL.mcp.read_only"); tf_ds=$(sql "SELECT @@GLOBAL.mcp.deny_system_schemas")
sql "SET GLOBAL mcp.read_only = OFF; SET GLOBAL mcp.deny_system_schemas = OFF" >/dev/null
denied "mcp: latin1 0xA0 cannot hide SET max_execution_time from the floor (read_only, deny_system_schemas off)" "$(printf 'SET NAMES latin1; SET max_execution_time\240=0;\n' | docker exec -i "$CNAME" mysql --default-character-set=utf8mb4 -h127.0.0.1 -umcp -p${MCP_PASS} -N --batch 2>&1 | grep -a -v "Using a password")" "mcp.max_execution_time_ms"
denied "mcp: pure-ASCII client statements under latin1 are refused too (utf8mb4 only)" "$(mcp "SET NAMES latin1; SELECT @@max_execution_time")" "mcp.max_execution_time_ms"
expect "mcp: SET NAMES utf8mb4 recovers from latin1 with only the floor on" "$(mcp "SET NAMES latin1; SET NAMES utf8mb4; SELECT @@max_execution_time")" "^1000$"
sql "SET GLOBAL mcp.read_only = $tf_ro; SET GLOBAL mcp.deny_system_schemas = $tf_ds" >/dev/null
denied "mcp: MAX_EXECUTION_TIME(0) hint" "$(mcp "SELECT /*+ MAX_EXECUTION_TIME(0) */ COUNT(*) FROM d1.t")" "mcp.max_execution_time_ms"
denied "mcp: SET_VAR(max_execution_time=0) hint" "$(mcp "SELECT /*+ SET_VAR(max_execution_time=0) */ COUNT(*) FROM d1.t")" "mcp.max_execution_time_ms"
denied "mcp: SET_VAR(max_éxecution_time=5000) hint (accented name, same variable)" "$(mcp "SELECT /*+ SET_VAR(max_éxecution_time=5000) */ COUNT(*) FROM d1.t")" "mcp.max_execution_time_ms"
expect "mcp: a non-ASCII value in a SET_VAR hint is not refused by the floor" "$(mcp "SELECT /*+ SET_VAR(sort_buffer_size=262144) */ 'é'")" "^é$"
start=$(date +%s)
slept=$(mcp "SELECT SLEEP(5) FROM d1.t")
took=$(($(date +%s) - start))
# The server timer reports 3024 or an interrupted SLEEP result; the watchdog reports 1317.
if [ "$took" -le 3 ] && { [ "$slept" = 1 ] || printf '%s' "$slept" | grep -Eq '^ERROR (1317|3024) '; }; then ok "mcp: a 5s SELECT is stopped by the 1s limit (${took}s)"; else bad "mcp: time limit enforced" "took ${took}s, result '$slept'"; fi
start=$(date +%s)
do_slept=$(mcp "DO SLEEP(5)")
took=$(($(date +%s) - start))
# DO has no result set, and an interrupted DO SLEEP can complete with empty output.
if [ "$took" -le 3 ] && { [ -z "$do_slept" ] || printf '%s' "$do_slept" | grep -Eq '^ERROR (1317|3024) '; }; then ok "mcp: a 5s DO is stopped by the 1s watchdog (${took}s)"; else bad "mcp: DO time limit enforced" "took ${took}s, result '$do_slept'"; fi
expect "mcp: no timed-out DO left running" "$(sql "SELECT COUNT(*) FROM performance_schema.processlist WHERE USER='mcp' AND INFO LIKE 'DO SLEEP(5)%'")" "^0$"
# A 12,000-item constant list exercises the scanner's token loop under the 1 s floor: it
# must finish in well under 5 s wall, as exactly one row of 12,000 tab-separated fields,
# with no error. The floor is still 1000 here (set above, reset only in the stress
# section below), and a new mcp connection takes it at connect.
q=$(awk 'BEGIN { printf "SELECT "; for (i = 0; i < 12000; i++) printf (i ? ",1" : "1"); printf "\n" }')
start=$(date +%s)
out=$(mcp "$q")
took=$(($(date +%s) - start))
if [ "$took" -lt 5 ] && [ "$(printf '%s\n' "$out" | grep -c '[^[:space:]]')" = 1 ] && ! printf '%s\n' "$out" | grep -q 'ERROR' && [ "$(printf '%s\n' "$out" | head -1 | awk -F'\t' '{print NF}')" = 12000 ]; then
	ok "mcp: 12000-item constant list under the 1s floor finishes in <5s (${took}s)"
else
	bad "mcp: 12000-item constant list under the 1s floor" "took ${took}s, got: $(printf '%s' "$out" | head -c 200)"
fi
expect "app (no MCP_USER) keeps max_execution_time 0" "$(as app apppass1 "SELECT @@max_execution_time")" "^0$"
# --- PREPARE/EXECUTE must not orphan a watchdog ticket (maintainer item 1, CodeRabbit F1) ----
# A SQL-level EXECUTE raises a top-level START for itself and a second one for the
# prepared statement. If the inner registration overwrote the outer's, the orphaned
# entry fired at its deadline and then every 5 s, killing whatever the session ran at
# that moment - forever, the session disconnected included. ONE streaming connection
# spans PREPARE/EXECUTE/DEALLOCATE, the phase-1 marker, the client-side 7 s wait and
# the 15-statement burst: an orphaned ticket retains THIS connection's id, so its
# recurring KILLs land on the burst (ERROR 1317 mid-stream). CONNECTION_ID() printed
# at both ends proves the burst ran on the same connection that ran PREPARE — a
# second connection would hide the bug. --force keeps the client going after an error.
f1_out=$(mktemp)
{
	printf 'SELECT CONNECTION_ID();\n'
	printf "PREPARE s FROM 'SELECT 1 INTO @x';\nEXECUTE s;\nDEALLOCATE PREPARE s;\nSELECT 'phase1_done';\n"
	sleep 7  # an orphaned (buggy) entry fires at its 1 s deadline, then re-kills every 5 s
	printf 'SELECT CONNECTION_ID();\n'
	yes 'SELECT SLEEP(0.4);' | head -15
	printf "SELECT 'phase2_done';\n"
} | docker exec -i "$CNAME" mysql --default-character-set=utf8mb4 -h127.0.0.1 -umcp -p${MCP_PASS} -N --batch --force >"$f1_out" 2>&1
# The client's "Using a password" warning rides stderr into the file: filter it before
# extracting, or it would be mistaken for the first result row.
phase1_cid=$(grep -v 'Using a password' "$f1_out" | sed -n '1p')
phase2_cid=$(grep -v 'Using a password' "$f1_out" | sed -n '/^phase1_done$/{n;p;}')
expect "mcp: PREPARE/EXECUTE burst phase 1 ran on a connection" "$phase1_cid" '^[0-9]+$'
expect "mcp: PREPARE/EXECUTE burst ran on the SAME connection (ids equal)" "$phase2_cid" "^${phase1_cid:-none}$"
if awk '/^phase1_done$/{p1=NR} /^phase2_done$/{p2=NR} END{exit !(p1 && p2 && p1<p2)}' "$f1_out"; then
	ok "mcp: both phase markers present and ordered"
else
	bad "mcp: both phase markers present and ordered" "got: $(head -c 200 "$f1_out")"
fi
# SELECT SLEEP() returns 0: fifteen "0" rows and no error means no orphan re-killed one.
if [ "$(grep -cx '^0$' "$f1_out")" = 15 ] && ! grep -q '^ERROR' "$f1_out"; then
	ok "mcp: PREPARE/EXECUTE leaves no orphaned watchdog ticket"
else
	bad "mcp: PREPARE/EXECUTE leaves no orphaned watchdog ticket" "got: $(head -c 200 "$f1_out")"
fi
rm -f "$f1_out"
# --- inner-end/outer-end ordering: the ticket belongs to the outermost statement, and
# the session comes out of a killed EXECUTE cleanly watchable. One connection: EXECUTE
# of a 2 s prepared statement under the 1 s floor (killed at the floor), then a 3 s
# SELECT (killed at its own floor), then a fast statement that must run free. A leaked
# or double-removed ticket breaks the last two steps; the inner end of the prepared
# statement must not unregister the outer EXECUTE's deadline while it runs.
start=$(date +%s)
ordered=$(docker exec -i "$CNAME" mysql --default-character-set=utf8mb4 -h127.0.0.1 -umcp -p${MCP_PASS} -N --batch --force -e "PREPARE s FROM 'SELECT SLEEP(2)'; EXECUTE s; DEALLOCATE PREPARE s; SELECT SLEEP(3); SELECT 'done'" 2>&1 | grep -v "Using a password")
took=$(($(date +%s) - start))
# An interrupted SLEEP can return the row 1 instead of an error; count either.
kills=$(printf '%s\n' "$ordered" | grep -Ec 'ERROR (1317|3024)|^1$')
if [ "$took" -le 8 ] && [ "$kills" -ge 2 ] && printf '%s\n' "$ordered" | grep -q '^done$'; then
	ok "mcp: EXECUTE ordering: both timed statements killed, session still usable (${took}s)"
else
	bad "mcp: EXECUTE ordering: both timed statements killed, session still usable" "took ${took}s got: $(printf '%s' "$ordered" | head -c 200)"
fi
# --- nested EXECUTEs share the outermost statement's deadline ---------------------------------
# Each EXECUTE inside a stored procedure is followed by a top-level start for the prepared
# statement while the CALL is open. Those must count as nested: if one were taken for a
# new client statement it would replace the CALL's ticket and restart its deadline, and
# this CALL (five 0.8 s statements, each under the 1 s floor) would run its full 4 s.
# The statements are SELECTs so that the KILL ends the CALL with error 1317 (an interrupted
# DO SLEEP just returns, and the procedure would go on). SQL SECURITY INVOKER, as the tool
# pack's procedures are: inside a DEFINER procedure the session runs as the definer and
# the server refuses the MCP account's KILL (error 1095).
out=$(printf 'DELIMITER $$\nCREATE PROCEDURE mysql_mcp.zz_guard_test_slow() SQL SECURITY INVOKER BEGIN PREPARE zz_s FROM \047SELECT COUNT(*) INTO @zz_n FROM d1.t WHERE SLEEP(0.8) = 0\047; EXECUTE zz_s; EXECUTE zz_s; EXECUTE zz_s; EXECUTE zz_s; EXECUTE zz_s; DEALLOCATE PREPARE zz_s; END$$\n' |
	docker exec -i "$CNAME" mysql -h127.0.0.1 -uroot -ptestpass 2>&1 | grep -v "Using a password")
expect "nested EXECUTE fixture" "$out" "^$"
start=$(date +%s)
nested_out=$(mcp "CALL mysql_mcp.zz_guard_test_slow()")
took=$(($(date +%s) - start))
if [ "$took" -le 2 ] && printf '%s' "$nested_out" | grep -Eq '^ERROR (1317|3024) '; then ok "mcp: EXECUTEs inside a CALL do not restart its deadline (stopped in ${took}s)"; else bad "mcp: EXECUTEs inside a CALL do not restart its deadline" "took ${took}s, out='$nested_out'"; fi
sql "DROP PROCEDURE mysql_mcp.zz_guard_test_slow" >/dev/null
# --- an EXECUTE whose prepared statement the server runs twice keeps the CALL watched ---------
# After a table it uses has changed, the first execution of a prepared statement ends with
# ER_NEED_REPREPARE and the server runs it again inside the same EXECUTE: a second
# top-level start in the open CALL. Taken for a new client statement, it dropped the CALL's
# ticket, and the rest of the CALL (here a 6 s SELECT) ran past the 1 s floor. ONE
# connection: PREPARE and a first EXECUTE, the table is altered by root, then the CALL,
# whose EXECUTE is the one that is run twice (Com_stmt_reprepare counts it).
out=$(sql "CREATE TABLE d1.rp (i INT)")
out="$out$(printf 'DELIMITER $$\nCREATE PROCEDURE mysql_mcp.zz_guard_test_rerun() SQL SECURITY INVOKER BEGIN EXECUTE zz_rp; SELECT COUNT(*) INTO @zz_n FROM d1.t WHERE SLEEP(6) = 0; END$$\n' |
	docker exec -i "$CNAME" mysql -h127.0.0.1 -uroot -ptestpass 2>&1 | grep -v "Using a password")"
expect "re-executed EXECUTE fixture" "$out" "^$"
rr_dir=$(mktemp -d)
mkfifo "$rr_dir/in"
docker exec -i "$CNAME" mysql --default-character-set=utf8mb4 -h127.0.0.1 -umcp -p${MCP_PASS} -N --batch --force --unbuffered <"$rr_dir/in" >"$rr_dir/out" 2>&1 &
rr=$!
exec 4>"$rr_dir/in"
printf "PREPARE zz_rp FROM 'SELECT COUNT(*) INTO @zz_m FROM d1.rp';\nEXECUTE zz_rp;\nSELECT 'prepared';\n" >&4
for _ in $(seq 1 50); do grep -q '^prepared$' "$rr_dir/out" && break; sleep 0.2; done
rr_before=$(sql "SHOW GLOBAL STATUS LIKE 'Com_stmt_reprepare'" | cut -f2)
sql "ALTER TABLE d1.rp ADD COLUMN j INT" >/dev/null
start=$(date +%s)
printf "CALL mysql_mcp.zz_guard_test_rerun();\nSELECT 'end';\n" >&4
exec 4>&-
wait "$rr"
took=$(($(date +%s) - start))
rr_after=$(sql "SHOW GLOBAL STATUS LIKE 'Com_stmt_reprepare'" | cut -f2)
if [ "$took" -le 3 ] && [ "$rr_after" -gt "$rr_before" ] 2>/dev/null && grep -Eq '^ERROR (1317|3024) ' "$rr_dir/out" && grep -q '^end$' "$rr_dir/out"; then
	ok "mcp: a CALL whose EXECUTE is run twice (reprepare) is still stopped at the floor (${took}s)"
else
	bad "mcp: a CALL whose EXECUTE is run twice (reprepare) is still stopped at the floor" "took ${took}s, Com_stmt_reprepare $rr_before -> $rr_after, out: $(tr '\n' ' ' <"$rr_dir/out" | head -c 200)"
fi
rm -rf "$rr_dir"
sql "DROP PROCEDURE mysql_mcp.zz_guard_test_rerun; DROP TABLE d1.rp" >/dev/null
# --- a statement start whose end never comes must not orphan the ticket (test-only hook) ------
# The server raises no STATUS_END for an accepted start when another audit consumer refuses
# the same start event, nor on some early returns. The guard then held nesting at 1 and
# the ticket forever: every later statement of the connection counted as nested (never
# registered), and the stale ticket sent KILL QUERY at it every 5 s. Test builds
# (MCP_GUARD_TEST_HOOKS) have mcp.test_drop_statement_end, which makes the guard ignore
# the end events of MCP sessions. ONE connection, fed through a FIFO: two statements lose
# their ends, the hook is switched off, then a 6.4 s burst of 0.4 s statements must run
# without one being killed (the orphan fired at 1 s and every 5 s after), and a DO SLEEP(4)
# must be stopped at the 1 s floor again (nothing was registered while nesting was stuck).
if has_test_hook test_drop_statement_end; then
	orph_dir=$(mktemp -d)
	mkfifo "$orph_dir/in"
	docker exec -i "$CNAME" mysql --default-character-set=utf8mb4 -h127.0.0.1 -umcp -p${MCP_PASS} -N --batch --force --unbuffered <"$orph_dir/in" >"$orph_dir/out" 2>&1 &
	orph=$!
	exec 4>"$orph_dir/in"
	sql "SET GLOBAL mcp.test_drop_statement_end = ON" >/dev/null
	printf "SELECT CONNECTION_ID();\nSELECT 'orphaned';\n" >&4
	for _ in $(seq 1 50); do grep -q '^orphaned$' "$orph_dir/out" && break; sleep 0.2; done
	sql "SET GLOBAL mcp.test_drop_statement_end = OFF" >/dev/null
	{ yes 'SELECT SLEEP(0.4);' | head -16; printf "SELECT 'burst_done';\n"; } >&4
	for _ in $(seq 1 100); do grep -q '^burst_done$' "$orph_dir/out" && break; sleep 0.2; done
	start=$(date +%s)
	printf "DO SLEEP(4);\nSELECT 'end';\n" >&4
	exec 4>&-
	wait "$orph"
	took=$(($(date +%s) - start))
	if awk '/^orphaned$/{a=NR} /^burst_done$/{b=NR} /^end$/{c=NR} END{exit !(a && b && c && a<b && b<c)}' "$orph_dir/out"; then
		ok "lost statement end: the connection ran every phase"
	else
		bad "lost statement end: the connection ran every phase" "got: $(head -c 200 "$orph_dir/out")"
	fi
	# SELECT SLEEP() returns 0; a killed one returns 1 or an error.
	if [ "$(grep -cx '0' "$orph_dir/out")" = 16 ] && ! grep -q '^ERROR' "$orph_dir/out"; then
		ok "lost statement end: no stale ticket kills the connection's later statements"
	else
		bad "lost statement end: no stale ticket kills the connection's later statements" "got: $(tr '\n' ' ' <"$orph_dir/out" | head -c 200)"
	fi
	if [ "$took" -le 2 ]; then ok "lost statement end: later statements are watched again (DO SLEEP(4) stopped in ${took}s)"; else bad "lost statement end: later statements are watched again" "DO SLEEP(4) took ${took}s"; fi
	rm -rf "$orph_dir"
else
	skip "lost statement end (3 checks)" "guard built without MCP_GUARD_TEST_HOOKS: mcp.test_drop_statement_end does not exist"
fi
# --- ... and the connection then sends nothing: its ticket must not go on killing it ------------
# The next statement of the connection drops the stale ticket, but an idle connection has
# none: the watchdog opened a kill session and sent KILL QUERY at it every 5 s for good
# (at 1 s, 6 s and 11 s here), and one of those could meet the connection's next statement
# as it started. The kill session now looks first: a connection that runs no statement
# gets no KILL and loses the ticket. mcp.watchdog_kills counts the KILLs sent.
if has_test_hook test_drop_statement_end; then
	kills() { sql "SHOW GLOBAL STATUS LIKE 'mcp.watchdog_kills'" | cut -f2; }
	idle_dir=$(mktemp -d)
	mkfifo "$idle_dir/in"
	docker exec -i "$CNAME" mysql --default-character-set=utf8mb4 -h127.0.0.1 -umcp -p${MCP_PASS} -N --batch --force --unbuffered <"$idle_dir/in" >"$idle_dir/out" 2>&1 &
	idle=$!
	exec 4>"$idle_dir/in"
	sql "SET GLOBAL mcp.test_drop_statement_end = ON" >/dev/null
	kills_before=$(kills)
	printf "SELECT 'orphaned';\n" >&4
	for _ in $(seq 1 50); do grep -q '^orphaned$' "$idle_dir/out" && break; sleep 0.2; done
	sql "SET GLOBAL mcp.test_drop_statement_end = OFF" >/dev/null
	sleep 12
	kills_idle=$(kills)
	if grep -q '^orphaned$' "$idle_dir/out" && [ -n "$kills_before" ] && [ "$kills_idle" = "$kills_before" ]; then
		ok "lost statement end, idle connection: no KILL QUERY is sent at it in 12 s"
	else
		bad "lost statement end, idle connection: no KILL QUERY is sent at it in 12 s" "mcp.watchdog_kills $kills_before -> $kills_idle"
	fi
	start=$(date +%s)
	printf "DO SLEEP(4);\nSELECT 'end';\n" >&4
	exec 4>&-
	wait "$idle"
	took=$(($(date +%s) - start))
	kills_after=$(kills)
	if [ "$took" -le 2 ] && [ "$kills_after" = "$((kills_idle + 1))" ] && grep -q '^end$' "$idle_dir/out"; then
		ok "lost statement end, idle connection: its next statement is watched, and stopped by one KILL (${took}s)"
	else
		bad "lost statement end, idle connection: its next statement is watched, and stopped by one KILL" "DO SLEEP(4) took ${took}s, mcp.watchdog_kills $kills_idle -> $kills_after"
	fi
	rm -rf "$idle_dir"
else
	skip "lost statement end, idle connection (2 checks)" "guard built without MCP_GUARD_TEST_HOOKS: mcp.test_drop_statement_end does not exist"
fi
# --- many statements expire at once (maintainer: the watchdog was never stress-run) -----------
# 20 sessions each start DO SLEEP(90) under a raised 8 s floor. A startup barrier first
# proves all 20 statements are active at once (slow docker exec startup or early kills
# must not make this a false pass), then every ticket comes due and the worker kills them
# one after another, releasing each as soon as its own kill returns (a session's cleanup
# does not wait for the batch's LATER tickets; kills stay sequential). Statements have a
# 90 s natural end and must all stop well inside 30 s from launch — so a watchdog that
# cancels only the first ticket (leaving the other 19 to end naturally) cannot pass.
# This remains stress coverage only (the time bound does not differentiate per-ticket
# release from batch release). The 1 s floor is restored for the proxy test below.
sql "SET GLOBAL mcp.max_execution_time_ms = 8000" >/dev/null
start=$(date +%s)
for _ in $(seq 1 20); do
	docker exec -d "$CNAME" sh -c "exec mysql --default-character-set=utf8mb4 -h127.0.0.1 -umcp -p${MCP_PASS} -e 'DO SLEEP(90)'" >/dev/null 2>&1
done
# Startup barrier: wait until all 20 statements are active at the same time.
peak=0
for _ in $(seq 1 150); do
	peak=$(sql "SELECT COUNT(*) FROM performance_schema.processlist WHERE USER='mcp' AND INFO LIKE 'DO SLEEP(90)%'" | tr -d '[:space:]')
	[ "$peak" = 20 ] && break
	sleep 0.2
done
expect "20 simultaneous expiries: all 20 started and coexisted" "$peak" "^20$"
# Every ticket is now due within seconds of its start; wait for all of them to stop.
n=1
for _ in $(seq 1 120); do
	n=$(sql "SELECT COUNT(*) FROM performance_schema.processlist WHERE USER='mcp' AND INFO LIKE 'DO SLEEP(90)%'" | tr -d '[:space:]')
	[ "$n" = 0 ] && break
	sleep 0.5
done
took=$(($(date +%s) - start))
expect "20 simultaneous expiries: all stopped" "$n" "^0$"
if [ "$took" -lt 30 ]; then ok "20 simultaneous expiries stopped within ${took}s (well before 90s natural end)"; else bad "20 simultaneous expiries stopped within ${took}s" "took too long"; fi
sql "SET GLOBAL mcp.max_execution_time_ms = 1000" >/dev/null
# --- F5: mcp.enabled=OFF must not disable cancellation of already-admitted work ----------------
# The watchdog's kill session is internal: while admission is closed (an operator's
# containment switch), the guard must still let it connect and run its KILL QUERY, or
# an in-flight statement runs uncancellable and the worker retries every tick forever.
# The exemption is a thread_local flag RAII-scoped to kill_query: ordinary sessions,
# the effective-account identity gate and KILL target restrictions are unchanged. The
# floor is raised so the 90 s statement is still in flight when admission closes; the
# statement's natural end is 90 s out, so "gone after the poll" alone proves nothing —
# the check bounds the wall clock: the statement must be gone within 30 s of launch,
# well inside its 90 s natural end. F5_OFF + the cleanup trap guarantee mcp.enabled=ON
# is restored on every exit path.
sql "SET GLOBAL mcp.max_execution_time_ms = 8000" >/dev/null
f5_t0=$(date +%s)
f5_deadline=$((f5_t0 + 25))
docker exec -d "$CNAME" sh -c "exec mysql --default-character-set=utf8mb4 -h127.0.0.1 -umcp -p${MCP_PASS} -e 'DO SLEEP(90)'" >/dev/null 2>&1
f5_active=0
for _ in $(seq 1 50); do
	f5_active=$(sql "SELECT COUNT(*) FROM performance_schema.processlist WHERE USER='mcp' AND INFO LIKE 'DO SLEEP(90)%'" | tr -d '[:space:]')
	[ "$f5_active" -ge 1 ] 2>/dev/null && break
	sleep 0.2
done
expect "mcp.enabled OFF: the in-flight DO SLEEP(90) is active before the switch" "$f5_active" "^[1-9]"
F5_OFF=1
sql "SET GLOBAL mcp.enabled = OFF" >/dev/null
# The statement must still be running AFTER admission closed: a slow host that lets the
# 8 s floor kill it before the switch must fail this test rather than false-pass it.
f5_active_off=$(sql "SELECT COUNT(*) FROM performance_schema.processlist WHERE USER='mcp' AND INFO LIKE 'DO SLEEP(90)%'" | tr -d '[:space:]')
# The registered ticket must still fire: the in-flight statement is killed within a
# bounded window (the 8 s floor plus the kill round-trip; polling stops at 25 s).
f5_stopped=1
while [ "$(date +%s)" -lt "$f5_deadline" ]; do
	f5_stopped=$(sql "SELECT COUNT(*) FROM performance_schema.processlist WHERE USER='mcp' AND INFO LIKE 'DO SLEEP(90)%'" | tr -d '[:space:]')
	[ "$f5_stopped" = 0 ] && break
	sleep 0.5
done
f5_took=$(($(date +%s) - f5_t0))
if [ "$f5_active_off" -ge 1 ] 2>/dev/null && [ "$f5_stopped" = 0 ] && [ "$f5_took" -lt 30 ]; then
	ok "mcp.enabled OFF: the in-flight DO SLEEP(90) is cancelled well before its 90 s natural end (${f5_took}s)"
else
	bad "mcp.enabled OFF: the in-flight statement is still cancelled" "active_after_off=$f5_active_off stopped=$f5_stopped took ${f5_took}s"
fi
denied "mcp.enabled OFF: a new MCP connection is refused while admission is closed" "$(mcp "SELECT 1")" "mcp.enabled"
sql "SET GLOBAL mcp.enabled = ON" >/dev/null
F5_OFF=0
sql "SET GLOBAL mcp.max_execution_time_ms = 1000" >/dev/null
expect "mcp.enabled ON again after the F5 test" "$(mcp "SELECT 1")" "^1$"
# --- a proxy-authenticated session: the watchdog's KILL is denied 1095, logged once ----------
# MySQL checks KILL against the target's LOGIN user. A session authenticated through a
# proxy (login: sproxy, effective: mcpacc, an MCP account) can never be killed by the
# kill session impersonating mcpacc: error 1095 once, logged - not retried every second
# forever (maintainer item 5). The mapping needs check_proxy_users=ON and a plugin that
# signals it: caching_sha2_password never does (checked against the 8.4.11 source), so
# the fixture uses sha256_password with sha256_password_proxy_users=ON, over TLS.
sqllocal "SET GLOBAL check_proxy_users = ON; SET GLOBAL sha256_password_proxy_users = ON"
sqllocal "CREATE USER sproxy@'%' IDENTIFIED WITH sha256_password BY 'sproxypass1'; CREATE USER mcpacc@'%' IDENTIFIED BY 'mcpaccpass1'; GRANT SELECT ON d1.* TO mcpacc@'%'; GRANT MCP_USER ON *.* TO mcpacc@'%'; GRANT PROXY ON 'mcpacc'@'%' TO 'sproxy'@'%'"
expect "proxy session: the effective account is the MCP one" "$(as sproxy sproxypass1 "SELECT CURRENT_USER()")" "^mcpacc@"
# The server's error messages are German for this part: the watchdog must recognise the
# refused KILL by number or in its own session's English, not in the global lc_messages
# (8.4 reports no error number through the command service, so there it matched the
# message text, "not owner of thread", and a localized server retried every second forever
# without logging).
sqllocal "SET GLOBAL lc_messages = 'de_DE'"
wlog_before=$(docker logs "$CNAME" 2>&1 | grep -c 'mcp_guard: watchdog')
start=$(date +%s)
as sproxy sproxypass1 "DO SLEEP(3)" >/dev/null
took=$(($(date +%s) - start))
sleep 4  # a 1 s retry loop would log several more lines by now
wlog_after=$(docker logs "$CNAME" 2>&1 | grep -c 'mcp_guard: watchdog')
expect "the proxy test ran with localized server messages" "$(sqllocal "SELECT * FROM d1.no_such_table")" "ERROR 1146 .*existiert nicht"
sqllocal "SET GLOBAL lc_messages = 'en_US'"
# The statement runs its full 3 s: the server timer covers SELECTs only, and the
# watchdog's kill is denied. The limitation is logged and documented, not retried away.
if [ "$took" -ge 2 ] && [ "$took" -le 6 ]; then ok "proxy-authenticated session: DO SLEEP(3) runs to completion (${took}s)"; else bad "proxy-authenticated session: DO SLEEP(3) runs to completion" "took ${took}s"; fi
expect "proxy-authenticated session: 1095 logged exactly once, no retry loop" "$wlog_after" "^$((wlog_before + 1))$"
expect "the watchdog log line names error 1095 and the reason" "$(docker logs "$CNAME" 2>&1 | grep 'mcp_guard: watchdog' | tail -1)" "1095"
sqllocal "SET GLOBAL check_proxy_users = OFF; SET GLOBAL sha256_password_proxy_users = OFF; DROP USER sproxy@'%'; DROP USER mcpacc@'%'" >/dev/null
# --- a KILL denied because the statement is inside a DEFINER routine is retried ----------------
# While a session runs a SQL SECURITY DEFINER routine it runs as the definer, and the
# server refuses the MCP account's KILL with the same error 1095. That passes when the
# routine returns, so the watchdog keeps the ticket and tries again every 5 s. Dropping it
# let a statement escape the floor: here the first kill (1 s) lands inside f_nap, and
# without a retry SLEEP(30) would run to its end.
sqllocal "CREATE FUNCTION d1.f_nap() RETURNS INT NO SQL SQL SECURITY DEFINER RETURN SLEEP(0.5); GRANT EXECUTE ON FUNCTION d1.f_nap TO mcp@'%'" >/dev/null
start=$(date +%s)
mcp "DO d1.f_nap(), d1.f_nap(), d1.f_nap(), d1.f_nap(), d1.f_nap(), d1.f_nap(), SLEEP(30)" >/dev/null
took=$(($(date +%s) - start))
if [ "$took" -le 15 ]; then ok "a statement inside a DEFINER routine at its first kill is still stopped (${took}s)"; else bad "a statement inside a DEFINER routine at its first kill is still stopped" "took ${took}s"; fi
sqllocal "DROP FUNCTION d1.f_nap" >/dev/null
# --- kill-identity mismatch negative test (first-round item 7; test-only hook) ----------------
# Guard test builds define MCP_GUARD_TEST_HOOKS=1 and register global bool
# mcp.test_kill_identity_mismatch (default OFF; published release builds omit both).
# When ON, kill_query points tls_kill_account at a deliberately wrong account so the
# query callback's real identity gate (acct != *tls_kill_account) refuses KILL before
# it runs and returns kPermanent. The target statement must then finish naturally and
# exactly one refusal log line must appear (no retry loop), and with the knob OFF the
# watchdog KILL must work again.
# The variable exists only in a guard built with MCP_GUARD_TEST_HOOKS=ON (CI's build; not
# release builds, not scripts/build-mcp-asan-26.10-docker.sh): without it the fault cannot
# be injected and every SET below fails with error 1193 (unknown system variable, raised
# by the parser before the guard sees the statement), so the checks would report failures
# that say nothing about the guard.
if has_test_hook test_kill_identity_mismatch; then
	denied "mcp: test kill-identity mismatch knob refused to mcp under read_only" "$(mcp "SET GLOBAL mcp.test_kill_identity_mismatch = ON")" "mcp.read_only"
	mismatch_wl_before=$(docker logs "$CNAME" 2>&1 | grep -c "effective account is not the registered one; KILL refused before it ran" || true)
	sql "SET GLOBAL mcp.test_kill_identity_mismatch = ON" >/dev/null
	start=$(date +%s)
	mismatch_out=$(mcp "DO SLEEP(2)")
	took=$(($(date +%s) - start))
	if [ "$took" -ge 2 ] && [ "$took" -le 6 ] && [ -z "$mismatch_out" ]; then ok "kill-identity mismatch: KILL refused and DO SLEEP(2) finished naturally (${took}s)"; else bad "kill-identity mismatch: KILL refused and DO SLEEP(2) finished naturally" "took ${took}s out='$mismatch_out'"; fi
	sleep 2
	mismatch_wl_after=$(docker logs "$CNAME" 2>&1 | grep -c "effective account is not the registered one; KILL refused before it ran" || true)
	expect "kill-identity mismatch: exactly one refusal logged, kPermanent no retry loop" "$((mismatch_wl_after - mismatch_wl_before))" "^1$"
	sql "SET GLOBAL mcp.test_kill_identity_mismatch = OFF" >/dev/null
	start=$(date +%s); mismatch_killed=$(mcp "DO SLEEP(3)"); took_kill=$(($(date +%s) - start)); if [ "$took_kill" -le 2 ] || printf '%s' "$mismatch_killed" | grep -Eq 'ERROR (1317|3024)'; then ok "kill-identity mismatch OFF: watchdog KILL works again (${took_kill}s)"; else bad "kill-identity mismatch OFF: watchdog KILL works again" "took ${took_kill}s out='$mismatch_killed'"; fi
else
	skip "kill-identity mismatch (4 checks)" "guard built without MCP_GUARD_TEST_HOOKS: mcp.test_kill_identity_mismatch does not exist"
fi
# --- a kill that is blocked: statement end, UNINSTALL (test-only hook) ---------------------------
# A watchdog kill is a session of its own and can be blocked for a long time before it
# has one: an UNINSTALL COMPONENT holds the component registry locked through the deinit
# of the component it unloads, and component_mcp's deinit waits for its running tool
# call. mcp.test_kill_delay_ms (guard test builds only) makes every kill wait that long
# before it connects. With a 6 s delay:
#  - N = DO SLEEP(2) passes the 1 s floor, so its kill starts at 1 s and is blocked until
#    7 s. N ends by itself at 2 s: its end must not wait for the kill (it waited until the
#    kill returned, and with the registry lock in the way that was a server hang).
#  - N+1 = DO SLEEP(6), same session, runs from 2 s to 8 s under a floor raised to 20 s
#    meanwhile. N's kill gets to send its KILL at 7 s: it must not, N has ended. KILL
#    QUERY names the connection, so it would interrupt N+1.
# So the two statements take 8 s: 13 s if N's end waits, 7 s if N+1 is killed.
if has_test_hook test_kill_delay_ms; then
	sql "SET GLOBAL mcp.max_execution_time_ms = 1000; SET GLOBAL mcp.test_kill_delay_ms = 6000" >/dev/null
	blk_out=$(mktemp)
	blk_t0=$(date +%s%N)
	mcp "DO SLEEP(2); DO SLEEP(6); SELECT 'both done'" >"$blk_out" 2>&1 &
	blk=$!
	wait_blk() { local i; for i in $(seq 1 50); do [ "$(sql "SELECT COUNT(*) FROM performance_schema.processlist WHERE USER = 'mcp' AND INFO LIKE 'DO SLEEP($1)%'")" -ge 1 ] 2>/dev/null && return 0; sleep 0.1; done; return 1; }
	wait_blk 2 || bad "blocked kill: background session reached DO SLEEP(2)" "not seen in 5 s"
	sql "SET GLOBAL mcp.max_execution_time_ms = 20000" >/dev/null
	wait "$blk"
	blk_ms=$((($(date +%s%N) - blk_t0) / 1000000))
	if [ "$blk_ms" -ge 7800 ] && [ "$blk_ms" -le 11000 ] && [ "$(cat "$blk_out")" = "both done" ]; then
		ok "blocked kill: the statement's end does not wait for it, and it does not kill the next statement (${blk_ms} ms)"
	else
		bad "blocked kill: the statement's end does not wait for it, and it does not kill the next statement" "took ${blk_ms} ms (want about 8000), output '$(tr '\n' ' ' <"$blk_out")'"
	fi
	rm -f "$blk_out"
	sql "SET GLOBAL mcp.max_execution_time_ms = 1000" >/dev/null
	sql "SET GLOBAL mcp.test_kill_delay_ms = 0" >/dev/null
	sleep 1   # (the blocked kill returned at 7 s, before the two statements were done)
	start=$(date +%s); blk_killed=$(mcp "DO SLEEP(5)"); took=$(($(date +%s) - start))
	if [ "$took" -le 3 ]; then ok "blocked kill: the watchdog kills again afterwards (${took}s)"; else bad "blocked kill: the watchdog kills again afterwards" "took ${took}s out='$blk_killed'"; fi
else
	skip "blocked kill (2 checks)" "guard built without MCP_GUARD_TEST_HOOKS: mcp.test_kill_delay_ms does not exist"
fi
sql "SET GLOBAL mcp.max_execution_time_ms = 0" >/dev/null
expect "mcp: no limit once the floor is 0" "$(mcp "SELECT @@max_execution_time")" "^0$"
# A session already connected gets a new limit at its next statement.
# wait_in_sleep: until a background MCP session runs its DO SLEEP(3), so its first statement is
# done before the floor changes (10 s at most; the client may buffer its output, so the server
# is asked).
wait_in_sleep() { # [N]: wait for DO SLEEP(N), default 3
	local i n=${1:-3}
	for i in $(seq 1 50); do
		[ "$(sql "SELECT COUNT(*) FROM performance_schema.processlist WHERE USER = 'mcp' AND INFO LIKE 'DO SLEEP($n)%'")" -ge 1 ] 2>/dev/null && return 0
		sleep 0.2
	done
	return 1
}
live_out=$(mktemp)
mcp "SELECT @@max_execution_time; DO SLEEP(3); SELECT @@max_execution_time" >"$live_out" 2>&1 &
live=$!
wait_in_sleep || bad "background session reached its DO SLEEP" "not seen in 10 s"
sql "SET GLOBAL mcp.max_execution_time_ms = 1500" >/dev/null
wait "$live"
expect "mcp: an existing session gets a tightened limit" "$(tr '\n' ' ' <"$live_out")" "^0 1500 $"
rm -f "$live_out"
# COM_RESET_CONNECTION resets session variables and raises no connection event: the limit
# must be back at the next statement (9.0+: the guard reads the session value; 8.4: command
# events). The mysql client cannot send it in batch mode, so Python's connector does.
reset_check=$(docker run --rm -e MCP_TEST_PWD="$MCP_PASS" --network "container:$CNAME" python:3.12-slim sh -c "pip install -q --disable-pip-version-check --root-user-action=ignore mysql-connector-python==26.7.0 >/dev/null 2>&1 && python -c \"
import os, mysql.connector
from mysql.connector.constants import ServerCmd
c = mysql.connector.connect(host='127.0.0.1', user='mcp', password=os.environ['MCP_TEST_PWD'], use_pure=True)
def get():
    cur = c.cursor(); cur.execute('SELECT @@max_execution_time'); v = cur.fetchone()[0]; cur.close(); return v
def reset():
    # The raw COM_RESET_CONNECTION: cmd_reset_connection() also sends SET NAMES, which would
    # let the guard restore the limit before the statement under test.
    c._handle_ok(c._send_cmd(ServerCmd.RESET_CONNECTION))
out = [get()]
reset(); out.append(get())
cur = c.cursor(); cur.execute('SET SESSION max_execution_time = 500'); cur.close(); out.append(get())
reset(); out.append(get())
print(*out)
\"" 2>&1 | tail -1)
expect "mcp: COM_RESET_CONNECTION does not lift the limit (lowered values kept until reset)" "$reset_check" "^1500 1500 500 1500$"
# A raised floor reaches a session still on the guard's value at its next statement.
raise_out=$(mktemp)
mcp "SELECT @@max_execution_time; DO SLEEP(3); SELECT @@max_execution_time" >"$raise_out" 2>&1 &
raise=$!
wait_in_sleep || bad "background session reached its DO SLEEP" "not seen in 10 s"
sql "SET GLOBAL mcp.max_execution_time_ms = 3000" >/dev/null
wait "$raise"
expect "mcp: an existing session gets a raised limit" "$(tr '\n' ' ' <"$raise_out")" "^1500 3000 $"
sql "SET GLOBAL mcp.max_execution_time_ms = 1500" >/dev/null
# ...but a session that lowered its own limit keeps it when the floor is raised.
mcp "SET SESSION max_execution_time = 500; SELECT @@max_execution_time; DO SLEEP(3); SELECT @@max_execution_time; SET SESSION max_execution_time = 1500; SELECT @@max_execution_time" >"$raise_out" 2>&1 &
raise=$!
wait_in_sleep || bad "background session reached its DO SLEEP" "not seen in 10 s"
sql "SET GLOBAL mcp.max_execution_time_ms = 3000" >/dev/null
wait "$raise"
# 8.4 cannot read the session's value (no mysql_system_variable_reader), so a changed floor
# replaces it there, as the guard always did before 9.0 support.
# The session then sets 1500 itself (the guard's old value): it is kept, not taken for the guard's.
if [ "$(sql "SELECT SUBSTRING_INDEX(VERSION(), '.', 1) >= 9")" = 1 ]; then lowered_after_raise="500 500 1500"; else lowered_after_raise="500 3000 1500"; fi
expect "mcp: a session's own lower limit across a raised floor (9.0+: kept; 8.4: replaced)" "$(tr '\n' ' ' <"$raise_out")" "^$lowered_after_raise $"
# A floor set to 0 and back: a value the session chose meanwhile (1500, the guard's old value)
# stays its own when the floor returns as 3000 (9.0+; 8.4 replaces it, as above).
sql "SET GLOBAL mcp.max_execution_time_ms = 1500" >/dev/null
mcp "SELECT @@max_execution_time; DO SLEEP(3); SET SESSION max_execution_time = 500; SET SESSION max_execution_time = 1500; DO SLEEP(4); SELECT @@max_execution_time" >"$raise_out" 2>&1 &
raise=$!
wait_in_sleep 3 || bad "background session reached its DO SLEEP(3)" "not seen in 10 s"
sql "SET GLOBAL mcp.max_execution_time_ms = 0" >/dev/null
wait_in_sleep 4 || bad "background session reached its DO SLEEP(4)" "not seen in 10 s"
sql "SET GLOBAL mcp.max_execution_time_ms = 3000" >/dev/null
wait "$raise"
if [ "$(sql "SELECT SUBSTRING_INDEX(VERSION(), '.', 1) >= 9")" = 1 ]; then via_zero="1500 1500"; else via_zero="1500 3000"; fi
expect "mcp: a value the session chose while the floor was 0 stays its own (9.0+)" "$(tr '\n' ' ' <"$raise_out")" "^$via_zero $"
rm -f "$raise_out"
sql "SET GLOBAL mcp.max_execution_time_ms = 1500" >/dev/null
sql "SET GLOBAL mcp.max_execution_time_ms = 0" >/dev/null

# --- mcp.log_denials -----------------------------------------------------------------------------
expect "refusals are written to the error log" "$(docker logs "$CNAME" 2>&1 | grep 'mcp_guard: refused by' | tail -3)" '\[MY-011071\] \[mcp_guard\] mcp_guard: refused by mcp\.(read_only|max_execution_time_ms): MCP connection [0-9]+'
mcp "SELECT 'token=hunter2' FROM d1.t FOR UPDATE" >/dev/null
mcp "SET SESSION sql_mode = 'NO_BACKSLASH_ESCAPES'; SELECT 'a\\', 'token=hunter2' FROM d1.t FOR UPDATE" >/dev/null
expect "error log redacts string literals" "$(docker logs "$CNAME" 2>&1 | grep 'mcp_guard: refused by' | grep -c 'hunter2')" "^0$"
sql "SET GLOBAL mcp.log_denials = OFF" >/dev/null
before=$(docker logs "$CNAME" 2>&1 | grep -c 'mcp_guard: refused by')
mcp "INSERT INTO d1.t VALUES (8)" >/dev/null
after=$(docker logs "$CNAME" 2>&1 | grep -c 'mcp_guard: refused by')
expect "mcp.log_denials = OFF writes nothing" "$after" "^$before$"
sql "SET GLOBAL mcp.log_denials = ON" >/dev/null

# --- performance_schema.mcp_tool_calls -------------------------------------------------------------
# Statements labeled by mysql-mcp-server (/* mcp:tool=... req=... */) are grouped per tool call.
# --comments: older clients strip comments by default.
mcpc() { docker exec -i "$CNAME" mysql --default-character-set=utf8mb4 -h127.0.0.1 -umcp -p${MCP_PASS} -N --batch --comments -e "$1" 2>&1 | grep -v "Using a password"; }
calls() { sql "SELECT CONCAT_WS(',', TOOL, ACCOUNT, STATEMENTS, ERRORS, DENIED) FROM performance_schema.mcp_tool_calls WHERE REQUEST_ID = '$1'"; }
expect "mcp.tool_calls_history_size default" "$(sql "SELECT @@mcp.tool_calls_history_size")" "^1000$"
expect "mcp_tool_calls empty before any labeled statement" "$(sql "SELECT COUNT(*) FROM performance_schema.mcp_tool_calls")" "^0$"
mcpc "/* mcp:tool=list_tables req=t-1 */ SELECT 1; /* mcp:tool=list_tables req=t-1 */ SELECT COUNT(*) FROM d1.t" >/dev/null
expect "a tool call with two statements" "$(calls t-1)" "^list_tables,mcp@%,2,0,0$"
mcpc "/* mcp:tool=run_query req=t-2 */ INSERT INTO d1.t VALUES (7)" >/dev/null
expect "a refused tool call counts denied and errors" "$(calls t-2)" "^run_query,mcp@%,1,1,1$"
mcpc "/* mcp:tool=run_query req=t-3 */ SELECT * FROM mysql.user" >/dev/null
expect "a table-level refusal is counted" "$(calls t-3)" "^run_query,mcp@%,1,1,1$"
mcpc "/* mcp:tool=run_query req=t-4 */ SELECT SLEEP(0.2)" >/dev/null
expect "latency is measured" "$(sql "SELECT LATENCY_US >= 200000 AND LAST_SEEN >= FIRST_SEEN FROM performance_schema.mcp_tool_calls WHERE REQUEST_ID = 't-4'")" "^1$"
mcpc "SELECT 1; /* not a label */ SELECT 2; /* mcp:tool=x */ SELECT 3" >/dev/null
docker exec -i "$CNAME" mysql -h127.0.0.1 -uapp -papppass1 --comments -e "/* mcp:tool=list_tables req=t-app */ SELECT 1" >/dev/null 2>&1
expect "unlabeled statements and other accounts add no rows" "$(sql "SELECT COUNT(*) FROM performance_schema.mcp_tool_calls")" "^4$"
expect "rows read in order and by a self-join" "$(sql "SELECT GROUP_CONCAT(REQUEST_ID ORDER BY REQUEST_ID DESC), (SELECT COUNT(*) FROM performance_schema.mcp_tool_calls a JOIN performance_schema.mcp_tool_calls b USING (REQUEST_ID)) FROM performance_schema.mcp_tool_calls")" "^t-4,t-3,t-2,t-1	4$"
expect "mcp_tool_calls is read-only" "$(sql "DELETE FROM performance_schema.mcp_tool_calls")" "ERROR"

status=$(sql "SHOW GLOBAL STATUS LIKE 'mcp.%'")
expect "status: statements_denied counted" "$status" "mcp.statements_denied	[1-9]"
expect "status: table_access_denied counted" "$status" "mcp.table_access_denied	[1-9]"
expect "status: statements_total counted" "$status" "mcp.statements_total	[1-9]"
expect "status: no MCP session left" "$status" "mcp.sessions_connected	0"
expect "status: watchdog_kills counted" "$status" "mcp.watchdog_kills	[1-9]"

# --- persistence and restart -----------------------------------------------------------------------
sql "SET PERSIST mcp.allowed_schemas = 'd1'" >/dev/null
docker restart "$CNAME" >/dev/null && wait_ready
expect "loaded again after restart" "$(sql "SHOW PRIVILEGES" | awk '{print $1}')" "MCP_USER"
expect "persisted mcp.allowed_schemas" "$(sql "SELECT @@mcp.allowed_schemas")" "^d1$"
denied "persisted allowed_schemas enforced after restart" "$(mcp "SELECT * FROM d2.t")" "mcp.allowed_schemas"
sql "CREATE USER sva@'%' IDENTIFIED BY 'svapass1'; GRANT SYSTEM_VARIABLES_ADMIN ON *.* TO sva@'%'" >/dev/null
expect "SET PERSIST mcp.* needs MCP_ADMIN (SYSTEM_VARIABLES_ADMIN is not enough)" "$(as sva svapass1 "SET PERSIST mcp.read_only = OFF")" "ERROR 1227 .*MCP_ADMIN"
sql "RESET PERSIST mcp.allowed_schemas; SET GLOBAL mcp.allowed_schemas = ''" >/dev/null

# --- uninstall ---------------------------------------------------------------------------------
# With the test hook, the uninstall happens while a watchdog kill is blocked (as it is on
# 8.4 by the uninstall itself, which holds the component registry locked): DO SLEEP(1.5)
# passes the 1 s floor, its kill starts at 1 s and stays blocked for 8 s, and the session
# is gone when the UNINSTALL comes. The uninstall waits 2 s for the kill, then leaves
# the watchdog thread behind and goes through; it must not fail (a component whose
# unload failed is no longer shown any statement by the server, while its variables say
# it is on). Everything below then runs after it, the reinstall in the library the
# thread kept mapped, and the thread finishes its kill session somewhere in between.
un_blocked=0
if has_test_hook test_kill_delay_ms; then
	un_blocked=1
	sql "SET GLOBAL mcp.max_execution_time_ms = 1000; SET GLOBAL mcp.test_kill_delay_ms = 8000" >/dev/null
	mcp "DO SLEEP(1.5)" >/dev/null 2>&1
fi
un_t0=$(date +%s%N)
expect "UNINSTALL COMPONENT" "$(sql "UNINSTALL COMPONENT 'file://component_mcp_guard'")" "^$"
un_ms=$((($(date +%s%N) - un_t0) / 1000000))
if [ "$un_blocked" = 1 ]; then
	if [ "$un_ms" -ge 1500 ] && [ "$un_ms" -le 6000 ]; then ok "UNINSTALL COMPONENT with a blocked kill in flight waits 2 s for it and goes through (${un_ms} ms)"; else bad "UNINSTALL COMPONENT with a blocked kill in flight waits 2 s for it and goes through" "took ${un_ms} ms"; fi
	expect "the watchdog thread left behind is logged" "$(docker logs "$CNAME" 2>&1 | grep -c 'mcp_guard: watchdog: a kill session did not return in time at uninstall or shutdown')" "^1$"
else
	skip "uninstall with a blocked kill (4 checks)" "guard built without MCP_GUARD_TEST_HOOKS: mcp.test_kill_delay_ms does not exist"
fi
expect "MCP_ADMIN unknown after uninstall" "$(sql "GRANT MCP_ADMIN ON *.* TO app@'%'")" "ERROR"
expect "mcp.* variables gone after uninstall" "$(sql "SHOW VARIABLES LIKE 'mcp.%'")" "^$"
expect "performance_schema.mcp_tool_calls gone after uninstall" "$(sql "SELECT COUNT(*) FROM performance_schema.mcp_tool_calls")" "ERROR 1146"
expect "no enforcement after uninstall" "$(mcp "INSERT INTO d1.t VALUES (5); SELECT COUNT(*) FROM d1.t")" "^2$"
# A session connected before INSTALL COMPONENT is classified at its first statement after it.
# The client is connected and idle (no statement running) through the install; its INSERT is
# then sent over the same connection, through a FIFO.
early_dir=$(mktemp -d)
mkfifo "$early_dir/in"
docker exec -i "$CNAME" mysql --default-character-set=utf8mb4 -h127.0.0.1 -umcp -p${MCP_PASS} -N <"$early_dir/in" >"$early_dir/out" 2>&1 &
early=$!
exec 3>"$early_dir/in"
idle_mcp() { sql "SELECT COUNT(*) FROM performance_schema.processlist WHERE USER = 'mcp' AND COMMAND = 'Sleep'"; }
for _ in $(seq 1 40); do [ "$(idle_mcp)" = 1 ] && break; sleep 0.25; done
expect "the MCP session is connected and idle before the install" "$(idle_mcp)" "^1$"
expect "reinstalled while an MCP session is connected" "$(sql "INSTALL COMPONENT 'file://component_mcp_guard'")" "^$"
printf 'INSERT INTO d1.t VALUES (6);\n' >&3
exec 3>&-
wait "$early"
denied "a session connected before INSTALL is guarded at its first statement after it" "$(grep -v "Using a password" "$early_dir/out")" "mcp.read_only"
rm -rf "$early_dir"
if [ "$un_blocked" = 1 ]; then
	# The reinstalled guard has a watchdog thread of its own, whatever the one left behind
	# is doing (it wakes about now, finds its kill refused and ends).
	sql "SET GLOBAL mcp.max_execution_time_ms = 1000" >/dev/null
	start=$(date +%s); un_killed=$(mcp "DO SLEEP(5)"); took=$(($(date +%s) - start))
	if [ "$took" -le 3 ]; then ok "reinstalled after that uninstall: the watchdog kills (${took}s)"; else bad "reinstalled after that uninstall: the watchdog kills" "took ${took}s out='$un_killed'"; fi
	sleep 6   # the thread left behind has finished by now: the server must still be there
	expect "reinstalled after that uninstall: the server is up and the guard enforces" "$(mcp "CREATE TABLE d1.un (a INT)")" "ERROR 1290 .*mcp.read_only"
	sql "SET GLOBAL mcp.max_execution_time_ms = 0" >/dev/null
fi

# --- lower_case_table_names = 1: allowed_schemas compares case-insensitively ---------------------
docker run -d --name "$CNAME_LCTN" -e MYSQL_ROOT_PASSWORD=testpass "mysql:$TAG" --lower-case-table-names=1 >/dev/null
CNAME_MAIN=$CNAME
CNAME=$CNAME_LCTN
if wait_ready; then
	docker cp "$SO" "$CNAME:$PLUGIN_DIR/component_mcp_guard.so" &&
		docker exec -u 0 "$CNAME" chmod 0644 "$PLUGIN_DIR/component_mcp_guard.so"
	sql "INSTALL COMPONENT 'file://component_mcp_guard'; GRANT MCP_ADMIN ON *.* TO root@'%'; GRANT MCP_ADMIN ON *.* TO root@localhost;
CREATE DATABASE Shop; CREATE TABLE Shop.t (i INT); CREATE DATABASE other; CREATE TABLE other.t (i INT);
CREATE USER mcp@'%' IDENTIFIED BY '${MCP_PASS}'; GRANT SELECT ON *.* TO mcp@'%'; GRANT MCP_USER ON *.* TO mcp@'%'" >/dev/null
	expect "lower_case_table_names=1: SET GLOBAL mcp.allowed_schemas = 'Shop'" "$(sql "SET GLOBAL mcp.allowed_schemas = 'Shop'")" "^$"
	expect "lower_case_table_names=1: allowed_schemas 'Shop' allows shop" "$(mcp "SELECT COUNT(*) FROM Shop.t")" "^0$"
	denied "lower_case_table_names=1: other schemas still denied" "$(mcp "SELECT COUNT(*) FROM other.t")" "mcp.allowed_schemas"
	# A fresh server: its first minute of refusals is logged up to 10 lines, then held back.
	for _ in $(seq 1 15); do mcp "SELECT COUNT(*) FROM other.t" >/dev/null; done
	expect "error log rate limit: 16 refusals in a minute, 10 lines" "$(docker logs "$CNAME" 2>&1 | grep -c 'mcp_guard: refused by')" "^10$"
else
	bad "lower_case_table_names=1 server" "did not start"
fi
CNAME=$CNAME_MAIN

if [ "$SKIP" = 0 ]; then
	echo "== mysql:$TAG: $PASS passed, $FAIL failed"
else
	echo "== mysql:$TAG: $PASS passed, $FAIL failed, $SKIP skipped"
fi
[ "$FAIL" = 0 ]
