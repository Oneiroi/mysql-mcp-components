# MCP components

Server-side components for [mysql-mcp-server](https://github.com/askdba/mysql-mcp-server), designed in its [RFC 0001](https://github.com/askdba/mysql-mcp-server/blob/main/docs/rfc/0001-mysql-component-architecture.md). `scripts/build-components-docker.sh mysql-<version> <out-dir>` builds `component_mcp_guard.so` for that exact MySQL release (add `BUILD_ENDPOINT=ON` for `component_mcp` on 26.10). They were developed in [askdba/myvector](https://github.com/askdba/myvector), where their earlier issues and pull requests live.

Release **1.0.0** (the components share the repository's version; the tool pack has its own).

| Component | What it is | Servers |
|---|---|---|
| `component_mcp_guard` | Enforces MCP policy inside `mysqld`: identity, read-only and schema rules, time limit, error and audit logs, status variables | MySQL 8.4, 9.7, 26.10 |
| `mysql_mcp` SQL tool pack ([`sql/mcp/`](../sql/mcp)) | Stored procedures for the catalog tools, version 1.0.0 | MySQL 8.0 to 26.10, MariaDB 11.4, 12.3 |
| `component_mcp` | An MCP Streamable HTTP endpoint inside `mysqld`, with 20 tools; requires `component_mcp_guard` | MySQL 26.10 |

**Maintainer:** [@askdba](https://github.com/askdba) owns the C++ code of these components (RFC 0001 §10). `.github/CODEOWNERS` routes reviews to them.

## component_mcp_guard

Enforces a policy on the sessions of mysql-mcp-server, inside `mysqld`, so a client cannot widen it. Grants stay the primary control (MCP accounts should be `SELECT`-only); the guard covers what grants cannot express: a kill switch, read-only even when an account has write grants, and schema limits for accounts with global `SELECT`.

### Install

```sql
-- copy component_mcp_guard.so into @@plugin_dir first: the build for this server's
-- exact release (a build for another patch release, even 8.4.8 on 8.4.11, can crash it)
INSTALL COMPONENT 'file://component_mcp_guard';
GRANT MCP_ADMIN ON *.* TO 'dba'@'%';          -- who may change mcp.* settings
GRANT MCP_USER  ON *.* TO 'mcp'@'%';          -- the account mysql-mcp-server uses
GRANT EXECUTE   ON mysql_mcp.* TO 'mcp'@'%';  -- if the SQL tool pack is installed
```

The guard requires `component_reference_cache` (loaded by the server at startup from `plugin_dir`, part of every MySQL package): event tracking reaches components through it, so without it the guard would load but see no statements. It fails closed instead: `INSTALL COMPONENT` fails with error 3534 ("Cannot satisfy dependency for service 'reference_caching_channel'"), and `component_mcp`, which requires the guard, cannot be installed either. At a restart, the server's persisted-component loader logs a component that fails to load and starts anyway, so if the cache is missing then, the guard is not loaded: `component_mcp` is not either, but plain logins of `MCP_USER` accounts are then governed by their grants alone. Grant MCP accounts only what they may do without the guard, and after a restart check that the guard is loaded: `SHOW STATUS LIKE 'mcp.%'` returns its status variables only then. Installing the cache later (`INSTALL COMPONENT`) satisfies the requirement but does not repair event tracking, which the server sets up at startup: the guard then loads and sees nothing. `component_mcp` checks for that itself: before its first call as an `MCP_USER` account (the only sessions the guard counts and restricts) it reads the guard's `mcp.statements_total` twice in the call's session, and if the count does not rise it refuses the call (error 1290, "component_mcp_guard receives no statements") until the server is restarted with the cache.

`UNINSTALL COMPONENT 'file://component_mcp_guard'` removes the privileges, variables and status variables. If the watchdog is in the middle of a kill at that moment, the uninstall waits for it for up to 2 seconds. (On 8.4 the server holds the component registry locked during an uninstall, and a kill session needs the registry, so the kill may be waiting for the uninstall itself: waiting for it without a bound would hang the server.) If the kill has not returned by then, the uninstall goes through all the same: the watchdog thread is left to finish on its own (it sends no `KILL` any more and ends when its kill session returns), the error log says so, and `component_mcp_guard.so` stays mapped until the server restarts, so a replaced library file takes effect only after a restart; `INSTALL COMPONENT` works as usual meanwhile. The uninstall does not fail for this, because the server stops showing statements to a component whose unload failed while its variables stay in place. Server shutdown unloads the guard the same way and behaves the same. Grants of `MCP_USER` and `MCP_ADMIN` stay in the grant tables until revoked.

### Docker images (mysql-mcp)

`ghcr.io/askdba/mysql-mcp:<8.4|9.7|26.10>` (amd64, arm64; also tagged with the exact release, such as `8.4.13`, and, to pin one release of the components, with both plus its version, such as `26.10-1.0.0`) is the official `mysql` image of the release the component was built for, with `component_mcp_guard` and the `mysql_mcp` SQL tool pack, and on 26.10 `component_mcp`, the MCP endpoint (off unless `MYSQL_MCP_HTTP_TOKEN` is set). On first start, with an empty data directory, it installs both, grants `MCP_ADMIN` to the root accounts, and reads these settings:

| Variable | Effect |
|---|---|
| `MYSQL_MCP_USER`, `MYSQL_MCP_PASSWORD` | Create this account (host `%`; a plain name of up to 32 characters from `A-Z a-z 0-9 _ . -`) for mysql-mcp-server, with `MCP_USER`, `EXECUTE` on `mysql_mcp` and `SELECT, SHOW VIEW` on the databases below. |
| `MYSQL_MCP_DATABASES` | Comma-separated databases the account may read. The default is `MYSQL_DATABASE`. |
| `MYSQL_MCP_ALLOWED_SCHEMAS` | Persisted as `mcp.allowed_schemas`. |
| `MYSQL_MCP_MAX_EXECUTION_TIME_MS` | Persisted as `mcp.max_execution_time_ms`. |
| `MYSQL_MCP_HTTP_TOKEN` | 26.10 only. Installs `component_mcp` and maps this bearer token (at least 32 characters, e.g. `openssl rand -hex 32`) to `MYSQL_MCP_USER`, which it requires: only its SHA-256 is stored, in `mysql.mcp_tokens`. More tokens can be added to that table later. On an image without `component_mcp` the container does not start. |
| `MYSQL_MCP_HTTP_PORT` | The endpoint's port, default 33480 (exposed). |
| `MYSQL_MCP_HTTP_BIND_ADDRESS` | Default `0.0.0.0`, so the endpoint is reachable from outside the container, over HTTPS. Plain HTTP only on a loopback address. |
| `MYSQL_MCP_HTTP_SSL_CERT`, `MYSQL_MCP_HTTP_SSL_KEY` | PEM files for HTTPS, set together. The default is the server's own certificate in the data directory (`server-cert.pem`, self-signed unless replaced), so clients must trust it or skip verification. |

The other settings keep their defaults (read-only on). The settings are checked before the data directory is initialized, and a container with an invalid combination does not start. Once the data directory exists they are not used or checked again. For example, `MYSQL_MCP_USER` must differ from `MYSQL_USER` (or the user in `MYSQL_USER_FILE`), because the official entrypoint gives that account all privileges on `MYSQL_DATABASE`. The health check asks mysqld for the port it uses (command line and option files, as mysqld resolves them) and pings it without logging in as root. The official image's own variables (`MYSQL_ROOT_PASSWORD`, `MYSQL_DATABASE`, ...) work as usual.

```sh
docker run -d -p 3306:3306 -e MYSQL_ROOT_PASSWORD=secret -e MYSQL_DATABASE=shop \
  -e MYSQL_MCP_USER=mcp -e MYSQL_MCP_PASSWORD=mcp-secret ghcr.io/askdba/mysql-mcp:9.7
MYSQL_DSN='mcp:mcp-secret@tcp(127.0.0.1:3306)/shop' mysql-mcp-server
```

With the endpoint (26.10), an MCP client talks to `mysqld` directly, with no mysql-mcp-server:

```sh
TOKEN=$(openssl rand -hex 32)
docker run -d -p 33480:33480 -e MYSQL_ROOT_PASSWORD=secret -e MYSQL_DATABASE=shop \
  -e MYSQL_MCP_USER=mcp -e MYSQL_MCP_PASSWORD=mcp-secret -e MYSQL_MCP_HTTP_TOKEN="$TOKEN" \
  ghcr.io/askdba/mysql-mcp:26.10
# MCP Streamable HTTP endpoint: https://<host>:33480/mcp, header "Authorization: Bearer $TOKEN"
```

The token is passed in the environment, as the official image does for `MYSQL_ROOT_PASSWORD`: anyone who can inspect the container can read it. Rotate it by inserting a new hash into `mysql.mcp_tokens` and deleting the old row (see [Token table](#token-table)).

The images are built and published on each release of this repository (`docker-publish.yml`, on a `v*` tag). `scripts/test-mysql-mcp-image.sh <image>` tests the first-start setup, and the endpoint where the image has it. CI runs it on each version (`ci.yml`, job `mcp-guard`) and on the 26.10 image with `component_mcp` (job `mcp-endpoint`).

### MCP sessions

A session is an **MCP session** when its account holds `MCP_USER` and not `MCP_ADMIN`. This is decided at connect and at `COM_CHANGE_USER`, from privileges only; connection attributes and statement comments cannot change it.

- `MCP_ADMIN` holders are never guarded. After the component is installed, `GRANT ALL ON *.*` includes both privileges, so an administrator granted that way is not put under the guard.
- **Privilege changes take effect at the next connection.** A session's status is decided once (at connect, at `COM_CHANGE_USER`, or at its first statement if neither was seen) and kept. Sessions connected when `MCP_USER` / `MCP_ADMIN` is granted or revoked keep their previous status; disconnect them (`KILL CONNECTION`) or have the client reconnect after such a change. Sessions already connected when the component is installed are classified at their next statement.
- Grant `MCP_USER` to the account itself; a role activated later with `SET ROLE` is not considered.
- **Sessions opened by components.** A component can run SQL as an account through the command services: a `"local"` session that impersonates the account, as `component_mcp` (RFC 0001 Phase 4) and `component_mysql_rest_service` do. Such a session raises no connection event the guard can use, and it starts **unaudited**: the guard receives no events for it until the component emits `MYSQL_AUDIT_CONNECTION_CONNECT` for the session's THD, which turns auditing on. The guard then classifies the session from its privileges at its first statement. (The CONNECT callback runs on the component's thread, where the session is not current, so the guard does not classify it there.)
  - The server starts these sessions **unaudited**: no statement or connection event reaches any audit consumer, the guard included.
  - A component that runs SQL for MCP accounts must therefore emit `MYSQL_AUDIT_CONNECTION_CONNECT` for the session's THD after connecting (`mysql_audit_api_connection`), and `..._DISCONNECT` before closing. The CONNECT event turns auditing on.
  - `component_mcp` does this. A component that doesn't runs its SQL unseen by the guard and by audit log plugins.
  - `scripts/test-mcp-guard.sh` checks both cases with a test-only component (`src/mcp/guard/test/component_mcp_session_probe.cc`).

### Settings

| Variable | Default | Effect on MCP sessions |
|---|---|---|
| `mcp.enabled` | `ON` | `OFF` refuses new MCP connections and every statement of existing ones (kill switch). |
| `mcp.read_only` | `ON` | Only reads, whatever the account's grants (below). |
| `mcp.deny_system_schemas` | `ON` | No table access in `mysql` and `sys`. `sys` is views and routines over Performance Schema, which raise no table access event, so it is refused in the statement text: any name qualified with `sys.` (a view, a function, a procedure; also a column of a table aliased `sys`), and every statement while `sys` is the current schema except the `USE` that leaves it. Performance Schema is limited to the allow-list the tools actually read (`performance_schema.global_status`, `global_variables` and the guard's own `mcp_tool_calls`); every statement is refused while `performance_schema` is the current schema, except the `USE` that leaves it, and elsewhere a name qualified with `performance_schema.` must be one of those three tables, and a `SHOW` statement may not name `performance_schema` at all (the rest can carry other sessions' SQL text, variable values or lock data; restricted data exposed through a view is a grants matter — see Limits). So the allow-listed tables are read by their qualified names, from another current schema. Other `information_schema` tables stay readable (grants govern them). |
| `mcp.allowed_schemas` | empty | Comma-separated schemas whose tables MCP sessions may access; blank means all. A value with no names in it, such as `,`, allows none. Names are compared exactly, or case-insensitively when `lower_case_table_names` is 1 or 2. The system schemas above are governed by `mcp.deny_system_schemas`, and `mysql_mcp` is always allowed. |
| `mcp.max_execution_time_ms` | 0 | Time limit for their statements, which they cannot raise; 0 turns the guard's limit off (the server's own limits still apply) (below). |
| `mcp.log_denials` | `ON` | Write refusals to the error log, at most 10 lines a minute (below). |
| `mcp.tool_calls_history_size` | 1000 | Tool calls kept in `performance_schema.mcp_tool_calls` (below); 0 keeps none. Read-only: set it at startup or in `INSTALL COMPONENT ... SET`. |

`SET GLOBAL` and `SET PERSIST` of `mcp.*` need `MCP_ADMIN` on top of `SYSTEM_VARIABLES_ADMIN`. Persisted values load at startup as usual. Values given in `INSTALL COMPONENT ... SET` are taken from the installer.

### What mcp.read_only allows

Statements are classified by the server's `sql_command`, so the decision does not depend on parsing. Allowed:

- `SELECT` (including `EXPLAIN`), every `SHOW`, `DO`, `USE`, `HELP`, `CHECK`, `CHECKSUM`, `HANDLER` reads, `KILL`, transaction control (`BEGIN`, `COMMIT`, `ROLLBACK`, savepoints), `SIGNAL`/`RESIGNAL`, `GET DIAGNOSTICS`, `UNLOCK TABLES`.
- `SET` of session and user variables.
- `CALL` into the tool pack: `CALL mysql_mcp.<routine>(...)`, schema-qualified.
- `PREPARE`, `EXECUTE`, `DEALLOCATE PREPARE`: the executed statement raises its own event and is checked as itself. Statements sent as binary-protocol prepared statements (as the Go driver does) are checked the same way.

Denied: everything else, including any `sql_command` a future server adds. Every admitted statement's text is also scanned, after string literals and comments are removed (MySQL executable comments `/*! ... */` count as code when their version marker is at or below the running server version and are skipped like the server skips them when newer; MariaDB `/*M! ... */` is an ordinary comment on MySQL and is always skipped) — the scan covers all admitted commands, not a list that drifts, because any of them can evaluate an expression. Where a string ends depends on `sql_mode` (`NO_BACKSLASH_ESCAPES`, `ANSI_QUOTES`), which a session may change, so the text is read both with and without backslash escapes and both with and without ANSI quoting, and a statement is denied if any reading finds one of these:

- `LOAD_FILE(...)`, in any allowed statement: the scan runs for every command `mcp.read_only` admits (any of them can evaluate an expression — `KILL`'s thread id, a `HANDLER ... READ ... WHERE`, a `CALL` argument), not a list that drifts. A backquoted or ANSI-quoted `` `LOAD_FILE` ``/`"LOAD_FILE"` followed by `(` resolves to the native function and is denied; a quoted name not followed by `(` is a column or table name and stays allowed.
- Session charset guard: MCP clients must use `utf8mb4`. Every check the guard makes on statement text depends on the server lexing that text the way the guard reads it, so the charset is checked first, whenever any text check is in effect (`mcp.read_only`, `mcp.deny_system_schemas`, `mcp.allowed_schemas` or `mcp.max_execution_time_ms`); a refusal names the first of those options that is on. A statement the client sends while the session's `character_set_client` is anything but `utf8mb4` is refused, pure ASCII included; the one exception is `SET NAMES utf8mb4`, which recovers the session on the same connection. `utf8mb3` is accepted alongside `utf8mb4`: the server creates the sessions that components open through the command service (those of `component_mcp`) with `utf8mb3`, and the guard reads both alike. Note that the `mysql` command-line client picks `latin1` when the locale is `C`/`POSIX` (the default in containers): an MCP account used that way needs `--default-character-set=utf8mb4`. (The server reports `binary`, not the client's charset, for statements it rewrites before showing them to audit consumers: `PREPARE` and the statements that carry passwords. Those are not refused by this rule; a client that really sets `binary` may send bytes 0x00-0x7E only. What the server shows for `PREPARE name FROM '...'` is its own text, `PREPARE name FROM ...`, with the statement name in `utf8`, and the guard reads it as that in a session that has only used `utf8mb4`/`utf8mb3`, so a statement name may have non-ASCII characters there.) Statements inside stored programs run under the charset the program was created with, which the client does not choose (`mysql_mcp.sql` creates the tool pack under `utf8mb4`; a pack installed from an earlier version of the file by a client in a `C` locale is `latin1` — see the upgrade note below). For those the rule is: under `utf8mb4` or `utf8mb3` no restriction; under the other charsets whose lexing of ASCII was measured to match (`latin1`, `latin2`, `latin5`, `latin7`, `ascii`, `binary`, `cp1250`, `cp1251`, `cp1256`, `cp1257`, `cp850`, `cp852`, `cp866`, `cp932`, `sjis`, `gbk`, `gb2312`, `gb18030`, `big5`, `euckr`, `eucjpms`, `ujis`, `tis620`, `koi8r`, `koi8u`, `greek`, `hebrew`, `armscii8`, `dec8`, `geostd8`, `hp8`, `keybcs2`, `macce`, `macroman`) a statement containing a byte outside 0x00-0x7E is refused; under any other charset (`swe7`, where `@ [ \ ] ^ { | } ~` and the backquote are letters, or one a later server adds) every statement is refused. The reasons: in `gbk`, `gb18030`, `big5`, `sjis` and `cp932` a backslash (0x5C) can be a multibyte trail byte, so a trail byte could hide `LOAD_FILE` from the scan while the server executes it; in the single-byte charsets a high byte can be whitespace to the server (0xA0 in `latin1`) where the scan sees one word, which could join `FROM` to a table name or `LOAD_FILE` to its parenthesis. If the session's client charset cannot be read, the check fails closed.
- Prepared statements and the charset guard: the server lexes a prepared statement once, with the client charset in effect at `PREPARE` (or `COM_STMT_PREPARE`), and the guard sees its text only when it is executed, with the parameter values written into it, under the charset current then. Once a session has had a client charset other than `utf8mb4`/`utf8mb3`, the execution of any prepared statement whose text or parameter values contain non-ASCII bytes is therefore refused for the rest of the session (until `COM_CHANGE_USER`, which discards its prepared statements), whatever the charset is at `EXECUTE`: `PREPARE` under `gbk`, `SET NAMES utf8mb4`, `EXECUTE` cannot get text past the scan that the server read differently. If that other charset was one that is not measured (`swe7`), every prepared-statement execution is refused, pure ASCII included. This covers SQL `PREPARE`/`EXECUTE` and the binary protocol. A session that has only ever used `utf8mb4` is not affected, and after another charset pure-ASCII prepared statements and non-ASCII statements sent as text under `utf8mb4` still run. A stored program runs, and prepares, under the client charset it was created with (`information_schema.ROUTINES.CHARACTER_SET_CLIENT`), so calling a tool-pack procedure that was installed by a client connected with another charset counts as that charset: install the tool pack over a `utf8mb4` connection (`mysql --default-character-set=utf8mb4 < mysql_mcp.sql`) if MCP sessions send non-ASCII parameter values in prepared statements. Two cases are outside the rule: a session that was already connected, with statements prepared, when the guard was installed, and a statement prepared by a stored program that runs no other statement under its charset (reachable only with `mcp.read_only` off).
- **Upgrading: re-import the tool pack.** The tool pack's procedures build their statements with `PREPARE`, so the rule above applies to them: a pack whose routines were created under `latin1` (any pack installed before `mysql_mcp.sql` began with `SET NAMES utf8mb4`, by a `mysql` client in a `C` locale — the Docker image's first-start import was one) has every call with a non-ASCII argument refused, for example `CALL mysql_mcp.list_tables('数据')`, and the session's later prepared statements with non-ASCII text with it. Calls with ASCII arguments are unaffected. The Docker image imports the pack only when it initializes a new data directory, so an existing data directory keeps its old routines after an image or component upgrade. Check with `SELECT ROUTINE_NAME, CHARACTER_SET_CLIENT FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA = 'mysql_mcp' AND CHARACTER_SET_CLIENT <> 'utf8mb4'`; if it returns rows, import the file again as an administrator (`mysql < mysql_mcp.sql`; in the image the file is `/usr/share/mysql-mcp/mysql_mcp.sql`). The import drops and re-creates the routines: `EXECUTE ON mysql_mcp.*` grants are kept, grants on individual procedures are dropped with them and must be given again. The error log line for such a refusal says so ("re-import mysql_mcp.sql for the tool pack, under utf8mb4").
- `SELECT ... INTO OUTFILE` / `INTO DUMPFILE`.
- Locking reads: `FOR UPDATE`, `FOR SHARE`, `LOCK IN SHARE MODE`.
- `SET GLOBAL`, `SET PERSIST`, `SET PERSIST_ONLY`, `@@global.`, `@@persist.`.
- `CALL` of anything outside `mysql_mcp`, or an unqualified `CALL`.

Table access events catch writes the statement class cannot see, for example a stored function that inserts, called from a `SELECT`.

Because of the double reading, a `SELECT` whose string literal contains a backslash-escaped quote followed by text such as `FOR UPDATE` (`'it\'s FOR UPDATE'`) is denied even though it only reads. Write such a literal with a doubled quote (`'it''s FOR UPDATE'`) instead.

`CALL` is allowed for any routine in the `mysql_mcp` schema, not only the tool pack's. Keep only the tool pack in `mysql_mcp` (it is installed and dropped as a whole).

### Time limit (mcp.max_execution_time_ms)

When an MCP session connects, the guard sets its session `max_execution_time` to `mcp.max_execution_time_ms`, so its top-level read-only `SELECT` statements stop after that many milliseconds (error 3024). The session may lower it, but not raise it. These are refused with error 1290 naming `mcp.max_execution_time_ms`:

- `SET [SESSION] max_execution_time` (or `@@max_execution_time`) to 0, above the limit, or to anything but a literal (`DEFAULT`, an expression, a variable).
- The optimizer hints `MAX_EXECUTION_TIME(n)` and `SET_VAR(max_execution_time = n)` with such a value.
- A `SET` assignment, or a `SET_VAR` hint, of any variable whose name has a non-ASCII character, whatever the value. The server finds a system variable by name under the `utf8mb3_general_ci` collation, so `max_éxecution_time` is `max_execution_time`; the guard does not reimplement the collation and refuses every such name while a floor is set. This also refuses `SET @é = 1` (write ``SET @`é` = 1``); non-ASCII values and strings are not affected. The same collation ignores trailing spaces, so a quoted ``SET `max_execution_time ` = 0`` is refused like the plain name.

The server timer does not cover `DO`, stored-program calls, lock waits or statements inside stored programs. The guard therefore also registers every top-level MCP statement with a watchdog while the floor is nonzero. The outermost statement's deadline governs: an `EXECUTE` (a statement of its own, or one inside a stored procedure) is followed by a top-level start and end for the prepared statement it runs, so the guard counts the session's open top-level statements and only the outermost one registers — and only the outermost end removes the registration. An inner registration would orphan the outer's ticket (re-killing the session every 5 seconds forever); an inner end removing it would leave the outer statement unwatched while it runs. The count does not rely on every start being followed by its end, which the server does not guarantee (it raises no end when another audit consumer refuses the same start event, nor on some early returns): a top-level start that is not the prepared statement of a pending `EXECUTE` begins a new client statement, so the guard then forgets whatever was still open and drops its registration before registering the new statement. The server can run a prepared statement more than once for one `EXECUTE` (after a table it uses has changed, the first execution ends with error 1615 and the statement is prepared and run again; likewise when it moves between the primary and a secondary engine): the guard takes the start that follows such an end for the same `EXECUTE`, not for a new client statement. If the start that lost its end was an `EXECUTE`'s own, the next statement is taken for its prepared statement once (it keeps the inherited ticket deadline — fixed when the ticket was created and unchanged by a later floor reduction, or none if the floor was 0; with no old ticket only the session `max_execution_time` timer applies, which covers `SELECT` but not `DO`, calls or lock waits) and the statement after that starts clean. Past the floor, a command-service session of the same account sends `KILL QUERY`, retrying every 5 seconds while the statement runs; kills are sequential in ticket order. Two things bound that. The kill session first looks the connection up in `SHOW PROCESSLIST` (an account sees its own connections there): if it is running no statement (`Sleep`), the statement the registration was for has ended without the guard being told, so no `KILL` is sent and the registration is dropped. (Otherwise a connection whose statement lost its end and that then sent nothing was sent a `KILL QUERY` every 5 seconds for good.) And after 120 `KILL QUERY` statements that reached the server for one statement (ten minutes of them) the guard stops, logs it once and leaves the statement to the server's own limits: it does not act on them. Refused kills (error 1095, below) do not count towards the 120. A stored procedure whose statements each end quietly when killed, such as `DO SLEEP()`, takes one `KILL` per statement and goes on, so one with more than 120 of them runs unwatched after that; MCP sessions can only call such a procedure if it is in `mysql_mcp`, or with `mcp.read_only` off. `KILL QUERY` names a connection, not a statement, so a kill made for one statement must not arrive after that statement has ended, when the connection may be running its next one; and a kill can be blocked for a long time before it is sent (it needs the component registry, which an `INSTALL` or `UNINSTALL COMPONENT` holds locked, for as long as `component_mcp`'s uninstall waits for a running tool call). The kill session therefore asks the guard once more immediately before it sends its `KILL`: if the statement has ended, nothing is sent. A statement's end does not wait for a kill that has not reached that point, only for a `KILL` that is executing at that moment (normally well under a millisecond), so that it arrives while the server still discards it. That wait is bounded at 5 seconds; should it ever expire, the guard logs it and refuses the session's statements (error 1290, `mcp.max_execution_time_ms`) until the late `KILL` has returned, rather than let it interrupt one of them. The watchdog announces its internal kill session with connection audit events (`MYSQL_AUDIT_CONNECTION_CONNECT`/`DISCONNECT`) so the guard's statement checks and identity gate see its `KILL QUERY`. Before each kill the guard checks, fail-closed, that the kill session's effective account is exactly the registered one; a grant entry that changed mid-statement, or a security context it cannot read, withholds the kill (logged once) instead of acting under another identity. This is cancellation, not a hard real-time bound: a statement that finishes just before the kill keeps its result, an interrupted `SELECT SLEEP()` can return 1 rather than an error, and `DO SLEEP()` can finish with its usual empty result. The watchdog opens its kill session at the deadline, so if the account has been dropped it may be unable to stop a direct client's statement; the HTTP endpoint separately keeps a kill session open for each call and is not affected by that case. MySQL refuses the watchdog's `KILL` with error 1095 when the target session is not running as the registered account at that moment. That is permanent for a proxy-authenticated session (login: the proxy user, effective: the MCP account), which the impersonated account can never kill, and temporary for a session that is inside a `SQL SECURITY DEFINER` routine, which runs as the definer until the routine returns. The watchdog cannot tell the two apart, so it logs error 1095 once per statement and tries the kill again every 5 seconds for as long as the statement runs: a statement that was inside a definer routine at its deadline is stopped at a later attempt, and a proxy session's statement is left to the server's own limits (Limits, below). The kill session sets its own `lc_messages` to `en_US` first: on 8.4 the command service reports no error number for a refused `KILL`, so the guard recognises it by the message text, which would otherwise be in the server's `lc_messages` language.

A changed limit reaches connected MCP sessions at their next statement, and the limit is applied again after `COM_CHANGE_USER` and `COM_RESET_CONNECTION`, which reset session variables. On 9.0 and later the guard reads the MCP session's `max_execution_time` at each of its statements and sets the limit when the value is 0 or above it (a value the session lowered stays), so it subscribes to no command events, which every client's commands would pay for. On 8.4, which cannot read a session variable from a component, it catches `COM_RESET_CONNECTION` through command events, and a changed limit replaces the session's value even when the session had lowered it. Setting it back to 0 leaves their current session value as it is and disables the watchdog for later statements.

### Error log (mcp.log_denials)

Each refusal is written as a warning, with the setting, the connection id and the start of the statement (up to 256 bytes, string literals replaced by `'?'`, line breaks by spaces) or the table:

```
[Warning] [MY-011071] [mcp_guard] mcp_guard: refused by mcp.read_only: MCP connection 11: INSERT INTO d.t VALUES (1)
```

At most 10 lines are written per minute; the number left out is reported with the next line after the minute. String literals are redacted, but numbers and identifiers are kept; turn `mcp.log_denials` off if even those must not reach the error log.

### Audit log

Each refusal is also emitted as an audit message (the `mysql_audit_api_message` service, subclass `MYSQL_AUDIT_MESSAGE_INTERNAL`), so an audit log plugin or component that records message events records it, whatever `mcp.log_denials` says. The component is `mcp_guard`, the producer `component_mcp_guard` and the message `refused`, with these keys:

| Key | Value |
|---|---|
| `option` | the setting that refused it, as in the error |
| `connection_id` | the connection (a number) |
| `statement` | the statement with string literals redacted as in the error log, or `read db.table` / `write db.table` |
| `tool`, `request_id` | the tool call, when the statement is labeled (next section) |

### performance_schema.mcp_tool_calls

mysql-mcp-server starts every statement of a tool call with a label, `/* mcp:tool=<tool> req=<request id> */`. For MCP sessions the guard groups labeled statements into one row per tool call (one request id on one connection), keeping the latest `mcp.tool_calls_history_size` calls:

| Column | Meaning |
|---|---|
| `CONNECTION_ID` | the connection |
| `ACCOUNT` | the session's account, `user@host` as granted |
| `TOOL`, `REQUEST_ID` | from the label |
| `STATEMENTS` | labeled top-level statements of the call |
| `ERRORS` | those that failed, refusals included |
| `DENIED` | refusals by the guard |
| `LATENCY_US` | total time of the statements, in microseconds |
| `FIRST_SEEN`, `LAST_SEEN` | first statement start and last statement end |

```sql
SELECT TOOL, COUNT(*) AS calls, SUM(DENIED) AS denied, SUM(LATENCY_US) / 1000 AS ms
FROM performance_schema.mcp_tool_calls GROUP BY TOOL ORDER BY ms DESC;
```

The table is read-only and lives in memory: it is empty after a restart or reinstall. The label only attributes statements; who is an MCP session is decided by `MCP_USER`, so labels from other accounts are ignored, and a session can write any label it likes (the account column is the trusted one). The label must be at the very start of the statement, which the `mysql` client keeps only with `--comments`.

### Errors

A denial fails the statement with error **1290** (`ER_OPTION_PREVENTS_STATEMENT`), the server's own `read_only` error, naming the setting:

```
ERROR 1290 (HY000): The MySQL server is running with the mcp.read_only option so it cannot execute this statement
```

The option is `mcp.read_only`, `mcp.deny_system_schemas`, `mcp.allowed_schemas` or `mcp.enabled`. A `SET` of `mcp.*` without `MCP_ADMIN` fails with error 1227 (`ER_SPECIFIC_ACCESS_DENIED_ERROR`).

### Status variables

| Variable | Meaning |
|---|---|
| `mcp.sessions_connected` | MCP sessions now connected |
| `mcp.statements_total` | Statements started by MCP sessions (nested statements of stored programs not counted) |
| `mcp.statements_denied` | Statements refused by the statement checks (`mcp.read_only`, `mcp.enabled`), including refused connections |
| `mcp.table_access_denied` | Statements refused by a table access (`mcp.allowed_schemas`, `mcp.deny_system_schemas`, a write under `mcp.read_only` seen only at table level). Add both counters for all refusals |
| `mcp.watchdog_kills` | `KILL QUERY` statements the time-limit watchdog has sent |

### Limits

- `mcp.allowed_schemas` limits **table access**, not catalog metadata: `information_schema` and `SHOW` still list what the account's grants allow.
- With `mcp.deny_system_schemas = ON`, mysql-mcp-server's opt-in `slow_query_log` tool (which reads `mysql.slow_log`) is denied.
- The schema rules apply to a statement's **base tables**. A view in an allowed schema over a table in another schema (or in `mysql`) is denied, nested views included. A view in another schema whose base tables are all allowed is allowed. Performance Schema base tables are an exception: they raise no table-access event through a view either, so this base-table rule does not cover such views; see the Performance Schema bullet below for the direct-text scan and the required grants/view audit.
- **Stored functions and triggers: their reads are not checked by the schema rules.** Their statements run on tables the calling statement has already locked, so the server raises no table access event for them. For example, with `mcp.allowed_schemas = 'd1'`, `SELECT d1.f()` returns data from `d2` if `d1.f()` reads `d2`. Writes inside them are still refused by `mcp.read_only` (a nested statement check), and stored procedures are not affected (`CALL` is limited to `mysql_mcp` under `mcp.read_only`, and a procedure's statements raise their own events). Control this with grants and views: don't give MCP accounts `EXECUTE` on schemas with functions that read data they must not see, and keep every view an MCP account can read free of calls to such functions. That includes views outside its allowed schemas: the rules check a view's base tables, so a view in another schema over allowed tables passes them. A view checks `EXECUTE` on the functions it calls against its own security context, which for `SQL SECURITY DEFINER` (the default) is the view's definer, so the account needs no `EXECUTE` on them (the function's body then runs in the function's own security context): with `mcp.allowed_schemas = 'd1'` and no `EXECUTE` on `d1`, `SELECT d1.f()` is refused, but a view `d1.v AS SELECT d1.f()` still returns `d2`'s data. A `SQL SECURITY INVOKER` function called directly runs with the account's own grants (through a definer view, with the view's definer's), and `mcp.allowed_schemas` doesn't limit it either way. Triggers need no `EXECUTE`: they run, with their definer's privileges, when a statement writes their table. Under `mcp.read_only` (the default) MCP sessions cannot write, so no trigger runs for them. If you turn `mcp.read_only` off, don't give MCP accounts write grants on tables whose triggers read data outside the account's allowed schemas, and review trigger definers. `scripts/test-mcp-guard.sh` keeps a check that shows this, so a server change is noticed ([#2](https://github.com/askdba/mysql-mcp-components/issues/2): a MySQL change is needed for the guard to see these reads).
- A multi-statement packet is checked statement by statement: each statement in it raises its own events.
- **Performance Schema grants still matter through views: don't grant MCP accounts `SELECT` on `performance_schema.*`.** With `mcp.deny_system_schemas = ON` (the default), direct statement references to a `performance_schema` table outside the allow-list (`global_status`, `global_variables`, `mcp_tool_calls`) are denied with error 1290; `mcp.allowed_schemas` does not govern the system schemas, `performance_schema` among them, and with the option off grants alone decide direct reads there. Grants still matter because the direct-text scan does not cover restricted Performance Schema tables reached through a view: a Performance Schema base table raises no table-access event even through one (verified live on 8.4.11). Several of them show other sessions' data to any account with `SELECT` on them, without the `PROCESS` privilege: `threads` (`PROCESSLIST_INFO`, each session's current statement text), the `events_statements_*`, `events_transactions_*` and `events_stages_*` history and summary tables (statement text, digests and query samples), `prepared_statements_instances` (statement text), `user_variables_by_thread` (other sessions' user-variable values) and `data_locks` (key values of locked rows). `performance_schema.processlist` is the exception: it shows other accounts' sessions only with `PROCESS`. The tools need no `performance_schema` grant: the tool pack and mysql-mcp-server read only `global_status` and `global_variables`, which every account can read. So never grant `SELECT ON performance_schema.*` (or a global `SELECT ON *.*`, which includes it) to an MCP account, nor through a role it holds or `@@mandatory_roles`. To check an existing account, list its roles with `SHOW GRANTS FOR 'mcp'@'%'`, then run `SHOW GRANTS FOR 'mcp'@'%' USING` with every role listed there and every role in `@@mandatory_roles`: plain `SHOW GRANTS` does not show privileges that come from roles, and does not list mandatory roles at all, while `USING` shows them, nested roles included. Logging in as the account and reading a table such as `threads` is not enough: it shows only the roles active in that session. Roles that are granted but inactive take effect once they become default roles or `activate_all_roles_on_login` is `ON`, or, with `mcp.read_only` off, after `SET ROLE` (which `mcp.read_only` refuses). Review the views MCP accounts can read as well, so that no view exposes a restricted Performance Schema table (the text-scan bullet below). To let an account read `performance_schema.mcp_tool_calls`, grant that table alone: it lists the tool calls of every MCP account.
- **Statements whose table reads raise no table access events are refused** while `mcp.deny_system_schemas` is on (the default) or `mcp.allowed_schemas` is set. The server raises table access events only for `SELECT`, data changes, `ANALYZE` and `HANDLER READ`, so these statements would otherwise read any table unseen: a subquery in `SET`, `DO`, a `CALL` argument or `SHOW ... WHERE`, and `CHECK TABLE` / `CHECKSUM TABLE`. Read through `SELECT` instead (`SELECT ... INTO @x`). The refusal names the schema rule in effect. `SET`, `SHOW` and `CALL` without subqueries are unaffected.
- Performance Schema engines do not raise table access events. With `mcp.deny_system_schemas = ON`, the guard therefore enforces the rule on the statement text, under every `NO_BACKSLASH_ESCAPES` and `ANSI_QUOTES` reading, and without trying to recognise table positions, aliases or common table expressions. It has two parts. (1) While `performance_schema` is the session's current schema, or the current schema cannot be read, every statement is refused except the `USE` that leaves it (and the `SELECT DATABASE()` the `mysql` client sends before a `USE`): an unqualified name reaches a Performance Schema table only through the current schema. That includes statements that read nothing there, such as `SELECT 1`, a `SHOW` of another schema or a `PREPARE`; an MCP session that connects with `performance_schema` as its default schema must `USE` another one first. (2) With any other current schema, a statement is refused when, in any of those readings, the identifier `performance_schema` is (a) followed by `.` and anything but a table on the allow-list (`global_status`, `global_variables`, `mcp_tool_calls`), in every statement: another table, `performance_schema.*`, a column of a table aliased `performance_schema`; or (b) not followed by `.`, in a `SHOW` statement, which is where a schema is named on its own: `SHOW TABLES FROM performance_schema`, `SHOW COLUMNS FROM t FROM performance_schema`, `SHOW CREATE DATABASE performance_schema`. In any other statement a `performance_schema` without a `.` is a table, column or alias of that name in the current schema and is allowed; `EXPLAIN ... FOR SCHEMA performance_schema` is refused by part (1), because the server makes that schema the current one for the statement. A column of an allow-listed table (`performance_schema.global_status.VARIABLE_NAME`) passes; the same text inside a string literal is not an identifier and does not count. (An earlier version refused (b) in every statement. A string literal is read as code in a reading whose strings end elsewhere than the server's, so that refused `... LIKE 'it\'s' AND TABLE_SCHEMA NOT IN ('information_schema', 'performance_schema', ...)`, which is what the tool pack's `search_tables` and `search_columns` run for a pattern with an apostrophe. A `SHOW` statement with such a pair of literals is still refused.) Both parts over-block on purpose. (An earlier version recognised table positions and CTE scopes so that harmless statements could run inside `performance_schema`; a `WITH` nested in a CTE body made it take a physical table for a CTE, and its cost grew with the square of the number of CTE names.) Statement text longer than 1 MiB is refused while any of the guard's text checks is in effect (`mcp.read_only`, `mcp.deny_system_schemas`, a restricting `mcp.allowed_schemas` or a non-zero `mcp.max_execution_time_ms`): the checks run before the statement starts, where neither the time limit nor `KILL QUERY` reaches, and their cost grows with the text. The error log names the reason ("statement longer than 1 MiB"). MariaDB `/*M! ... */` comments are ordinary comments on MySQL, so their bodies are always skipped. A version marker is 5 digits, plus a 6th digit only when whitespace follows that 6th digit (so a longer digit run uses its first 5 digits as the version and the remaining digits start the body); the marker's body is skipped when that version is newer than the running server version (read from the server's version system variable when the guard initializes), together with one nested comment level inside it, as the server skips it. If the running server version cannot be read at initialization, or the watchdog thread cannot be created (the thread is started even while `mcp.max_execution_time_ms` is 0, because the limit is a dynamic variable), the guard deliberately refuses to load rather than run weaker checks (version 0 would over-scan skipped comment bodies). `component_mcp` requires the guard's query event service (`mcp_guard_query`) and cannot load without it, and for sessions holding `MCP_USER` it also checks live at query time that `mcp.statements_total` advances before running them (refusing with error 1290 if the guard receives no events). Keep MCP clients stopped or network-gated during component upgrades and restarts, start with `component_reference_cache` and both components loaded at server startup, and confirm as root with `SHOW GLOBAL STATUS LIKE 'mcp.statements_total'` that the guard is loaded and counting before resuming MCP traffic; if a new build fails to load, restore a known-working build and restart rather than relying on grants alone. Direct SQL accounts outside `component_mcp` are not gated by `component_mcp` and remain governed by least-privilege grants and network restrictions. **This is a text scan, not a complete enforcement boundary:** restricted Performance Schema data reached through a view is not covered — the statement names only the view, and a Performance Schema base table raises no table-access event even when read through one. Deployments must enforce least-privilege grants on Performance Schema tables (including role-activated grants) and review the views MCP accounts can read, so that no view exposes a restricted Performance Schema table. Other Performance Schema tables remain governed by grants when the option is off.
- With `lower_case_table_names` 1 or 2, the system schema names are compared case-insensitively, as the server compares them.

### Tests

`scripts/test-mcp-guard.sh <mysql-tag> <artifact-dir>` runs install, restart, persistence, uninstall and the enforcement cases, the tool-call table and its labels, views, multi-statement packets, statements without table access events, sessions opened by components, the watchdog's PREPARE/EXECUTE ownership (a prepared statement the server runs twice included), a statement end that is lost on a connection that then idles, proxy-authenticated 1095 handling, a blocked kill against a statement's end, an uninstall and the reinstall after it, the 20-simultaneous-expiries stress run and the parity table below against the official image (308 checks, including a `lower_case_table_names=1` server), and `src/mcp/guard/test_mcp_guard_policy.cc` unit-tests the classification and the SQL scanner. CI (`ci.yml`, job `mcp-guard`) runs both on MySQL 8.4.11, 9.7.2 and 26.10.0. Guard suite builds in CI and in the hash-locked matrix enable `-DMCP_GUARD_TEST_HOOKS=ON` (`MCP_GUARD_TEST_HOOKS=ON scripts/build-components-docker.sh ...`), which adds the test-only global variables `mcp.test_kill_identity_mismatch` (fault-injects the kill-identity mismatch branch), `mcp.test_drop_statement_end` (makes the guard ignore the statement end events of MCP sessions, as when the server raises none) and `mcp.test_kill_delay_ms` (makes every watchdog kill wait that long before it connects, as a kill blocked on the component registry does), default `OFF`, `OFF` and 0 and refused to non-administrators; release builds omit the option (default `OFF`) and neither the hooks nor the variables exist there. Against a guard built without it the suite skips the checks that need them and prints a `SKIP` line for each block. Setting `ASAN_LOG_DIR` on an ASAN suite run copies any `/tmp/asan*` reports and container logs out before cleanup.

**Parity with mysql-mcp-server** (RFC 0001 §5.2 item 7): [`sql/mcp/guard-parity.tsv`](../sql/mcp/guard-parity.tsv) lists statements a `run_query` call might send, with the verdict of mysql-mcp-server's validator (`go`) and of the guard under the default settings (`guard`). Every row where they differ says why. The test checks the guard column, sending each statement as one packet. mysql-mcp-server vendors the file and checks the go column. Both reject every write and locking read. The guard allows a few things the validator does not (session `SET`, `information_schema`, `CALL mysql_mcp.*`) and catches what text checks cannot (a write inside a function called from `SELECT`).

### Overhead on non-MCP traffic

RFC 0001 §10 first asked for "guard overhead under 1% p99 on non-MCP traffic". Since 2026-11-06 it accepts the guard's overhead at about 2.3% of the instructions per `oltp_point_select` transaction and about 1% TPS on `oltp_read_write`: a 1% bound would need a server change (see below). `scripts/bench-mcp-guard.sh <mysql-image> <artifact-dir> [pairs] [rounds] [seconds] [threads]` measures it with sysbench, run as an account without `MCP_USER`:

- **Fresh server pairs.** Each pair is two servers from the official image with the same data: one never has the guard, the other has it installed before the data is loaded. Runs alternate between them in ABBA order (the idle one paused), and the result is the median, over pairs, of each pair's overhead. A server instance's speed varies from start to start by more than 1%. Installing and then uninstalling the guard on one server does not work either, because the server does not return to its pre-install cost.
- **Per run:** TPS, average latency, p99 (from sysbench's histogram, since the printed percentile is too coarse below a millisecond; its buckets are about 1.8% apart), server CPU per transaction (cgroup), and, when `sudo -n perf` works, **instructions retired by mysqld per transaction**. Instruction counts are almost independent of cache, clock and neighbour load, so they show small per-statement costs that timing hides on a shared host.
- **Same state for every run:** before each run of a workload that writes (such as `oltp_read_write`), the tables are loaded again; after every load the server flushes its dirty pages and waits for purge (at most 120 s); then a discarded warm-up of `WARMUP` seconds (default 10). Without the reload, read/write throughput moved by up to 8 times between runs of the same pair.
- **Exit status:** the gate is the median instructions-per-transaction overhead, at most `INSTR_BUDGET` percent (default 3) on every workload. TPS, latency and CPU time are reported but not gated, because on a shared host they vary from run to run by more than the effect. The script exits 0 when every workload is within the budget, 1 when one is above it, 2 when the benchmark could not run, and 3 when `sudo -n perf` does not work, so nothing was gated.

Measured on MySQL 26.10.0, aarch64 (16 cores, a shared host), `oltp_point_select` (the cheapest statement, so the worst case for a per-statement cost):

| Component | Instructions per transaction |
|---|---|
| no-op component, same five event subscriptions as the guard | +2.6% |
| guard before [#276](https://github.com/askdba/myvector/pull/276) | +3.2% |
| guard with [#276](https://github.com/askdba/myvector/pull/276) (no command events on 9.0+) | +2.3% |
| no-op, query events only / command events only / table-access events only | +1.05% / +1.03% / +0.43% |

Most of the cost is MySQL's event-tracking dispatch for the event classes the guard needs (query, table access), not guard code, which adds about 0.6%.

**Release 1.0.0-rc.2**, the same code as 1.0.0 (MySQL 26.10.0, arm64, a shared host; 5 pairs, fresh tables before every read/write run), from [benchmarks/2026-12-07](benchmarks/2026-12-07/README.md):

| Workload | Instructions per transaction | TPS | Accepted (RFC 0001 §10) |
|---|---|---|---|
| `oltp_point_select` | **+2.21%** (pairs +1.87% to +2.31%) | +2.00% (−0.80% to +5.93%) | about 2.3% of the instructions |
| `oltp_read_write` | +0.96% (pairs +0.62% to +1.51%) | **−0.69%** (−1.90% to +0.84%) | about 1% TPS |

Both are within what the RFC accepted. Point-select timings (TPS, CPU time, p99) vary with a shared host by more than the effect, so its instruction count is the figure to quote. **Not yet measured:** amd64, and p99 to 1%, which needs a dedicated host and a load client that records exact per-query latencies, as sysbench's histogram cannot resolve a 1% p99 change ([#256](https://github.com/askdba/myvector/issues/256)).

#### Why the guard does not subscribe only while MCP sessions are connected

Most of the remaining cost is MySQL's event dispatch, which every statement pays as long as some component subscribes to query and table-access events. Subscribing only while MCP sessions are connected was investigated on MySQL 26.10.0 and rejected:

- **No in-place toggle.** The server builds its event channels privately (`g_event_channels` in `mysqld`), so a component cannot reach their ignore lists. Registering a service implementation at runtime does not notify the channels, so sessions never see it.
- **Loading a separate consumer component works**, through the public `mysql_dynamic_loader` service, even from inside a connection-event callback. Sessions already connected start (and, after an unload, stop) paying the dispatch cost.
- **Unloading it is not safe.** From inside an event callback, `mysqld` crashed (SIGSEGV): the unload notification flushes the calling session's reference caches while its own dispatch is iterating them. From outside a callback, the unload races with busy sessions that still hold cached references: it can fail with error 3540 (a service unregistration failed during the unload), which can leave the component partly unregistered. Neither is acceptable for a security component.
- **The gain would be limited anyway.** While any MCP session is connected, all traffic pays, and the server builds each event's data (including the query text) before the consumer filters subclasses, so a consumer cannot make its own subscriptions cheaper.

The guard therefore keeps static subscriptions. A lower cost would need a server change, for example letting consumers declare the subclasses they want so the server skips building events no one reads, or a per-session subscription.

## component_mcp

An MCP **Streamable HTTP** endpoint (JSON-RPC 2.0 over `POST /mcp`) inside `mysqld`. It runs on MySQL Router's HTTP server, the libraries `component_mysql_rest_service` links (RFC 0001 §5.3). It passed the RFC 0001 §10 go/no-go (77 hours of fuzzing under ASAN, a security review of its authentication, MCP conformance against two clients) and the Phase 5 hardening. What it does:

- **Network and auth:** `127.0.0.1` by default. Plain HTTP is allowed only on loopback: with `mcp_http.bind_address` set to any other address the install fails unless `mcp_http.ssl_cert` and `mcp_http.ssl_key` are set, and then the endpoint serves HTTPS (TLS 1.2+, Router's TLS context). Bearer tokens map to accounts: one token in `mcp_http.token_sha256` (to `mcp_http.account`), and any number in the token table `mysql.mcp_tokens` (below).
  - **Connections:** at most `mcp_http.max_connections` are open (default 64), counted from accept, before TLS or authentication. A connection that does not complete a request within `mcp_http.connection_timeout_seconds` (default 30) of its start, or of its last reply, is closed, so connections that send nothing, or that never finish the TLS handshake or the request headers, free their slot by then ([#269](https://github.com/askdba/myvector/issues/269)). A client opening connections faster than that can still fill the limit, so off loopback allow only expected clients to reach the port (firewall or security group). The timeout is enforced through a small change to Router's HTTP server, which `component_mcp` builds from the server tree with an edited copy of `http/server/connection.h` (`src/mcp/endpoint/router_connection_edits.cmake`; the tree is not modified).
  - `localhost` binds `127.0.0.1`, so a resolver mapping the name elsewhere cannot expose plain HTTP.
- **Tools:** 20, with mysql-mcp-server's names, descriptions and arguments:
  - The catalog tools call the `mysql_mcp` tool pack: `list_databases`, `list_tables` (`database`), `describe_table` (`database`, `table`), `show_create_table`, `list_indexes` and `list_partitions` (`database`, `table`), `list_views`, `list_triggers`, `list_procedures` and `list_functions` (`database`), `table_size` and `foreign_keys` (`database`, optional `table`), `database_size` (optional `database`), `list_status` and `list_variables` (optional LIKE `pattern`), and `search_schema` (`pattern`, optional `database`), which returns `{"tables": [...], "columns": [...], "truncated"}` with at most 1000 matches in all, and `vector_info` (`database`, optional `table`), which returns mysql-mcp-server's object: `{"columns": [{"table", "column", "dimensions", "index_name", "index_type"}], "vector_support", "mysql_version"}`, the index fields only for an indexed column. A missing or empty optional argument means "all", as in mysql-mcp-server. The others return the procedure's rows, as `{"rows": [...], "truncated"}`; mysql-mcp-server shapes the same rows into its own objects. `search_schema` and `vector_info` return the objects above instead. `process_list` is not served: mysql-mcp-server offers it only when enabled (`MYSQL_MCP_PROCESS_ADMIN`), since it shows other sessions' statements.
  - Tool-pack arguments are passed as hex literals (`CONVERT(X'...' USING utf8mb4)`), so they are never parsed as SQL and need no escaping under any `sql_mode`.
  - `run_query` (`sql`) runs one statement. A caller-supplied `/* mcp:tool=... */` label at the start is refused, so `run_query` SQL cannot attribute itself to another tool or request in `performance_schema.mcp_tool_calls`.
  - `ping` runs `SELECT 1` and returns `{"success", "latency_ms", "message"}`; like mysql-mcp-server, a failure is a result with `success: false`, not a tool error.
  - `server_info` returns one object: `version`, `server_engine`, `version_comment`, `current_user`, `current_database`, `character_set`, `collation`, `max_connections` (as strings; `current_database` is `""`, as in mysql-mcp-server, since each call's session has no default database). mysql-mcp-server's extra fields (uptime, health, guard settings) are not ported.
- **Results:** `run_query` returns at most 1000 rows and 4 MB of serialized rows (escapes counted), as `{"rows": [{"col": value, ...}], "truncated": true|false}`. A value is a JSON string, `null`, or `{"base64": "..."}` when its bytes are not valid UTF-8 (binary data). The session's `sql_select_limit` stops the server at 1001 rows for statements without their own `LIMIT`.
  - **Bounded consumer:** for statements with their own `LIMIT`, the server's default command-service consumer would collect every row while the statement runs. `component_mcp` sessions select its own row and value consumer services (`mysql_text_consumer_*_v1.mcp`), which pass rows on to the default consumer until the statement has produced 1001 rows or 4 MiB of values. Later rows are dropped as they arrive, and a row that crosses the byte budget is never half stored. The statement still runs to its end; `mcp.max_execution_time_ms`, when set, bounds its time. The budget also counts what the default consumer keeps per row and per cell (a pointer each, NULL cells included), so wide results of NULLs are bounded too. The status variables `mcp_http.last_rows_retained`, `mcp_http.last_bytes_retained` and `mcp_http.last_rows_stored` (the row count the default consumer handed over, observed independently) report what it kept for the last statement an endpoint call ran: 1001 rows for `SELECT ... LIMIT 1000000`, 4 rows for 1 MB values, 65 rows for 8000 NULL columns.
- **Exact account only:** a call runs only if the session's privileges come from exactly the account its token maps to. Impersonation matches the grant tables like a login, so if `user@host` does not exist, a wider entry such as `user@'%'` (other grants, perhaps no `MCP_USER`) could otherwise stand in for it. A mismatch fails the call with error 1045 before any statement runs. The token-table reader session is checked the same way.
- **Privileged accounts refused:** a call whose token maps to an account with `SUPER`, `SYSTEM_USER` or `MCP_ADMIN` fails with error 1227 before any statement runs, whichever token source mapped it (RFC 0001 §7.4). Such accounts are not restricted by the guard (only `MCP_USER` accounts are) and could undo it, so impersonating them would make a token a server administrator. Map tokens to `MCP_USER` accounts.
- **Locked accounts:** a call for an account with `ACCOUNT LOCK` fails with error 3118 (`Access denied for user '...'@'...'. Account is locked.`) before any statement runs. Impersonation skips the login checks, so the endpoint reads the lock from the session's security context (`account_locked`, set by the account lookup at connect). It checks on every call, so `ACCOUNT LOCK` takes effect on the next one.

### Build and install

It links the Router HTTP libraries, so it is built in the MySQL 26.10 source tree, like MRS:

```sh
BUILD_ENDPOINT=ON ./scripts/build-components-docker.sh mysql-26.10.0 dist/mcp-26.10.0
```

Use a random token and hash it outside MySQL, so the plaintext never appears in statement text (general and slow logs, audit logs, `performance_schema` history):

```sh
MCP_TOKEN=$(openssl rand -hex 32)
printf '%s' "$MCP_TOKEN" | sha256sum | cut -d' ' -f1
```

```sql
INSTALL COMPONENT 'file://component_mcp_guard';   -- required: install refuses without it
INSTALL COMPONENT 'file://component_mcp'
  SET GLOBAL mcp_http.port = 33480,
      GLOBAL mcp_http.account = 'mcp@%',
      GLOBAL mcp_http.token_sha256 = '<hex digest from above>';
```

**Across restarts.** The settings are read-only and `SET GLOBAL` values last only until the server restarts. The component itself is reloaded at startup, but with default settings: loopback, plain HTTP, no `mcp_http.account` and no `mcp_http.token_sha256`. The single token then gets 401, but tokens in `mysql.mcp_tokens` keep working: a restart is not a way to cut access, `DELETE` the rows (or let them expire) for that. To keep a configuration (verified on 26.10.0):

- Install with `SET PERSIST` for every setting except the token: `INSTALL COMPONENT 'file://component_mcp' SET PERSIST mcp_http.port = 33480, PERSIST mcp_http.account = 'mcp@%', PERSIST mcp_http.bind_address = '0.0.0.0', PERSIST mcp_http.ssl_cert = '...', PERSIST mcp_http.ssl_key = '...', GLOBAL mcp_http.token_sha256 = '...'`. The persisted values are in `mysqld-auto.cnf`, see `performance_schema.persisted_variables`.
- `mcp_http.token_sha256` cannot be persisted (`NOPERSIST`, error 1238 with `SET PERSIST`), so the hash is not written next to the other settings. Put it in an option file read by `mysqld`, readable only by the `mysqld` user: `[mysqld]` `loose-mcp_http.token_sha256 = <hex digest>`. In the official images that is a file in `/etc/mysql/conf.d/`.
- A non-loopback HTTPS setup persisted without `ssl_cert` / `ssl_key` cannot come back as plain HTTP off loopback: without TLS files the component refuses a non-loopback address, and without a persisted `bind_address` it listens on `127.0.0.1`.

`component_mcp` requires the guard's query consumer (`event_tracking_query.mcp_guard`). The server therefore refuses to install it without `component_mcp_guard`, and refuses to uninstall the guard while it is installed. The guard is what enforces the policy on its sessions.

| Variable | Meaning |
|---|---|
| `mcp_http.port` | TCP port (read-only, default 33480) |
| `mcp_http.bind_address` | Listen address (read-only, default `127.0.0.1`). Other than a loopback address (`127.0.0.0/8`, `::1`, `localhost`), it requires TLS: the install fails without `mcp_http.ssl_cert` and `mcp_http.ssl_key` |
| `mcp_http.ssl_cert`, `mcp_http.ssl_key` | PEM certificate and private key files, readable by `mysqld` (read-only). Set both to serve HTTPS. With neither, the endpoint serves plain HTTP, which is allowed only on loopback; the server's own `server-cert.pem` / `server-key.pem` work |
| `mcp_http.threads` | I/O threads (read-only, default 4, 1 to 64): they accept connections, read requests and write replies; connections are assigned to them in turn. Requests run on `mcp_http.workers` |
| `mcp_http.workers` | Worker threads (read-only, default 8, 1 to 256): each runs one request at a time, so this many calls run at once. Each connection's requests run in order; the others wait for a free worker. Keep it above `mcp_http.max_sessions_per_account`, so that one account's slow calls leave workers for others |
| `mcp_http.max_connections` | Open HTTP connections (read-only, default 64, 1 to 65535). A connection over the limit is closed at accept |
| `mcp_http.connection_timeout_seconds` | Seconds a connection may stay open without completing a request, counted from its start (TLS handshake included) and from each reply (read-only, default 30, 0 for no limit). Clients reconnect for their next request after it |
| `mcp_http.max_sessions_per_account` | Concurrent endpoint sessions per account (read-only, default 4, 1 to 1024). A call over the cap fails with error 1203. The server's `max_user_connections` does not apply to these sessions |
| `mcp_http.session_timeout_minutes` | Idle minutes after which an `Mcp-Session-Id` expires (read-only, default 30, 1 to 1440) |
| `mcp_http.query_timeout_seconds` | Seconds a tool call's statement may run before it is stopped (read-only, default 30 as mysql-mcp-server's `MYSQL_QUERY_TIMEOUT_SECONDS`, 1 to 86400). A statement stopped with an error fails the call with error 1317, "stopped after mcp_http.query_timeout_seconds"; one that ends without an error when killed keeps its result (`SELECT SLEEP(…)` returns 1) |
| `mcp_http.account` | The account (`user@host`) the `mcp_http.token_sha256` token maps to (read-only). Tokens in `mysql.mcp_tokens` carry their own account |
| `mcp_http.token_sha256` | Hex SHA-256 of the bearer token (read-only, not persisted, sensitive: readable only with `SENSITIVE_VARIABLES_OBSERVER`). A request whose token matches neither it nor a valid row of `mysql.mcp_tokens` gets 401 |
| `mcp_http.allowed_origins` | Comma-separated `Origin` values accepted (read-only, default none; exact match, ASCII case-insensitive, spaces around commas ignored). Against DNS rebinding, as the MCP transport spec requires: a request that has an `Origin` header not in the list gets 403, before the token is checked. Requests without `Origin` (non-browser clients) are not affected. Add a browser-based client's origin here, e.g. `http://localhost:6274` for MCP Inspector. For a listed origin the endpoint also handles CORS: it answers the browser's `OPTIONS` preflight (204, allowing `POST` with `Authorization`, `Content-Type`, `Mcp-Session-Id` and `MCP-Protocol-Version`, cached 10 minutes) without the token, and every reply carries `Access-Control-Allow-Origin` for it, so the page can connect directly |
| `mcp_http.mask_columns` | Comma-separated patterns (read-only, default none; trimmed of Unicode whitespace). In a `run_query` result (as in mysql-mcp-server, not in the catalog tools' metadata), a column whose name contains one, case-insensitive for any Unicode text, has every non-NULL value replaced by `********`. These are the rules of mysql-mcp-server's `MYSQL_MCP_MASK_COLUMNS`, so the same setting gives the same output. Like there, it matches result column names: an alias (`SELECT password AS p`) is not masked, so use grants or views for data an account must not see |

### Token table

`src/mcp/endpoint/mcp_tokens.sql`, run once by an administrator, creates:

- `mysql.mcp_tokens`: `token_sha256` (lowercase hex SHA-256 of the token, the primary key), `account` (`user@host`), `expires_at` (server time, `NULL` for no expiry), `comment`, `created_at`;
- `'mysql.mcp'@'localhost'`: a locked account whose only grant is `SELECT` on that table. The endpoint impersonates it to look tokens up, as MRS does for its metadata. Nobody can log in as it. The name is reserved: the script drops and recreates the account, removing any grants, role grants and proxy grants a pre-existing account of that name had (`DROP USER` leaves proxy grants that name the account as proxied, so the script deletes those rows from `mysql.proxies_priv`). `DROP USER` does not end open sessions, so if such an account was ever used to log in, `KILL` its sessions first. The script is safe to run again (the table is kept).

A request's token is hashed and checked against `mcp_http.token_sha256` first (to `mcp_http.account`), then looked up in the table. A missing or expired row gets 401. Requests share a snapshot of the table's unexpired rows, read again once it is a second old, so `INSERT` issues a token and `DELETE` (or a past `expires_at`) revokes it within a second, and a flood of requests (unknown tokens included) reads the table at most once a second. The read's statement text is fixed and the hash is compared in the endpoint, in constant time, so no token hash reaches the general log, the processlist or performance_schema's statement history (those readers need not have access to the table). The mapped account then runs the call as usual: the guard's policy for `MCP_USER` accounts, the `ACCOUNT LOCK` check, the per-account session cap.

```sql
INSERT INTO mysql.mcp_tokens (token_sha256, account, expires_at, comment)
VALUES ('<hex SHA-256 of the token>', 'mcp@%', NOW() + INTERVAL 90 DAY, 'claude desktop');
DELETE FROM mysql.mcp_tokens WHERE token_sha256 = '<hex SHA-256 of the token>';  -- revoke
```

A token whose hash is also set as `mcp_http.token_sha256` is accepted through that setting first, so deleting its row does not revoke it: use different tokens for the two, or reinstall the component without that setting.

Hash the token outside MySQL (`printf %s "$TOKEN" | sha256sum`): `SHA2('<token>', 256)` works too but puts the token in the statement text. The table is in the `mysql` schema and holds only hashes. MCP sessions cannot read it while `mcp.deny_system_schemas` is on (the default): the guard then denies them the `mysql` schema, whatever `mcp.allowed_schemas` lists (system schemas are checked first). With it off, nothing in the guard denies the table. There is no rule specific to the token table, so keep `mcp.deny_system_schemas` on and do not grant MCP accounts privileges on the `mysql` schema. Ordinary accounts have no grants there. Each request that is not the `mcp_http.token_sha256` token, including a wrong token, costs one primary-key lookup in a short session (bounded by `mcp_http.workers` and `max_connections`).

### Streamable HTTP

The endpoint serves both eras of the MCP Streamable HTTP transport on the same URL: the session-based revisions, as mysql-mcp-server's default (stateful) transport does, and the stateless revision 2026-07-28 (below).

- **Protocol versions:** 2026-07-28, 2025-11-25, 2025-06-18, 2025-03-26 and 2024-11-05. `initialize` keeps the client's version when it is one of the session-based ones, and otherwise answers with 2025-11-25 (`initialize` does not exist in 2026-07-28). A request whose `MCP-Protocol-Version` header names any other version gets 400 before its body is read, with JSON-RPC error -32022 (`UnsupportedProtocolVersion`) whose `data` lists the supported versions and the one requested.
- **Sessions:** `initialize` returns an `Mcp-Session-Id` (128 random bits, hex), bound to the account its token maps to. A request carrying the header must name a live session of the same account: unknown or expired, 404 (the client initializes again); another account's, 403. `DELETE /mcp` with the header ends the session (204; without it, 400). A session expires after `mcp_http.session_timeout_minutes` idle (default 30, as mysql-mcp-server), and at most 4096 are kept. Each account keeps at most 64: a new one replaces that account's least recently used session. When the table is full of other accounts' live sessions, `initialize` gets 503 instead of evicting them, so one token holder cannot end other accounts' sessions. A session id is not a credential: every request still needs its bearer token, and a request without a session id is served on its own.
- **Requests:** `POST` with `Content-Type: application/json` (else 415) and an `Accept` listing `application/json` and `text/event-stream` (wildcards count; else 400), as the Go SDK checks. A body whose arrays and objects nest more than 64 levels deep gets JSON-RPC -32700 before it is parsed (rapidjson is recursive, so deeper nesting could overflow the worker thread's stack). Replies are JSON (`application/json`), never an SSE stream. `GET` gets 405: the endpoint sends no requests or notifications of its own, so it offers no server-to-client stream.
- **Browsers:** for an allowed `Origin`, the preflight allows `POST` and `DELETE` and the MCP headers (`MCP-Protocol-Version`, `Mcp-Session-Id`, `Mcp-Method`, `Mcp-Name`), and replies expose `Mcp-Session-Id`.

#### The stateless revision 2026-07-28

In MCP 2026-07-28 (SEP-2575) there is no handshake and no session: every request carries its protocol version and client capabilities in `_meta` (`io.modelcontextprotocol/protocolVersion`, `io.modelcontextprotocol/clientCapabilities`, optionally `io.modelcontextprotocol/clientInfo`), and HTTP headers mirror the body. The component was already stateless per call (each tool call runs in its own impersonated session), so nothing about how calls run changes. A request is in this era when its `_meta` names a protocol version or its `MCP-Protocol-Version` header is 2026-07-28; a session-era version named consistently in both is served as that era, as the Go SDK does.

- **Methods:** `server/discover` (the supported versions, newest first, and the `tools` capability), `tools/list` and `tools/call`. Every result has `resultType: "complete"` and the server's identity in `_meta` (`io.modelcontextprotocol/serverInfo`); `server/discover` and `tools/list` also carry the cache hints `ttlMs` (one hour) and `cacheScope: "public"` (the tool list is the same for every account). Other methods, `initialize` and `ping` included, get 404 with JSON-RPC -32601.
- **Validation, each a 400 with a JSON-RPC error** (so that clients probing the era recognize a 2026-07-28 server):
  - no `MCP-Protocol-Version` header, or one that differs from the `_meta` version: -32020 (header mismatch);
  - no `_meta` version, no `clientCapabilities` object, or a malformed `clientInfo`: -32602;
  - no `Mcp-Method` header or one that differs from the method, and for `tools/call` no `Mcp-Name` header or one that differs from the tool name: -32020;
  - a `jsonrpc` member other than `"2.0"`, or a request id that is not a string or an integer: -32600.
- **Errors:** an unknown tool is JSON-RPC -32602 (`Unknown tool: ...`); a tool that fails, or a statement the guard refuses, is a result with `isError: true`, as in the session era.
- **No sessions:** no `Mcp-Session-Id` is issued, and one sent with a 2026-07-28 request is ignored. `DELETE` with the 2026-07-28 header gets 405 and ends no session. Replies are JSON; the endpoint never sends notifications, so it needs no `subscriptions/listen` stream, and it ignores `io.modelcontextprotocol/logLevel`. Tool arguments carry no `x-mcp-header` annotations, so there are no `Mcp-Param-*` headers to check.

### How a tool call runs

Each `tools/call` opens a `"local"` command-service session that **impersonates** the account the bearer token maps to (`mcp_http.account` for the `mcp_http.token_sha256` token, the row's `account` for a table token), with no password, on one of the endpoint's worker threads (`mcp_http.workers`). It runs one statement for the tool: `CALL mysql_mcp.list_databases()`, `CALL mysql_mcp.list_tables(...)`, `CALL mysql_mcp.describe_table(...)`, the `run_query` SQL, `SELECT 1` for `ping`, or the server information `SELECT` for `server_info`, then closes the session. Neither `CLIENT_MULTI_STATEMENTS` nor anything similar is set, so `a; b` is a parse error.

**Time limit.** A statement that never ends (`SELECT SLEEP(1e20)`, `DO SLEEP(...)`, a lock wait) would hold its worker for good; RFC 0001 §10 fuzzing, when calls still ran on the I/O threads, made the whole endpoint refuse connections that way. Each call's statement is therefore watched. Past `mcp_http.query_timeout_seconds` a session of the same account runs `KILL QUERY` on it (an account may always kill its own statements), whatever kind of statement it is, and again every 5 s while the call runs. A statement stopped with an error fails the call with error 1317. One that ends without an error when killed keeps its result: `SLEEP()` returns 1, its documented way of saying it was interrupted. The endpoint does not turn such a result into an error, because `KILL QUERY` also succeeds on an idle session, so it cannot tell a statement it stopped from one that had just completed (possibly a write that a client would then repeat). A slow call holds its worker until then; other connections are served by the other workers, and the I/O threads are never held by a call ([#304](https://github.com/askdba/myvector/issues/304)). The `KILL` is sent from a session of the call's account opened just before the call's own and kept until the call ends, so it still works if the account is dropped while the call runs ([#310](https://github.com/askdba/myvector/issues/310)).

**Long error messages.** The command service's backend in MySQL 26.10.0 copies a statement's error message into a 256-byte buffer, while server messages run to 512 bytes. A statement with a long error message (`SELECT 1 LIMIT <250-character name>`, error 1327) overflowed it, and glibc's fortify check aborted `mysqld`. The endpoint's consumer error service therefore hands that copy at most 255 bytes; the full message still reaches the reply.

The guard enforces its policy on these sessions only because of two things, both checked by `scripts/test-mcp-endpoint.sh`:

- The endpoint emits `MYSQL_AUDIT_CONNECTION_CONNECT` for each session. The server starts such sessions **unaudited**, so without this event no statement event would reach the guard.
- The guard classifies a session at its first statement. Such a session raises no connection event the guard could use.

So an account with `MCP_USER` is read-only through the endpoint, and its schema rules and time limit apply. An account without it is not treated as an MCP session.

Facts recorded for Phase 5:

- **Locked accounts:** impersonation skips the login checks, so a locked account (`ACCOUNT LOCK`) can be impersonated. The endpoint checks `account_locked` itself (done in Phase 5, above).
- **Connection limits:** `max_user_connections` is not enforced for these sessions, so the endpoint has its own per-account cap (`mcp_http.max_sessions_per_account`, Phase 5). They count against `max_connections`, and by default the command service lets them exceed it; the endpoint turns that off (`MYSQL_COMMAND_BYPASS_MAX_CONNECTIONS`, 26.10), so a call fails with error 1040 when the server is full.
- **Auth backends:** Router's `http_auth_realm` / `http_auth_backend` support Basic auth only, so the endpoint checks bearer tokens itself (SHA-256, constant-time compare).

### Build measurements from the Phase 4 spike (MySQL 26.10.0, arm64, 16 cores)

| | `component_mcp` | `component_mysql_rest_service` |
|---|---|---|
| Build of the one target, fresh tree (after a 36 s configure) | 95 s | 265 s |
| `.so` size | 3.1 MB | 21 MB |
| Threads added to `mysqld` (one I/O worker, the spike) | 3, released on uninstall | — |

### Tests

`scripts/test-mcp-endpoint.sh <mysql-image> <artifact-dir>` installs the guard, the tool pack and `component_mcp` on the official image, then checks:

- bearer auth, `initialize`, `notifications/initialized`, `tools/list` and the JSON-RPC errors;
- both tools, and that `run_query` runs as the mapped account;
- the result bounds: replies cut at 1000 rows or 4 MB, and the bounded consumer (peak RSS for `LIMIT 1000000` and for 1 MB rows, 8000 NULL columns, NULL-only rows, errors raised after some rows or past the bound);
- that through the endpoint an `MCP_USER` account's write and a `mysql` read are refused by the guard, a caller-supplied tool-call label is refused without creating telemetry, and a multi-statement is a parse error;
- that nothing is written and no session leaks;
- that remapped to an account without `MCP_USER`, the same write is not restricted.

`scripts/test-mcp-conformance.sh <mysql-image> <artifact-dir>` is the conformance check of RFC 0001 §10 ("against at least two clients"). It drives the endpoint with two independent MCP clients over Streamable HTTP, each pinned and run in its own container:

- **MCP Inspector's CLI** (`@modelcontextprotocol/inspector`): `tools/list`, `tools/call` (`run_query`, `describe_table`), a refused statement as a tool error, a wrong token failing to connect. The same calls run again with `--protocol-era modern`, which pins 2026-07-28 and does not fall back (against a server without it, the CLI fails with "the server did not offer pinned protocol version 2026-07-28 via server/discover"), and once with `--protocol-era auto`;
- **the official Python SDK client** (`mcp`, `scripts/mcp-conformance/sdk_client.py`), in both eras. A full session (initialize at 2025-11-25, `tools/list` with annotations, tool calls, a guard refusal, ping, close), and the transport as the SDK uses it: it records every HTTP exchange and checks that later requests carry `Mcp-Session-Id` and `MCP-Protocol-Version`, that closing ends the session with `DELETE` (204), and that the SDK's optional `GET` stream request gets 405. Then 2026-07-28: `server/discover` (version, supported versions, cache hints, `serverInfo`), `tools/list`, tool calls and a guard refusal, checking on the wire that every request is a `POST` answered 200, carries the version in `_meta` and the header, `Mcp-Method` and (for `tools/call`) `Mcp-Name` matching the body, and that no session id is sent or issued.

Both run in the `mcp-endpoint` CI job after the endpoint test.

### Fuzzing and ASAN soak

RFC 0001 §10 requires "zero `mysqld` crashes over 72h of fuzzing plus a soak test under ASAN". The **MCP fuzz and ASAN soak** workflow (`.github/workflows/mcp-fuzz-soak.yml`, run by hand) does this on GitHub's amd64 runners:

1. **Build.** `scripts/build-mcp-asan-26.10-docker.sh` builds an AddressSanitizer MySQL 26.10 server (`-DWITH_ASAN=ON`, RelWithDebInfo) with `component_mcp`, `component_mcp_guard` and `component_reference_cache`. Without the cache, event tracking reaches no component and the guard would see nothing. The result is packed as a self-contained tarball with every library it needs, `libasan` included.
2. **Shards.** Parallel jobs (default 14) each run a fresh server for 330 minutes (`scripts/fuzz-mcp-endpoint.sh`). GitHub stops a job at 6 hours, so the 72 hours are the sum over shards: 14 × 5.5 h = 77 h.
3. **Summary.** A final job adds up the shards' hours and fails if any shard failed.

Each shard sets up the guard, the tool pack, the token table and accounts for every refusal path. A preflight checks that the guard refuses an `MCP_USER` write. Then `scripts/mcp-fuzz/fuzz.py` runs, in parallel for the whole time:

- **HTTP and JSON-RPC fuzzing:**
  - random and mutated methods, headers and bodies, in both protocol eras;
  - deep nesting, huge values, invalid UTF-8;
  - raw socket abuse: bad `Content-Length`, chunked garbage, slow and dropped connections, pipelining, huge headers;
- **SQL fuzzing** through `run_query`, with mutations of statements the guard must refuse;
- **checked sessions:** known row counts, masking, bounded replies, the tool list, and refusals for locked, privileged and expired tokens;
- **non-MCP traffic** from an ordinary account.

**A shard fails on:**
- a `mysqld` crash or exit, or an AddressSanitizer report (aborts are symbolized);
- `mysqld` not answering SQL for 60 s;
- the endpoint not answering within 3 minutes after the run;
- an unclean shutdown;
- an invariant violation:
  - `d1.t` changing, i.e. a write the guard let through (the report lists the statements answered OK just before);
  - a token hash in any reply;
  - a wrong answer.

Endpoint stalls (all workers busy with the fuzzer's slow calls, or `mcp_http.max_connections` reached) are counted, not failed. `rss.csv` records `mysqld`'s memory once a minute. Leak detection is off (`mysqld` frees little at exit); memory growth is read from `rss.csv`.

On amd64 the build leaves one function of MySQL's vendored HTTP parser uninstrumented: picohttpparser's SSE4.2 `findchar_fast` loads 16 bytes from shorter character-range tables (the extra bytes are never used), which ASAN reports on the first request.

Run locally: `scripts/build-mcp-asan-26.10-docker.sh mysql-26.10.0 dist/mcp-asan`, then `scripts/fuzz-mcp-endpoint.sh dist/mcp-asan/mysql-asan.tar.gz <seconds> <out-dir> [seed]`. Under ASAN the server takes several minutes to initialize and start.

CI (`ci.yml`, job `mcp-endpoint`) builds and runs it on 26.10.0.
