# Advisory 2026-12: `performance_schema` grants expose other sessions to MCP accounts

- **Published:** 2026-12-22
- **Affects:** `component_mcp_guard` 1.0.0 and the 1.0.0 release candidates, including the `ghcr.io/askdba/mysql-mcp` images, when an MCP account can read `performance_schema` through a grant (direct, global or through a role).
- **Severity:** medium (information disclosure). Default deployments, whose MCP accounts hold no `performance_schema` grant, are not affected.
- **Fix:** a configuration change (below). No component change is needed for it; hardening in the guard is proposed in [#19](https://github.com/askdba/mysql-mcp-components/pull/19) and is not released.

## Summary

`component_mcp_guard` leaves `performance_schema` readable by MCP sessions, as documented: `mcp.deny_system_schemas` denies only `mysql` and `sys`, and `mcp.allowed_schemas` does not apply to the system schemas. What an MCP account reads there is decided by its grants alone.

Several `performance_schema` tables show other sessions' data to any account that can `SELECT` them, without the `PROCESS` privilege. An MCP account granted `SELECT ON performance_schema.*`, or a global `SELECT ON *.*`, directly or through a role, can therefore read data the guard is meant to keep from it, such as:

- `threads` (`PROCESSLIST_INFO`): each session's current statement text;
- the `events_statements_*`, `events_transactions_*` and `events_stages_*` history and summary tables: statement text, digests and query samples;
- `prepared_statements_instances`: prepared statement text;
- `user_variables_by_thread`: other sessions' user-variable values;
- `data_locks` (`LOCK_DATA`): key values of locked rows.

Statement text can contain literals from any schema, including values the account's `mcp.allowed_schemas` excludes, and secrets that applications pass in SQL. `performance_schema.processlist` is not affected: it shows other accounts' sessions only with `PROCESS`.

## Who is exposed

Any client of an affected MCP account: the `component_mcp` HTTP endpoint (`run_query`), and any direct MySQL client that logs in as the account. By default mysql-mcp-server's own `run_query` validator refuses statements that name `performance_schema`, which reduces exposure through it; `MYSQL_MCP_ALLOW_SYSTEM_SCHEMAS` turns that refusal off, so deployments that set it have no such reduction. Either way the validator is not the access boundary: grants are.

## Check your deployment

For each MCP account (holding `MCP_USER`):

1. List its roles: `SHOW GRANTS FOR 'mcp'@'%';`
2. If step 1 lists roles, or `@@mandatory_roles` is not empty, expand them, naming every one: `SHOW GRANTS FOR 'mcp'@'%' USING 'role1'@'%', 'role2'@'%';` (`USING` needs at least one role; with none, step 1's output is the account's full set of grants).

The account is affected if the grants include `SELECT` (or `ALL PRIVILEGES`) `ON *.*`, on `performance_schema.*`, on a database pattern that matches it (with `partial_revokes` off, database names in grants can hold wildcards, so `` `performance%`.* `` covers `performance_schema`), or on any of the tables above, unless a partial revoke such as `REVOKE SELECT ON performance_schema.*` (with `partial_revokes` on) removes it again. Plain `SHOW GRANTS` does not show privileges that come from roles, and does not list mandatory roles. A login test (reading `threads` as the account) is not enough: it reflects only the roles active in that session, and inactive granted roles take effect once they become default roles or `activate_all_roles_on_login` is `ON`.

## Remediation

- Revoke each grant found above at the scope it was granted at, from the account or from the role that carries it: `REVOKE SELECT ON performance_schema.* FROM 'mcp'@'%';` for the schema, `REVOKE SELECT ON performance_schema.threads FROM 'mcp'@'%';` for a table (and likewise for column grants), the same pattern for a wildcard database grant. For a global `SELECT ON *.*`, replace it with grants on the schemas the account needs, or, with `partial_revokes` on, add `REVOKE SELECT ON performance_schema.* FROM 'mcp'@'%';`. An account whose global grant a partial revoke already restricts this way needs no change.
- Then end the account's existing connections (`KILL CONNECTION` for each of its sessions, or restart the client's connection pool). A revoked global privilege stays in effect for sessions that were already connected: after `REVOKE SELECT ON *.*`, a new session was refused `threads` while an open one still read it.
- The MCP tools need no `performance_schema` grant: the tool pack and mysql-mcp-server read only `global_status` and `global_variables`, which every account can read.
- To let an account read `performance_schema.mcp_tool_calls`, grant that table alone. It lists the tool calls of every MCP account.
- If an affected account was used by untrusted clients, treat secrets that appeared in statement text or user variables during that time as exposed, and rotate them.

The deployment guide, [docs/MCP_COMPONENTS.md](../MCP_COMPONENTS.md) (Limits), carries the same guidance ([#20](https://github.com/askdba/mysql-mcp-components/pull/20)).

## Credit

Reported in the security audit by David Busby ([#19](https://github.com/askdba/mysql-mcp-components/pull/19)), which covered the statement, transaction and stage history; the other tables above were found in its review.
