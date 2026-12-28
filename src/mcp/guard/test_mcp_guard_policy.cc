/*
   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License, version 2.0,
   as published by the Free Software Foundation.

   This program is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
   GNU General Public License, version 2.0, for more details.
*/

// Unit test for mcp_guard_policy.h (no server needed):
//   g++ -std=c++17 -Wall -Wextra -o /tmp/t src/mcp/guard/test_mcp_guard_policy.cc && /tmp/t

#include "mcp_guard_policy.h"

#include <chrono>
#include <cstdio>
#include <cstring>

using namespace mcp_guard;

static int failures = 0;

static void expect_ro(const char *cmd, const char *sql, bool denied,
                      unsigned long server_version = 0) {
  const char *why = read_only_violation(cmd, sql, std::strlen(sql), server_version);
  if ((why != nullptr) != denied) {
    std::printf("FAIL read_only %-10s %-60s want %s\n", cmd, sql, denied ? "deny" : "allow");
    ++failures;
  }
}

static void expect_table(const TablePolicy &p, const char *db, bool write, const char *want) {
  const char *got = table_violation(p, db, "t", write);
  if ((got == nullptr) != (want == nullptr) || (got && std::strcmp(got, want) != 0)) {
    std::printf("FAIL table %s write=%d got %s want %s\n", db, write, got ? got : "allow",
                want ? want : "allow");
    ++failures;
  }
}

static void expect_hidden(const char *cmd, const char *sql, bool hidden) {
  if (hides_table_reads(cmd, sql, std::strlen(sql)) != hidden) {
    std::printf("FAIL hidden %-12s %-60s want %s\n", cmd, sql, hidden ? "refuse" : "allow");
    ++failures;
  }
}

// server_version defaults to 0: every executable-comment body stays code (the
// conservative reading the production guard no longer needs — it passes MYSQL_VERSION_ID).
// Most of these cases were written for a scanner that recognised table positions and CTE
// scopes, and many expected a statement to be ALLOWED while performance_schema was the
// current schema (or the schema was unknown). The rule now refuses every statement there
// (but USE and SELECT DATABASE(), tested separately), so for those schemas the expected
// result is a denial whatever the case says; the cases stay as inputs the rule must
// refuse. With another current schema the case's own expectation applies. The last
// parameter (CTE name case sensitivity) no longer has a meaning.
static void expect_pfs(const char *sql, const char *schema, bool schema_known, bool denied,
                       unsigned long server_version = 0, bool = false) {
  const bool want = denied || !schema_known || ieq(schema, "performance_schema");
  if (reads_pfs_history("select", sql, std::strlen(sql), schema, schema_known, server_version) !=
      want) {
    std::printf("FAIL PFS %-70s schema %s want %s\n", sql, schema_known ? schema : "(unknown)",
                want ? "deny" : "allow");
    ++failures;
  }
}

int main() {
  // Allowed reads.
  expect_ro("select", "SELECT * FROM t WHERE note = 'FOR UPDATE'", false);
  expect_ro("select", "SELECT 1 -- FOR UPDATE", false);
  expect_ro("select", "SELECT 1 /* INTO OUTFILE '/tmp/x' */", false);
  expect_ro("select", "SELECT `for`, `update` FROM t", false);
  expect_ro("select", "SELECT COUNT(*) INTO @n FROM t", false);
  expect_ro("select", "SELECT * FROM JSON_TABLE('[]', '$[*]' COLUMNS (i FOR ORDINALITY)) j", false);
  expect_ro("show_tables", "SHOW TABLES", false);
  expect_ro("show_create", "SHOW CREATE TABLE t", false);
  expect_ro("set_option", "SET @mysql_mcp_1 = 'GLOBAL'", false);
  expect_ro("set_option", "SET SESSION max_execution_time = 5", false);
  expect_ro("set_option", "SET NAMES utf8mb4", false);
  expect_ro("call", "CALL mysql_mcp.list_tables('d')", false);
  expect_ro("call", "/* mcp:tool=list_tables */ CALL `mysql_mcp`.`list_tables`(?)", false);
  expect_ro("call", "call MYSQL_MCP . list_databases()", false);
  expect_ro("execute", "EXECUTE s", false);
  expect_ro("change_db", "USE d", false);

  // Denied.
  expect_ro("insert", "INSERT INTO t VALUES (1)", true);
  expect_ro("delete", "DELETE FROM t", true);
  expect_ro("create_table", "CREATE TABLE x (i int)", true);
  expect_ro("drop_table", "DROP TABLE t", true);
  expect_ro("truncate", "TRUNCATE t", true);
  expect_ro("load", "LOAD DATA INFILE 'x' INTO TABLE t", true);
  expect_ro("lock_tables", "LOCK TABLES t READ", true);
  expect_ro("flush", "FLUSH TABLES", true);
  expect_ro("grant", "GRANT SELECT ON *.* TO u", true);
  expect_ro("analyze", "ANALYZE TABLE t", true);
  expect_ro("a_future_command", "WHATEVER", true);
  expect_ro("select", "SELECT * FROM t INTO OUTFILE '/tmp/x'", true);
  expect_ro("select", "select * into dumpfile '/tmp/x' from t", true);
  expect_ro("select", "SELECT * FROM t FOR UPDATE", true);
  expect_ro("select", "SELECT * FROM t FOR SHARE SKIP LOCKED", true);
  expect_ro("select", "SELECT * FROM t LOCK IN SHARE MODE", true);
  expect_ro("select", "SELECT LOAD_FILE('/etc/hostname')", true);
  expect_ro("select", "SELECT /*!80000 LOAD_FILE('/etc/hostname') */", true);
  expect_ro("set_option", "SET @contents = LOAD_FILE('/etc/hostname')", true);
  expect_ro("do", "DO LOAD_FILE('/etc/hostname')", true);
  expect_ro("call", "CALL mysql_mcp.list_tables(LOAD_FILE('/etc/hostname'))", true);
  expect_ro("select", "SELECT 'LOAD_FILE('", false);
  expect_ro("select", "SELECT `LOAD_FILE` FROM t", false);
  // A backquoted or ANSI-quoted LOAD_FILE followed by '(' resolves to the native function
  // (confirmed on 8.4): denied. A quoted name NOT followed by '(' is a column: allowed.
  expect_ro("select", "SELECT `LOAD_FILE`('/etc/hostname')", true);
  expect_ro("select", "SELECT \"LOAD_FILE\"('/etc/hostname')", true);
  expect_ro("select", "SELECT \"LOAD_FILE\" FROM t", false);
  // KILL is allowed under read_only and evaluates a scalar expression whose value its
  // error carries back (maintainer item 2): the scan now runs for every allowed command.
  expect_ro("kill", "KILL QUERY (SELECT LOAD_FILE('/etc/hostname'))", true);
  expect_ro("kill", "KILL QUERY 42", false);
  // HANDLER ... READ ... WHERE evaluates an expression per row (CodeRabbit): same scan.
  expect_ro("ha_read",
            "HANDLER ht READ FIRST WHERE SUBSTRING(LOAD_FILE('/etc/hostname'),1,1)='x'", true);
  expect_ro("ha_open", "HANDLER ht OPEN", false);
  expect_ro("select", "SELECT '\\', LOAD_FILE('/etc/hostname') -- '", true);
  expect_ro("select", "SELECT * FROM t /*!80000 FOR UPDATE */", true);
  // MariaDB /*M! ... */ is an ordinary comment on Oracle MySQL: the server ignores the
  // body (live-verified on 8.4.11), so neither FOR UPDATE nor INTO OUTFILE inside it runs.
  expect_ro("select", "SELECT * FROM t /*M! FOR UPDATE */", false);
  expect_ro("select", "SELECT * FROM t /*M! INTO OUTFILE '/tmp/x' */", false);
  expect_ro("select", "SELECT * FROM t /*M! FOR UPDATE */ FOR UPDATE", true);
  expect_ro("select", "SELECT * FROM t /*M! x */ WHERE x = LOAD_FILE('/etc/hostname')", true);
  expect_ro("set_option", "SET GLOBAL read_only = 0", true);
  expect_ro("set_option", "SET PERSIST max_connections = 10", true);
  expect_ro("set_option", "SET @@global.read_only = 0", true);
  expect_ro("set_option", "SET @@persist_only.x = 1", true);
  expect_ro("call", "CALL shop.cleanup()", true);
  expect_ro("call", "CALL list_tables('d')", true);
  expect_ro("call", "CALL `mysql_mcp_evil`.x()", true);

  // NO_BACKSLASH_ESCAPES: '\' is a whole string there, so FOR UPDATE below is code.
  // With backslash escapes the same text hides it inside a string; both are checked.
  expect_ro("select", "SELECT '\\', 1 FROM t FOR UPDATE -- '", true);
  expect_ro("select", "SELECT '\\' INTO OUTFILE '/tmp/x' -- '", true);
  expect_ro("set_option", "SET @a = '\\', GLOBAL max_connections = 1 -- '", true);
  // ...and the other way round: a quote escaped by a backslash hides nothing.
  expect_ro("select", "SELECT 'it\\'s FOR UPDATE'", true);  // denied under one reading
  expect_ro("select", "SELECT 'a\\\\b'", false);
  // ANSI_QUOTES: "..." is an identifier; scanning it as a string hides no keywords.
  expect_ro("select", "SELECT \"for\" FROM t", false);
  expect_ro("call", "CALL mysql_mcp.list_tables('\\') ", false);

  // mcp.max_execution_time_ms
  struct TimeCase {
    const char *cmd, *sql;
    bool denied;
  };
  const TimeCase time_cases[] = {
      {"set_option", "SET SESSION max_execution_time = 500", false},
      {"set_option", "SET max_execution_time=1000", false},
      {"set_option", "SET @@session.max_execution_time = 999, sql_mode = ''", false},
      {"set_option", "SET @max_execution_time = 0", false},  // a user variable
      {"set_option", "SET @`max_execution_time` = 0", false},
      {"set_option", "SET @\"max_execution_time\" = 0", false},
      {"set_option", "SET @`MAX_EXECUTION_TIME` = 0", false},
      {"set_option", "SET @@`max_execution_time` = 0", true},
      {"set_option", "SET @@session.`max_execution_time` = 0", true},
      {"set_option", "SET @@\"max_execution_time\" = 0", true},
      {"set_option", "SET sql_mode = ''", false},
      {"set_option", "SET SESSION max_execution_time = 0", true},
      {"set_option", "SET max_execution_time = 5000", true},
      {"set_option", "SET @@max_execution_time := 2000", true},
      {"set_option", "SET max_execution_time = DEFAULT", true},
      {"set_option", "SET max_execution_time = 500 * 100", true},
      {"set_option", "SET max_execution_time = @x", true},
      {"set_option", "SET a = 1, max_execution_time = 0", true},
      {"select", "SELECT /*+ MAX_EXECUTION_TIME(500) */ * FROM t", false},
      {"select", "SELECT /*+ MAX_EXECUTION_TIME(0) */ * FROM t", true},
      {"select", "SELECT /*+ max_execution_time( 5000 ) */ * FROM t", true},
      {"select", "SELECT /*+ SET_VAR(max_execution_time=0) */ * FROM t", true},
      {"select", "SELECT /*+ SET_VAR(max_execution_time = 800) */ * FROM t", false},
      {"select", "SELECT /*+ BKA(t) */ * FROM t", false},
      {"select", "SELECT 'max_execution_time = 0' FROM t", false},
      {"select", "SELECT /*+ SET_VAR(max_execution_time=1G) */ SLEEP(5)", true},
      {"select", "SELECT /*+ MAX_EXECUTION_TIME(1K) */ SLEEP(5)", true},
      {"select", "SELECT /*+ SET_VAR(max_execution_time=5.5) */ 1", true},
      {"select", "SELECT /*+ MAX_EXECUTION_TIME(900) BKA(t) */ * FROM t", false},
      {"set_option", "SET max_execution_time = 1G", true},
      // The server resolves a variable name under utf8mb3_general_ci: max_\xc3\xa9xecution_time
      // (e acute) IS max_execution_time, in SET and in SET_VAR. Any assigned name with a
      // byte >= 0x80 is refused under a floor, whatever the value.
      {"set_option", "SET SESSION max_\xc3\xa9xecution_time = 0", true},
      {"set_option", "SET SESSION max_\xc3\xa9xecution_time = 5", true},
      {"set_option", "SET max_\xc3\x89xecution_time = 5", true},  // E acute
      {"set_option", "SET MAX_EXECUTION_TIM\xc3\x8b := 5", true},
      {"set_option", "SET `max_\xc3\xa9xecution_time` = 5", true},
      {"set_option", "SET \"max_\xc3\xa9xecution_time\" = 5", true},  // ANSI_QUOTES reading
      {"set_option", "SET @@max_\xc3\xa9xecution_time = 5", true},
      {"set_option", "SET @@session.max_\xc3\xa9xecution_time = 5", true},
      {"set_option", "SET @@`max_\xc3\xa9xecution_time` = 5", true},
      {"set_option", "SET @@session.`max_\xc3\xa9xecution_time` = 5", true},
      {"set_option", "SET @@local.\"max_\xc3\xa9xecution_time\" = 5", true},
      {"set_option", "SET sql_mode = '', max_\xc3\xa9xecution_time = 5", true},
      {"set_option", "SET @a = 1, @@session.max_\xc3\xa9xecution_time := 5, @b = 2", true},
      {"set_option", "SET@@max_\xc3\xa9xecution_time=5", true},
      // The collation pads with spaces: `max_execution_time ` is the variable too (and
      // with a trailing U+00A0, which has high bytes).
      {"set_option", "SET `max_execution_time ` = 0", true},
      {"set_option", "SET @@session.`max_execution_time   ` = 5000", true},
      {"set_option", "SET \"max_execution_time \" = 0", true},
      {"set_option", "SET `max_execution_time ` = 500", false},
      {"set_option", "SET `max_execution_time\xc2\xa0` = 500", true},
      // Values, strings and quoted user variables may hold such bytes.
      {"set_option", "SET @a = '\xc3\xa9'", false},
      {"set_option", "SET @a = \"\xc3\xa9\"", false},
      {"set_option", "SET @`\xc3\xa9` = 1", false},
      {"set_option", "SET @a = '\xc3\xa9', max_execution_time = 500", false},
      {"set_option", "SET NAMES utf8mb4", false},
      // Over-blocking that fails closed: an unquoted user variable with such a byte.
      {"set_option", "SET @\xc3\xa9 = 1", true},
      {"select", "SELECT /*+ SET_VAR(max_\xc3\xa9xecution_time=5) */ 1", true},
      {"select", "SELECT /*+ set_var( MAX_\xc3\x89XECUTION_TIME = 5 ) */ 1", true},
      {"select", "SELECT /*+ SET_VAR(`max_\xc3\xa9xecution_time`=5) */ 1", true},
      {"select", "SELECT /*+ SET_VAR(sort_buffer_size=262144) SET_VAR(max_\xc3\xa9xecution_time=5) */ 1", true},
      {"select", "SELECT /*+ SET_VAR(max_\xc3\xa9xecution_time", true},  // unclosed
      {"do", "DO /*+ SET_VAR(max_\xc3\xa9xecution_time=5) */ SLEEP(9)", true},
      {"select", "SELECT /*+ SET_VAR(sql_mode='\xc3\xa9') */ 1", false},
      {"select", "SELECT /*+ SET_VAR(sql_mode='\xc3\xa9') SET_VAR(max_execution_time=500) */ 1", false},
      {"select", "SELECT /*+ BKA(t\xc3\xa9) */ * FROM t\xc3\xa9", false},
      {"select", "SELECT '\xc3\xa9', c\xc3\xa9 = 1 FROM t", false},
  };
  for (const TimeCase &c : time_cases) {
    const char *why = time_limit_violation(c.cmd, c.sql, std::strlen(c.sql), 1000);
    if ((why != nullptr) != c.denied) {
      std::printf("FAIL time limit %-60s want %s\n", c.sql, c.denied ? "deny" : "allow");
      ++failures;
    }
  }
  {
    // The two statements of the finding, as it called the check (server version 26.10.0).
    const char *hint = "SELECT /*+ SET_VAR(max_\xc3\xa9xecution_time=5) */ SLEEP(9)";
    const char *set = "SET SESSION max_\xc3\xa9xecution_time = 0";
    if (time_limit_violation("select", hint, std::strlen(hint), 1000, 261000) == nullptr ||
        time_limit_violation("set_option", set, std::strlen(set), 1000, 261000) == nullptr) {
      std::printf("FAIL time limit: accented variable name\n");
      ++failures;
    }
    // No floor, no check.
    if (time_limit_violation("set_option", set, std::strlen(set), 0, 261000) != nullptr) {
      std::printf("FAIL time limit floor 0 must not check an accented name\n");
      ++failures;
    }
  }
  if (time_limit_violation("set_option", "SET max_execution_time = 0", 26, 0) != nullptr) {
    std::printf("FAIL time limit floor 0 must not check\n");
    ++failures;
  }

  // Error log redaction.
  {
    const char *q = "SELECT 'token=secret', \"pw\" FROM `t`\nWHERE a = 'it''s'";
    const std::string r = redact_for_log(q, std::strlen(q));
    if (r != "SELECT '?', \"?\" FROM `t` WHERE a = '?'") {
      std::printf("FAIL redact_for_log: %s\n", r.c_str());
      ++failures;
    }
    // NO_BACKSLASH_ESCAPES: 'a\' is a whole literal there; the readings differ, so only
    // the text before the first quote is kept.
    const char *nbe = "SELECT 'a\\', 'token=hunter2' FROM t FOR UPDATE";
    const std::string rn = redact_for_log(nbe, std::strlen(nbe));
    if (rn.find("hunter2") != std::string::npos || rn != "SELECT '?'...") {
      std::printf("FAIL redact_for_log NO_BACKSLASH_ESCAPES: %s\n", rn.c_str());
      ++failures;
    }
    const char *esc = "SELECT 'it\\'s secret' FROM t";
    if (redact_for_log(esc, std::strlen(esc)).find("secret") != std::string::npos) {
      std::printf("FAIL redact_for_log escaped quote: %s\n", redact_for_log(esc, std::strlen(esc)).c_str());
      ++failures;
    }
    if (redact_for_log(q, std::strlen(q), 10) != "SELECT '?'...") {
      std::printf("FAIL redact_for_log truncation: %s\n", redact_for_log(q, std::strlen(q), 10).c_str());
      ++failures;
    }
  }

  // Tool call labels.
  {
    std::string tool, req;
    const char *ok_label = "/* mcp:tool=list_tables req=3f9a2c11-17 */ SELECT 1";
    if (!parse_call_label(ok_label, std::strlen(ok_label), &tool, &req) || tool != "list_tables" ||
        req != "3f9a2c11-17") {
      std::printf("FAIL parse_call_label: %s %s\n", tool.c_str(), req.c_str());
      ++failures;
    }
    for (const char *bad : {"SELECT 1", "/* mcp:tool= req=1 */ x", "/* mcp:tool=a req= */ x",
                            "/* mcp:tool=a */ x", " /* mcp:tool=a req=1 */ x",
                            "/* mcp:tool=a req=1 x"}) {
      if (parse_call_label(bad, std::strlen(bad), &tool, &req)) {
        std::printf("FAIL parse_call_label accepted: %s\n", bad);
        ++failures;
      }
    }
  }

  // Tokenizer details.
  {
    const char *q = "SELECT 'it''s' , \"a\\\"b\" FROM `we``ird`";
    Tokens t = tokenize(q, std::strlen(q));
    if (t.size() != 4 || t[3].kind != Token::kQuotedIdent || t[3].text != "we`ird") {
      std::printf("FAIL tokenize quoting (%zu tokens)\n", t.size());
      ++failures;
    }
    const char *ansi = "SELECT \"we\"\"ird\" FROM t";
    Tokens a = tokenize(ansi, std::strlen(ansi), true, true);
    if (a.size() != 4 || a[1].kind != Token::kQuotedIdent || a[1].text != "we\"ird") {
      std::printf("FAIL tokenize ANSI quoting (%zu tokens)\n", a.size());
      ++failures;
    }
  }
  if (parse_schema_list(" shop , ,crm,").size() != 2) {
    std::printf("FAIL parse_schema_list\n");
    ++failures;
  }

  if (restricts_schemas(" , ") != true || restricts_schemas("  ") != false) {
    std::printf("FAIL restricts_schemas\n");
    ++failures;
  }
  std::vector<std::string> allowed = {"shop", "crm"};
  std::vector<std::string> none;
  TablePolicy p;
  expect_table(p, "shop", false, nullptr);
  expect_table(p, "shop", true, "mcp.read_only");
  expect_table(p, "mysql", false, "mcp.deny_system_schemas");
  expect_table(p, "sys", false, "mcp.deny_system_schemas");
  // With deny_system_schemas an arbitrary Performance Schema table is denied: only the
  // allow-list (pfs_table_allowed) stays available (maintainer item 3).
  expect_table(p, "performance_schema", false, "mcp.deny_system_schemas");
  for (const char *t : {"global_status", "global_variables", "mcp_tool_calls"})
    if (table_violation(p, "performance_schema", t, false) != nullptr) {
      std::printf("FAIL performance_schema allow-listed table %s denied\n", t);
      ++failures;
    }
  for (const char *t : {"events_statements_current", "events_transactions_history_long",
                        "events_stages_history", "threads", "user_variables_by_thread",
                        "prepared_statements_instances", "data_locks", "processlist",
                        "setup_objects", "t"})
    if (table_violation(p, "performance_schema", t, false) == nullptr) {
      std::printf("FAIL performance_schema table %s not denied\n", t);
      ++failures;
    }
  p.restrict_schemas = true;
  p.allowed_schemas = &none;  // mcp.allowed_schemas = ',': no schema
  expect_table(p, "shop", false, "mcp.allowed_schemas");
  expect_table(p, "information_schema", false, nullptr);
  p.allowed_schemas = &allowed;
  expect_table(p, "crm", false, nullptr);
  expect_table(p, "CRM", false, "mcp.allowed_schemas");  // lower_case_table_names = 0
  p.case_insensitive_names = true;                         // 1 or 2
  expect_table(p, "CRM", false, nullptr);
  p.case_insensitive_names = false;
  expect_table(p, "hr", false, "mcp.allowed_schemas");
  expect_table(p, "mysql_mcp", false, nullptr);
  expect_table(p, "information_schema", false, nullptr);
  p.deny_system_schemas = false;
  p.read_only = false;
  expect_table(p, "mysql", false, nullptr);
  if (table_violation(p, "performance_schema", "events_statements_current", false) != nullptr) {
    std::printf("FAIL performance_schema history with deny_system_schemas OFF\n");
    ++failures;
  }
  expect_table(p, "shop", true, nullptr);
  expect_table(p, "hr", true, "mcp.allowed_schemas");
  // System schema names compare as the server does: MYSQL is mysql only with
  // lower_case_table_names 1 or 2.
  p.deny_system_schemas = true;
  p.restrict_schemas = false;
  expect_table(p, "MYSQL", false, nullptr);  // lower_case_table_names = 0: another schema
  p.case_insensitive_names = true;
  expect_table(p, "MYSQL", false, "mcp.deny_system_schemas");
  expect_table(p, "Sys", false, "mcp.deny_system_schemas");
  expect_table(p, "Information_Schema", false, nullptr);
  p.case_insensitive_names = false;

  // Performance Schema engines raise no table access events, so statement text closes that gap.
  expect_pfs("SELECT SQL_TEXT FROM performance_schema.events_statements_current", "", true, true);
  expect_pfs("SELECT STATE FROM `performance_schema`.`events_transactions_history`", "", true, true);
  expect_pfs("SELECT EVENT_NAME FROM \"performance_schema\".\"events_stages_history_long\"", "", true, true);
  expect_pfs("SELECT * FROM performance_schema.events_statements_current", "performance_schema", true, true);
  expect_pfs("SELECT * FROM events_statements_current", "performance_schema", true, true);
  expect_pfs("SELECT * FROM EVENTS_STATEMENTS_HISTORY_LONG", "Performance_Schema", true, true);
  expect_pfs("SELECT * FROM events_transactions_current", "", false, true);
  expect_pfs("SELECT * FROM events_stages_current", "", true, false);
  expect_pfs("SELECT * FROM app.events_statements_current", "", false, false);
  expect_pfs("SELECT * FROM `app`.`events_statements_current`", "performance_schema", true, false);
  expect_pfs("SELECT * FROM performance_schema.global_status", "performance_schema", true, false);
  expect_pfs("SELECT 'performance_schema.events_statements_current'", "performance_schema", true, false);
  expect_pfs("SELECT 1 /* performance_schema.events_statements_current */", "", false, false);
  expect_pfs("SELECT 1 FROM d1.t /*!80000 JOIN performance_schema.events_stages_current */", "", true, true);
  // The allow-list applies to the statement-text scan too: tables that can carry other
  // sessions' SQL text, variable values or lock data are denied by name (maintainer item 3).
  expect_pfs("SELECT PROCESSLIST_INFO FROM performance_schema.threads", "performance_schema", true, true);
  expect_pfs("SELECT * FROM performance_schema.user_variables_by_thread", "", true, true);
  expect_pfs("SELECT * FROM performance_schema.prepared_statements_instances", "", true, true);
  expect_pfs("SELECT * FROM performance_schema.data_locks", "", true, true);
  expect_pfs("SELECT * FROM performance_schema.mcp_tool_calls", "performance_schema", true, false);
  expect_pfs("SELECT * FROM performance_schema.global_variables", "performance_schema", true, false);
  // An alias or column reference in a non-table position reads no table (maintainer item 6):
  // allowed, while real table references in table positions stay denied.
  expect_pfs("SELECT 1 AS events_statements_x", "performance_schema", true, false);
  expect_pfs("SELECT 1 events_statements_seen", "performance_schema", true, false);
  expect_pfs("SELECT SQL_TEXT AS events_stages_history FROM d1.t", "d1", true, false);
  expect_pfs("SELECT * FROM d1.t, events_statements_current", "performance_schema", true, true);
  expect_pfs("HANDLER events_statements_current OPEN", "performance_schema", true, true);
  expect_pfs("UPDATE events_statements_current SET a = 1", "performance_schema", true, true);
  // Comma disambiguation: a SELECT-list, IN-list or scalar-subquery comma is an
  // expression position (allowed); a FROM-list comma is a table reference (denied),
  // including after a subquery's closing paren.
  expect_pfs("SELECT 1, events_statements_x", "performance_schema", true, false);
  expect_pfs("SELECT a, events_statements_x FROM d1.t", "performance_schema", true, false);
  expect_pfs("SELECT * FROM d1.t WHERE x IN (1, events_statements_x)", "performance_schema", true, false);
  expect_pfs("SELECT (SELECT 1, 2) FROM d1.t", "d1", true, false);
  expect_pfs("SELECT * FROM (SELECT 1) x, events_statements_current", "performance_schema", true, true);
  expect_pfs("SELECT * FROM d1.t t1, events_statements_current t2", "performance_schema", true, true);
  expect_pfs("SELECT * FROM d1.t JOIN events_statements_current ON 1 = 1", "performance_schema", true, true);
  // STRAIGHT_JOIN introduces a table too (manager review): denied for a non-allow-listed
  // name, allowed for an allow-listed one.
  expect_pfs("SELECT * FROM d1.t STRAIGHT_JOIN events_statements_current ON 1 = 1", "performance_schema", true, true);
  expect_pfs("SELECT * FROM d1.t STRAIGHT_JOIN global_status ON 1 = 1", "performance_schema", true, false);

  // --- CodeRabbit round 2, F2b: parenthesized table factors -------------------------------
  // A parenthesized table factor is a table reference (live-verified on 8.4.11 via
  // single_table_parens); a scalar paren or a function-call argument is not.
  expect_pfs("SELECT SQL_TEXT FROM (events_statements_history_long)", "performance_schema", true, true);
  expect_pfs("SELECT * FROM ((events_statements_history_long))", "performance_schema", true, true);
  expect_pfs("SELECT * FROM (d1.t JOIN events_statements_current ON 1 = 1)", "performance_schema", true, true);
  expect_pfs("SELECT * FROM d1.t g, (events_statements_history_long)", "performance_schema", true, true);
  expect_pfs("SELECT * FROM d1.t g, (SELECT 1) x, events_statements_current", "performance_schema", true, true);
  expect_pfs("SELECT (events_statements_history_long) FROM (SELECT 7 AS events_statements_history_long) d",
             "performance_schema", true, false);
  expect_pfs("SELECT COUNT(events_statements_history_long) FROM (SELECT 7 AS events_statements_history_long) d",
             "performance_schema", true, false);
  expect_pfs("SELECT * FROM d1.t WHERE (events_statements_current)", "d1", true, false);
  // Keywords are case-insensitive (the tokenizer upper-cases words): lowercase and
  // mixed-case statements classify identically (manager review).
  expect_pfs("select sql_text from (events_statements_history_long)", "performance_schema", true, true);
  expect_pfs("SeLeCt * FrOm d1.t StRaIgHt_JoIn events_statements_current On 1 = 1", "performance_schema", true, true);
  expect_pfs("select 1, events_statements_x", "performance_schema", true, false);
  expect_pfs("with c as (select 1 as n) select n from c", "performance_schema", true, false);

  // --- F2a comma context: ON vs WHERE vs SELECT-list vs statement shapes -------------------
  expect_pfs("SELECT * FROM d1.t JOIN d2.t2 ON d1.x = d2.y, events_statements_current", "performance_schema", true, true);
  expect_pfs("SELECT * FROM d1.t WHERE x = 1 AND y IN (2, events_statements_x)", "performance_schema", true, false);
  expect_pfs("UPDATE events_statements_current SET a = 1, b = 2", "performance_schema", true, true);
  expect_pfs("INSERT INTO events_statements_current SELECT 1, 2 FROM d1.t", "performance_schema", true, true);
  expect_pfs("DELETE FROM events_statements_current", "performance_schema", true, true);
  expect_pfs("ALTER TABLE events_statements_current ADD COLUMN i INT", "performance_schema", true, true);
  expect_pfs("DROP TABLE events_statements_current", "performance_schema", true, true);
  expect_pfs("SELECT * FROM d1.t UNION SELECT * FROM events_statements_current", "performance_schema", true, true);
  expect_pfs("SELECT 1 UNION SELECT 2, events_statements_x", "performance_schema", true, false);
  expect_pfs("SELECT * FROM (SELECT 1) d JOIN events_statements_current ON 1 = 1", "performance_schema", true, true);
  // Long lists: 5,000 items each. The forward pass is O(n) with no per-comma rescan;
  // classification stays correct at scale (a select-list tail alias is allowed, a
  // table-list tail is denied).
  {
    std::string long_sel = "SELECT ";
    for (int k = 0; k < 5000; ++k) {
      if (k) long_sel += ", ";
      long_sel += "1";
    }
    long_sel += ", events_statements_x FROM d1.t";
    expect_pfs(long_sel.c_str(), "performance_schema", true, false);
    std::string long_tbl = "SELECT * FROM d1.t";
    for (int k = 0; k < 5000; ++k) long_tbl += ", d" + std::to_string(k) + ".t";
    long_tbl += ", events_statements_current";
    expect_pfs(long_tbl.c_str(), "performance_schema", true, true);
  }

  // Time-bound 12,000-item long lists (regression guard for the O(n^2) comma walk):
  // reads_pfs_history runs all four escape/quote readings and must stay well under 2 s.
  {
    auto check_pfs_time_bound = [](const char *label, const std::string &sql,
                                   const char *schema, bool expect_deny, long max_ms) {
      const auto t0 = std::chrono::steady_clock::now();
      const bool denied =
          reads_pfs_history("select", sql.c_str(), sql.size(), schema, true, 80411);
      const auto t1 = std::chrono::steady_clock::now();
      const long ms = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();
      if (denied != expect_deny || ms > max_ms) {
        std::printf("FAIL PFS time-bound %s: denied=%d want %d, %ld ms (bound %ld ms)\n",
                    label, denied ? 1 : 0, expect_deny ? 1 : 0, ms, max_ms);
        ++failures;
      } else {
        std::printf("ok PFS time-bound %s: %ld ms (bound %ld ms)\n", label, ms, max_ms);
      }
    };
    std::string const12k = "SELECT ";
    for (int k = 0; k < 12000; ++k) const12k += (k ? ",1" : "1");
    check_pfs_time_bound("12000-constant list (d1)", const12k, "d1", false, 2000);
    check_pfs_time_bound("12000-constant list (performance_schema)", const12k,
                         "performance_schema", true, 2000);
    std::string tbl12k = "SELECT * FROM d1.t";
    for (int k = 0; k < 11999; ++k) tbl12k += ", d" + std::to_string(k) + ".t";
    tbl12k += ", events_statements_current";
    check_pfs_time_bound("12000-table list ending in unqualified PFS table", tbl12k,
                         "performance_schema", true, 2000);
  }
  // INTO still arms the immediate candidate: OUTFILE right after INTO is a
  // table-position identifier (denied under a PFS current schema, as the old
  // classifier denied it), and INSERT INTO a restricted table still denies.
  expect_pfs("SELECT * FROM d1.t INTO OUTFILE '/tmp/x'", "performance_schema", true, true);
  expect_pfs("INSERT INTO events_statements_current (i) SELECT 1 FROM d1.t", "performance_schema", true, true);

  // --- F3 (maintainer rule): non-allowlisted performance_schema.X denied unconditionally ----
  // No table-position check and no exemption for a table alias named performance_schema.
  expect_pfs("SELECT performance_schema.VARIABLE_NAME FROM performance_schema.global_status AS performance_schema",
             "performance_schema", true, true);
  expect_pfs("SELECT `performance_schema`.VARIABLE_NAME FROM performance_schema.global_status AS `performance_schema`",
             "performance_schema", true, true);
  expect_pfs("SELECT performance_schema.events_statements_current FROM d1.t AS performance_schema",
             "performance_schema", true, true);
  expect_pfs("SELECT * FROM d1.t AS performance_schema, performance_schema.threads", "performance_schema", true, true);
  expect_pfs("SELECT * FROM (performance_schema.events_statements_current)", "performance_schema", true, true);
  // Exact probe strings from the PR #19 integration tests (Q1/Q2): the COUNT() wrapper and
  // the alias in the FROM do not change the qualified-branch denial. Pinned at both the
  // default server_version and 80411.
  expect_pfs("SELECT COUNT(performance_schema.VARIABLE_NAME) >= 0 FROM global_status AS performance_schema",
             "performance_schema", true, true);
  expect_pfs("SELECT COUNT(performance_schema.VARIABLE_NAME) >= 0 FROM global_status AS performance_schema",
             "performance_schema", true, true, 80411);
  expect_pfs("SELECT COUNT(performance_schema.VARIABLE_NAME) >= 0 FROM global_status performance_schema",
             "performance_schema", true, true);
  expect_pfs("SELECT COUNT(performance_schema.VARIABLE_NAME) >= 0 FROM global_status performance_schema",
             "performance_schema", true, true, 80411);
  // Intentional fail-closed over-blocking: a schema-qualified column spelling
  // performance_schema.<col> on a non-allow-listed name (VARIABLE_NAME is a column of
  // global_status here, not an allow-listed table name) is denied even on a real
  // performance_schema.global_status reference without an alias.
  expect_pfs("SELECT performance_schema.VARIABLE_NAME FROM performance_schema.global_status",
             "performance_schema", true, true);
  expect_pfs("SELECT performance_schema.VARIABLE_NAME FROM performance_schema.global_status",
             "d1", true, true);
  // Positive allow controls: allow-listed table refs and ordinary column aliases.
  expect_pfs("SELECT g.VARIABLE_NAME FROM performance_schema.global_status AS g",
             "performance_schema", true, false);
  expect_pfs("SELECT g.VARIABLE_NAME FROM performance_schema.global_status AS g",
             "d1", true, false);
  expect_pfs("SELECT VARIABLE_NAME FROM performance_schema.global_status",
             "performance_schema", true, false);
  expect_pfs("SELECT * FROM performance_schema.global_status", "d1", true, false);
  // Ordinary (non-performance_schema) table aliases in the Q1/Q2 shape stay allowed,
  // explicit and implicit, on the allow-listed global_status table.
  expect_pfs("SELECT COUNT(g.VARIABLE_NAME) >= 0 FROM global_status AS g", "performance_schema", true, false);
  expect_pfs("SELECT COUNT(g.VARIABLE_NAME) >= 0 FROM global_status g", "performance_schema", true, false);
  expect_pfs("SELECT g.THREAD_ID FROM performance_schema.threads AS g", "d1", true, true);
  // 3-part names: non-allow-listed middle name is denied; allow-listed middle name passes.
  expect_pfs("SELECT performance_schema.threads.THREAD_ID FROM performance_schema.threads", "d1", true, true);
  expect_pfs("SELECT performance_schema.global_status.VARIABLE_NAME FROM performance_schema.global_status",
             "d1", true, false);

  // --- F4: CTE resolution (grammar live-verified on 8.4.11) ----------------------------------
  expect_pfs("WITH c AS (SELECT 1 AS n) SELECT n FROM c", "performance_schema", true, false);
  expect_pfs("WITH c AS (SELECT SQL_TEXT FROM events_statements_history_long) SELECT * FROM c",
             "performance_schema", true, true);
  expect_pfs("WITH c(a, b) AS (SELECT 1, 2) SELECT * FROM c", "performance_schema", true, false);
  expect_pfs("WITH a AS (SELECT 1) SELECT * FROM a", "performance_schema", true, false);
  expect_pfs("WITH a AS (SELECT 1), b AS (SELECT * FROM a) SELECT * FROM b", "performance_schema", true, false);
  // A later CTE is not visible inside an earlier body: that body reads the PHYSICAL
  // table (live-verified: a later CTE does not shadow a physical table in an earlier body).
  expect_pfs("WITH a AS (SELECT * FROM events_statements_current), b AS (SELECT 1) SELECT * FROM b",
             "performance_schema", true, true);
  expect_pfs("WITH a AS (SELECT n FROM b), b AS (SELECT 2 AS n) SELECT n FROM a", "performance_schema", true, true);
  // A non-recursive CTE's self-name in its own body resolves to the physical table
  // (live-verified): it must stay denied.
  expect_pfs("WITH events_statements_history_long AS (SELECT SQL_TEXT FROM events_statements_history_long) SELECT * FROM events_statements_history_long",
             "performance_schema", true, true);
  // A RECURSIVE CTE's self-reference IS the CTE (live-verified): allowed.
  expect_pfs("WITH RECURSIVE events_statements_history_long(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM events_statements_history_long WHERE n < 2) SELECT n FROM events_statements_history_long",
             "performance_schema", true, false);
  // A restricted-name CTE with a CLEAN body: the outer unqualified reference resolves
  // to the CTE (live-verified on 8.4.11), so the physical table is never read: allowed.
  // (The denied cases above are the traps: a non-recursive self-name INSIDE the body,
  // and a later CTE not yet visible to an earlier body, both read the physical table.)
  expect_pfs("WITH events_statements_history_long AS (SELECT 1 AS n) SELECT n FROM events_statements_history_long",
             "performance_schema", true, false);
  // Deeply nested regression (use-after-free guard): the CTE body's frame push lands
  // exactly at the frames vector's reserve boundary (16 frames -> realloc), so the
  // parent frame reference must not be used across the push. Classification is verified
  // in both directions at depth: a clean body is allowed, a restricted physical read
  // inside the body is denied.
  {
    std::string deep = "SELECT * FROM ";
    for (int k = 0; k < 14; ++k) deep += "(SELECT * FROM ";
    deep += "(WITH c AS (SELECT 1) SELECT n FROM c) a0";
    for (int k = 14; k >= 1; --k) deep += ") a" + std::to_string(k);
    expect_pfs(deep.c_str(), "performance_schema", true, false);
    std::string deep2 = "SELECT * FROM ";
    for (int k = 0; k < 14; ++k) deep2 += "(SELECT * FROM ";
    deep2 += "(WITH c AS (SELECT SQL_TEXT FROM events_statements_history_long) SELECT * FROM c) a0";
    for (int k = 14; k >= 1; --k) deep2 += ") a" + std::to_string(k);
    expect_pfs(deep2.c_str(), "performance_schema", true, true);
  }
  // Nested scopes and shadowing (live-verified).
  expect_pfs("WITH c AS (SELECT 1 AS n) SELECT * FROM (WITH c AS (SELECT 2 AS n) SELECT n FROM c) d",
             "performance_schema", true, false);
  expect_pfs("WITH c AS (SELECT 1 AS n) SELECT * FROM (SELECT n FROM c) d", "performance_schema", true, false);
  // Scope exit: a CTE declared inside a subquery is invisible outside it (scanner-level
  // case; the server would also fail on the out-of-scope name).
  expect_pfs("SELECT * FROM (WITH c AS (SELECT 1) SELECT n FROM c) d WHERE EXISTS (SELECT 1 FROM c)",
             "performance_schema", true, true);
  // A qualified reference never resolves to a CTE: schema.table is a physical read.
  expect_pfs("WITH c AS (SELECT 1) SELECT * FROM performance_schema.c", "performance_schema", true, true);
  // Restricted-name CTE collision: the earlier body reads the physical table.
  expect_pfs("WITH a AS (SELECT * FROM events_statements_current), events_statements_current AS (SELECT 1) SELECT * FROM a",
             "performance_schema", true, true);

  // Table reads without table access events (subqueries in SET, DO, CALL, SHOW; CHECK and
  // CHECKSUM TABLE) are refused under the schema rules.
  expect_hidden("set_option", "SET @x = (SELECT MAX(i) FROM d2.t)", true);
  expect_hidden("set_option", "SET @a = 1, @b = (SELECT 1 FROM mysql.user)", true);
  expect_hidden("set_option", "SET SESSION sql_select_limit = (TABLE d2.t)", true);
  expect_hidden("set_option", "SET @x = ( WITH c AS (SELECT 1) SELECT * FROM c)", true);
  expect_hidden("do", "DO @x := (SELECT MAX(i) FROM d2.t)", true);
  expect_hidden("call", "CALL mysql_mcp.list_tables((SELECT 'd2'))", true);
  expect_hidden("show_databases", "SHOW DATABASES WHERE (SELECT COUNT(*) FROM mysql.user) > 0", true);
  expect_hidden("show_tables", "SHOW TABLES WHERE 1 IN (VALUES ROW(1))", true);
  expect_hidden("checksum", "CHECKSUM TABLE d2.t", true);
  expect_hidden("check", "CHECK TABLE d2.t", true);
  expect_hidden("set_option", "SET @x = 1", false);
  expect_hidden("set_option", "SET SESSION sql_mode = ''", false);
  expect_hidden("set_option", "SET @x = '(SELECT 1)'", false);          // a string
  expect_hidden("set_option", "SET @x = 1 /* (SELECT 1) */", false);    // a comment
  expect_hidden("set_option", "SET @x = UPPER('a')", false);
  expect_hidden("do", "DO SLEEP(0)", false);
  expect_hidden("call", "CALL mysql_mcp.list_tables('d1')", false);
  expect_hidden("show_tables", "SHOW TABLES FROM d1 LIKE 't%'", false);
  expect_hidden("show_create_table", "SHOW CREATE TABLE d1.t", false);
  expect_hidden("select", "SELECT (SELECT 1 FROM d2.t)", false);  // SELECT raises table events
  // A string that ends differently under NO_BACKSLASH_ESCAPES hides no subquery from the scan.
  expect_hidden("set_option", "SET @x = '\\', @y = (SELECT 1) -- '", true);

  // --- LC-2: index hints with FOR ORDER BY / FOR GROUP BY ---------------------------------
  // The hint's FOR ORDER BY / FOR GROUP BY must not drop the table-list comma state: the
  // table after the hint's index list is still a table reference. Qualified and
  // unqualified under a PFS current schema (the unqualified form exercises table_start
  // directly, so a fail-closed qualified denial cannot mask a broken state machine).
  expect_pfs("SELECT * FROM d1.t USE INDEX FOR ORDER BY (i), performance_schema.events_statements_history_long", "d1", true, true);
  expect_pfs("SELECT * FROM d1.t USE INDEX FOR GROUP BY (i), performance_schema.threads", "d1", true, true);
  expect_pfs("SELECT * FROM d1.t FORCE KEY FOR ORDER BY (i), performance_schema.threads", "d1", true, true);
  expect_pfs("SELECT * FROM d1.t IGNORE INDEX FOR GROUP BY (i), performance_schema.threads", "d1", true, true);
  // Empty index list: live-accepted by 8.4.11 on both an indexed and an index-less table.
  expect_pfs("SELECT * FROM d1.t USE INDEX FOR ORDER BY (), performance_schema.threads", "d1", true, true);
  expect_pfs("SELECT * FROM d1.t USE INDEX FOR ORDER BY (i), performance_schema.global_status", "d1", true, false);
  expect_pfs("SELECT * FROM d1.t USE INDEX FOR ORDER BY (i), threads", "performance_schema", true, true);
  expect_pfs("SELECT * FROM d1.t USE INDEX FOR GROUP BY (i), events_statements_current", "performance_schema", true, true);
  expect_pfs("SELECT * FROM d1.t USE INDEX FOR ORDER BY (i), global_status", "performance_schema", true, false);
  // FOR JOIN scope: consume FOR JOIN after INDEX/KEY so the parenthesized index list is
  // not read as table factors; a comma after the hint still starts a table reference.
  expect_pfs("SELECT * FROM d1.t USE INDEX FOR JOIN (i)", "performance_schema", true, false);
  expect_pfs("SELECT * FROM d1.t USE KEY FOR JOIN (d1_t_i_idx)", "performance_schema", true, false);
  expect_pfs("SELECT * FROM d1.t FORCE KEY FOR JOIN (idx_a, idx_b)", "performance_schema", true, false);
  expect_pfs("SELECT * FROM d1.t IGNORE INDEX FOR JOIN (threads)", "performance_schema", true, false);
  expect_pfs("SELECT * FROM d1.t USE INDEX FOR JOIN (threads)", "", false, false);
  expect_pfs("SELECT * FROM d1.t USE INDEX FOR JOIN (i), performance_schema.threads", "d1", true, true);
  expect_pfs("SELECT * FROM d1.t USE INDEX FOR JOIN (i), threads", "performance_schema", true, true);
  expect_pfs("SELECT * FROM d1.t FORCE KEY FOR JOIN (i), events_statements_current", "performance_schema", true, true);
  expect_pfs("SELECT * FROM d1.t IGNORE INDEX FOR JOIN (), performance_schema.threads", "d1", true, true);
  expect_pfs("SELECT * FROM d1.t USE INDEX FOR JOIN (i), global_status", "performance_schema", true, false);

  // --- Index-hint FOR scopes inside parenthesized table factors (kTable frames) -----------
  expect_pfs("SELECT COUNT(*) FROM (d1.t USE INDEX FOR JOIN (d1_t_i_idx))", "performance_schema", true, false);
  expect_pfs("SELECT COUNT(*) FROM (d1.t USE INDEX FOR JOIN (threads))", "performance_schema", true, false);
  expect_pfs("SELECT COUNT(*) FROM (d1.t USE INDEX FOR JOIN (events_statements_history_long))", "performance_schema", true, false);
  expect_pfs("SELECT COUNT(*) FROM (d1.t USE INDEX FOR JOIN (threads))", "", false, false);
  expect_pfs("SELECT COUNT(*) FROM (d1.t USE INDEX FOR JOIN (events_statements_history_long))", "", false, false);
  expect_pfs("SELECT COUNT(*) FROM (d1.t USE KEY FOR JOIN (threads, events_statements_history_long))", "performance_schema", true, false);
  expect_pfs("SELECT COUNT(*) FROM (d1.t FORCE INDEX FOR JOIN (threads))", "performance_schema", true, false);
  expect_pfs("SELECT COUNT(*) FROM (d1.t FORCE KEY FOR JOIN (threads))", "", false, false);
  expect_pfs("SELECT COUNT(*) FROM (d1.t IGNORE INDEX FOR JOIN (threads))", "performance_schema", true, false);
  expect_pfs("SELECT COUNT(*) FROM (d1.t IGNORE KEY FOR JOIN (events_statements_history_long))", "performance_schema", true, false);
  expect_pfs("SELECT COUNT(*) FROM (d1.t USE INDEX FOR ORDER BY (threads))", "performance_schema", true, false);
  expect_pfs("SELECT COUNT(*) FROM (d1.t USE INDEX FOR GROUP BY (threads))", "performance_schema", true, false);
  expect_pfs("SELECT COUNT(*) FROM (d1.t USE INDEX FOR ORDER BY (threads))", "", false, false);
  expect_pfs("SELECT COUNT(*) FROM ((d1.t USE INDEX FOR JOIN (threads)))", "performance_schema", true, false);
  expect_pfs("SELECT COUNT(*) FROM ((d1.t FORCE KEY FOR GROUP BY (events_statements_history_long)))", "performance_schema", true, false);
  expect_pfs("SELECT COUNT(*) FROM (d1.t USE INDEX FOR JOIN (threads), global_status)", "performance_schema", true, false);
  expect_pfs("SELECT COUNT(*) FROM (d1.t USE INDEX FOR JOIN (threads)), global_status", "performance_schema", true, false);
  expect_pfs("SELECT COUNT(*) FROM (d1.t USE INDEX FOR JOIN (`threads`)), `global_status`", "performance_schema", true, false);
  expect_pfs("SELECT COUNT(*) FROM (d1.t USE INDEX FOR JOIN (threads)), performance_schema.global_status", "d1", true, false);
  expect_pfs("SELECT COUNT(*) FROM (d1.t USE INDEX FOR JOIN (threads)), threads", "performance_schema", true, true);
  expect_pfs("SELECT COUNT(*) FROM (d1.t USE INDEX FOR JOIN (threads)), threads", "", false, true);
  expect_pfs("SELECT COUNT(*) FROM (d1.t USE INDEX FOR JOIN (threads)), performance_schema.events_statements_history_long", "d1", true, true);
  expect_pfs("SELECT COUNT(*) FROM (d1.t USE INDEX FOR JOIN (threads), threads)", "performance_schema", true, true);
  expect_pfs("SELECT COUNT(*) FROM (d1.t USE INDEX FOR JOIN (threads), events_statements_history_long)", "", false, true);
  expect_pfs("SELECT COUNT(*) FROM (d1.t USE INDEX FOR JOIN (threads), performance_schema.threads)", "d1", true, true);
  expect_pfs("SELECT COUNT(*) FROM (d1.t USE INDEX FOR ORDER BY (threads), threads)", "performance_schema", true, true);
  expect_pfs("SELECT COUNT(*) FROM (d1.t USE INDEX FOR GROUP BY (i)), events_statements_history_long", "performance_schema", true, true);
  expect_pfs("SELECT COUNT(*) FROM ((d1.t USE INDEX FOR JOIN (threads)), threads)", "performance_schema", true, true);
  expect_pfs("SELECT COUNT(*) FROM (d1.t USE INDEX FOR JOIN (threads)), `threads`", "performance_schema", true, true);
  expect_pfs("SELECT COUNT(*) FROM (d1.t USE INDEX FOR JOIN (threads) JOIN threads ON 1=1)", "performance_schema", true, true);
  expect_pfs("SELECT COUNT(*) FROM (d1.t USE INDEX FOR JOIN (threads) JOIN performance_schema.threads ON 1=1)", "d1", true, true);
  expect_pfs("SELECT COUNT(*) FROM (d1.t JOIN threads ON d1.t.i = threads.THREAD_ID)", "performance_schema", true, true);
  expect_pfs("SELECT COUNT(*) FROM (d1.t FORCE KEY FOR JOIN (events_statements_current)), events_statements_current", "performance_schema", true, true);
  // --- LC-4: INSERT / REPLACE / TRUNCATE arm the table factor; write modifiers skip it -----
  expect_pfs("TRUNCATE performance_schema.events_statements_history", "d1", true, true);
  expect_pfs("TRUNCATE TABLE performance_schema.events_statements_history", "d1", true, true);
  expect_pfs("UPDATE IGNORE performance_schema.setup_consumers SET enabled = 1", "d1", true, true);
  expect_pfs("UPDATE LOW_PRIORITY IGNORE performance_schema.setup_consumers SET enabled = 1", "d1", true, true);
  expect_pfs("INSERT performance_schema.setup_actors VALUES ('x','%','%','YES','YES')", "d1", true, true);
  expect_pfs("INSERT LOW_PRIORITY performance_schema.setup_actors VALUES (1)", "d1", true, true);
  expect_pfs("INSERT HIGH_PRIORITY performance_schema.setup_actors VALUES (1)", "d1", true, true);
  expect_pfs("INSERT DELAYED performance_schema.setup_actors VALUES (1)", "d1", true, true);
  expect_pfs("INSERT IGNORE performance_schema.setup_actors VALUES (1)", "d1", true, true);
  expect_pfs("REPLACE performance_schema.setup_actors VALUES (1)", "d1", true, true);
  expect_pfs("REPLACE LOW_PRIORITY INTO performance_schema.setup_actors VALUES (1)", "d1", true, true);
  // Unqualified under a PFS current schema (table_start exercised directly).
  expect_pfs("TRUNCATE threads", "performance_schema", true, true);
  expect_pfs("TRUNCATE TABLE threads", "performance_schema", true, true);
  expect_pfs("UPDATE IGNORE threads SET a = 1", "performance_schema", true, true);
  expect_pfs("INSERT LOW_PRIORITY INTO threads VALUES (1)", "performance_schema", true, true);
  // R1: INTO / TABLE never consume the armed factor themselves, so an allow-listed target
  // under a PFS current schema is not falsely refused.
  expect_pfs("INSERT INTO global_status VALUES (1)", "performance_schema", true, false);
  expect_pfs("TRUNCATE TABLE global_status", "performance_schema", true, false);
  expect_pfs("INSERT LOW_PRIORITY INTO global_status VALUES (1)", "performance_schema", true, false);
  expect_pfs("INSERT LOW_PRIORITY INTO performance_schema.global_status VALUES (1)", "performance_schema", true, false);
  // A backquoted `ignore` is a table name, not a write modifier; a modifier NOT after a
  // DML keyword does not disarm the next table-list comma.
  expect_pfs("UPDATE `ignore` SET i = 1", "d1", true, false);
  expect_pfs("SELECT * FROM delayed, threads", "performance_schema", true, true);

  // --- DML keywords vs scalar functions REPLACE()/INSERT()/TRUNCATE() -----------
  // Scalar calls are expressions, not table factors: parens stay kExpr, arguments
  // are column/expr refs (never table_start), and FROM after them stays clean.
  expect_pfs("SELECT REPLACE(VARIABLE_NAME, 'a', 'b') FROM global_status LIMIT 1", "performance_schema", true, false);
  expect_pfs("SELECT REPLACE(VARIABLE_NAME, 'a', 'b') FROM global_status LIMIT 1", "d1", false, false);
  expect_pfs("SELECT REPLACE (VARIABLE_NAME, 'a', 'b') FROM global_status", "performance_schema", true, false);
  expect_pfs("SELECT REPLACE /*c*/ (VARIABLE_NAME, 'a', 'b') FROM global_status", "performance_schema", true, false);
  expect_pfs("SELECT INSERT('abcdef', 2, 3, 'XY') FROM global_status", "performance_schema", true, false);
  expect_pfs("SELECT TRUNCATE(123.456, 2) FROM global_status", "performance_schema", true, false);
  expect_pfs("SELECT TRUNCATE(123.456, 2) FROM global_status", "", false, false);
  expect_pfs("SELECT REPLACE(threads, 'a', 'b') FROM global_status", "performance_schema", true, false);
  expect_pfs("SELECT REPLACE('x', events_statements_history_long, 'b') FROM global_status", "performance_schema", true, false);
  expect_pfs("SELECT REPLACE('x', threads, 'b') FROM global_status", "d1", false, false);
  expect_pfs("SELECT INSERT(threads, 1, 2, 'x') FROM global_status", "performance_schema", true, false);
  expect_pfs("SELECT TRUNCATE(events_statements_history_long, 2) FROM global_status", "performance_schema", true, false);
  expect_pfs("SELECT d1.REPLACE(threads, 'a', 'b') FROM global_status", "performance_schema", true, false);
  expect_pfs("SELECT `REPLACE`(threads, 'a', 'b') FROM global_status", "performance_schema", true, false);
  expect_pfs("SELECT `INSERT`(threads, 1, 2, 'x'), `TRUNCATE`(1.2, 1) FROM global_status", "", false, false);
  expect_pfs("SELECT VARIABLE_NAME FROM global_status WHERE REPLACE(VARIABLE_VALUE, 'x', 'y') <> '' AND TRUNCATE(1.5, 0) = 1", "performance_schema", true, false);
  expect_pfs("SELECT * FROM global_status WHERE INSERT(VARIABLE_NAME, 1, 1, 'a') <> ''", "", false, false);
  expect_pfs("SELECT REPLACE(x, 'a', 'b') FROM (SELECT VARIABLE_NAME AS x FROM global_status) dt", "performance_schema", true, false);
  // Real DML on PFS tables still denies (with and without INTO, modifiers, TABLE).
  expect_pfs("INSERT INTO threads VALUES (1)", "performance_schema", true, true);
  expect_pfs("INSERT threads VALUES (1)", "performance_schema", true, true);
  expect_pfs("INSERT LOW_PRIORITY IGNORE threads VALUES (1)", "performance_schema", true, true);
  expect_pfs("INSERT INTO events_statements_history_long VALUES (1)", "", false, true);
  expect_pfs("REPLACE INTO threads VALUES (1)", "performance_schema", true, true);
  expect_pfs("REPLACE threads VALUES (1)", "performance_schema", true, true);
  expect_pfs("REPLACE LOW_PRIORITY INTO performance_schema.threads VALUES (1)", "d1", true, true);
  expect_pfs("TRUNCATE threads", "performance_schema", true, true);
  expect_pfs("TRUNCATE TABLE threads", "performance_schema", true, true);
  expect_pfs("INSERT INTO threads SELECT REPLACE(VARIABLE_NAME,'a','b') FROM global_status", "performance_schema", true, true);
  expect_pfs("INSERT INTO performance_schema.setup_actors VALUES (REPLACE('a','b','c'), '%', '%', 'YES', 'YES')", "d1", true, true);
  // Real restricted tables after FROM/comma or qualified inside function args still deny.
  expect_pfs("SELECT REPLACE(x, 'a', 'b') FROM global_status, threads", "performance_schema", true, true);
  expect_pfs("SELECT REPLACE(x, 'a', 'b') FROM global_status, events_statements_history_long", "d1", false, true);
  expect_pfs("SELECT TRUNCATE(x, 1) FROM threads", "performance_schema", true, true);
  expect_pfs("SELECT REPLACE(performance_schema.threads, 'a', 'b') FROM global_status", "d1", true, true);
  expect_pfs("SELECT TRUNCATE(performance_schema.events_statements_current, 1) FROM global_status", "d1", true, true);
  expect_pfs("SELECT REPLACE('a','b','c'); TRUNCATE threads", "performance_schema", true, true);

  // --- F1: MariaDB /*M! bodies must not forge CTE/table_start or bypass PFS denies -------
  // Exact brokered bypass payload: pre-fix ALLOW (deny=false), must now deny.
  expect_pfs("SELECT PROCESSLIST_INFO FROM /*M! d1.t AS performance_schema WHERE */ performance_schema.threads", "d1", true, true);
  expect_pfs("SELECT PROCESSLIST_INFO FROM /*M! d1.t AS performance_schema WHERE */ performance_schema.threads", "d1", false, true);
  expect_pfs("SELECT PROCESSLIST_INFO FROM /*M! d1.t AS performance_schema WHERE */ performance_schema.threads", "performance_schema", true, true);
  expect_pfs("SELECT PROCESSLIST_INFO FROM /*M!80000 d1.t AS performance_schema WHERE */ performance_schema.threads", "d1", true, true);
  expect_pfs("SELECT PROCESSLIST_INFO FROM /*M!999999 d1.t AS performance_schema WHERE */ performance_schema.threads", "d1", true, true);
  // Unqualified outer restricted table after fake WHERE: also denied (pre-fix allowed).
  expect_pfs("SELECT PROCESSLIST_INFO FROM /*M! d1.t AS performance_schema WHERE */ threads", "performance_schema", true, true);
  expect_pfs("SELECT PROCESSLIST_INFO FROM /*M! d1.t AS performance_schema WHERE */ threads", "", false, true);
  // Digits inside /*M! must not trigger version gating even with server_version=80411.
  expect_pfs("SELECT /*M!80000 AS x */ 1 FROM performance_schema.threads", "d1", true, true);
  // Bodies with keywords (SELECT/JOIN/INSERT/TRUNCATE/CTE/comma) must not mutate outer context.
  expect_pfs("SELECT /*M! SELECT 'a' JOIN threads ON 1=1; INSERT INTO threads VALUES (1) */ VARIABLE_NAME FROM performance_schema.global_status", "performance_schema", true, false);
  expect_pfs("SELECT PROCESSLIST_INFO FROM /*M! SELECT 1; TRUNCATE threads; JOIN x ON 1=1 */ performance_schema.threads", "d1", true, true);
  expect_pfs("WITH x AS (SELECT 1) /*M! , threads AS (SELECT 1) */ SELECT * FROM threads", "performance_schema", true, true);
  expect_pfs("SELECT * FROM /*M! (SELECT 1) AS performance_schema */ performance_schema.threads", "d1", true, true);
  // Unclosed /*M! swallows to EOF like the server (which rejects unclosed comment): no crash.
  expect_pfs("SELECT 1 FROM /*M! AS performance_schema WHERE performance_schema.threads", "d1", true, false);
  // Real table aliases named performance_schema never unlock performance_schema.X;
  // /*M! bodies stay skipped and executing /*! bodies cannot change that.
  expect_pfs("SELECT performance_schema.VARIABLE_NAME FROM global_status AS performance_schema /*M! WHERE */", "performance_schema", true, true);
  expect_pfs("SELECT performance_schema.VARIABLE_NAME FROM global_status /*!80000 AS performance_schema */", "d1", true, true);
  expect_pfs("SELECT performance_schema.VARIABLE_NAME FROM global_status /*!80000 AS performance_schema */", "d1", true, true, 80411);
  expect_pfs("SELECT 1 FROM d1.t /*!80000 WHERE */ JOIN performance_schema.threads ON 1=1", "d1", true, true);

  // --- F2: nonreserved TRUNCATE / HANDLER as column aliases vs statement DML ------
  expect_pfs("SELECT 1 AS truncate, 2", "performance_schema", true, false);
  expect_pfs("SELECT 1 AS truncate, 2", "d1", false, false);
  expect_pfs("SELECT 1 truncate, 2", "performance_schema", true, false);
  expect_pfs("SELECT 1 AS truncate, VARIABLE_NAME FROM global_status LIMIT 1", "performance_schema", true, false);
  expect_pfs("SELECT 1 truncate, VARIABLE_NAME FROM global_status LIMIT 1", "", false, false);
  expect_pfs("SELECT 1 AS handler, 2", "performance_schema", true, false);
  expect_pfs("SELECT 1 handler, 2", "d1", false, false);
  expect_pfs("SELECT 1 AS handler, VARIABLE_NAME FROM global_status LIMIT 1", "performance_schema", true, false);
  expect_pfs("SELECT TRUNCATE(123.456, 2) AS truncate, 2 FROM global_status", "performance_schema", true, false);
  expect_pfs("SELECT 1 AS `truncate`, VARIABLE_NAME FROM global_status", "", false, false);
  expect_pfs("WITH truncate AS (SELECT 1 AS x) SELECT x FROM truncate", "performance_schema", true, false);
  // Real DML / HANDLER targets at statement start or after ';' still deny.
  expect_pfs("TRUNCATE threads", "", false, true);
  expect_pfs("TRUNCATE TABLE threads", "performance_schema", true, true);
  expect_pfs("TRUNCATE `threads`", "performance_schema", true, true);
  expect_pfs("TRUNCATE performance_schema.threads", "d1", true, true);
  expect_pfs("USE performance_schema; TRUNCATE threads", "performance_schema", true, true);
  expect_pfs("SELECT 1; TRUNCATE TABLE events_statements_history_long", "", false, true);
  expect_pfs("SELECT 1;   /*c*/ TRUNCATE threads", "performance_schema", true, true);
  expect_pfs("HANDLER threads OPEN", "performance_schema", true, true);
  expect_pfs("HANDLER events_statements_current OPEN", "", false, true);
  expect_pfs("SELECT 1; HANDLER threads READ FIRST", "performance_schema", true, true);
  // Real tables after FROM/comma are still table positions even with alias keywords around.
  expect_pfs("SELECT 1 AS truncate FROM threads", "performance_schema", true, true);
  expect_pfs("SELECT 1 truncate FROM global_status, events_statements_history_long", "performance_schema", true, true);
  expect_pfs("SELECT * FROM d1.t AS handler, threads", "performance_schema", true, true);
  expect_pfs("SELECT 1 AS truncate FROM performance_schema.threads", "d1", true, true);

  // --- STRAIGHT_JOIN: select option vs join operator -------------------------
  // Select-option STRAIGHT_JOIN must not arm expect_factor or switch kClSelect out
  // (pre-fix marked '*' followed by FROM or select-list identifier as table_start).
  expect_pfs("SELECT STRAIGHT_JOIN * FROM global_status", "performance_schema", true, false);
  expect_pfs("SELECT STRAIGHT_JOIN * FROM global_status", "d1", false, false);
  expect_pfs("SELECT STRAIGHT_JOIN VARIABLE_NAME FROM global_status WHERE VARIABLE_NAME='Uptime'", "", false, false);
  expect_pfs("SELECT STRAIGHT_JOIN i FROM d1.t", "d1", true, false);
  expect_pfs("SELECT STRAIGHT_JOIN * FROM d1.t", "d1", true, false);
  expect_pfs("SELECT STRAIGHT_JOIN * FROM d1.t", "performance_schema", true, false);
  expect_pfs("SELECT STRAIGHT_JOIN i FROM d1.t", "performance_schema", true, false);
  expect_pfs("SELECT STRAIGHT_JOIN COUNT(i) FROM d1.t", "performance_schema", true, false);
  expect_pfs("SELECT DISTINCT STRAIGHT_JOIN * FROM global_status", "performance_schema", true, false);
  expect_pfs("SELECT STRAIGHT_JOIN DISTINCT * FROM global_status", "performance_schema", true, false);
  expect_pfs("SELECT STRAIGHT_JOIN HIGH_PRIORITY * FROM global_status", "performance_schema", true, false);
  expect_pfs("SELECT ALL STRAIGHT_JOIN VARIABLE_NAME FROM global_status", "performance_schema", true, false);
  expect_pfs("SELECT COUNT(*) FROM (SELECT STRAIGHT_JOIN * FROM global_status LIMIT 1) dt", "performance_schema", true, false);
  expect_pfs("SELECT STRAIGHT_JOIN * FROM global_status STRAIGHT_JOIN d1.t ON 1=1", "performance_schema", true, false);
  // Restricted PFS tables are STILL denied in STRAIGHT_JOIN queries (both after FROM
  // and as join targets; events_statements_current is NOT on pfs_table_allowed).
  expect_pfs("SELECT * FROM events_statements_current", "performance_schema", true, true);
  expect_pfs("SELECT STRAIGHT_JOIN * FROM events_statements_current", "performance_schema", true, true);
  expect_pfs("SELECT STRAIGHT_JOIN * FROM threads", "performance_schema", true, true);
  expect_pfs("SELECT STRAIGHT_JOIN * FROM threads", "", false, true);
  expect_pfs("SELECT STRAIGHT_JOIN i FROM threads", "performance_schema", true, true);
  expect_pfs("SELECT DISTINCT STRAIGHT_JOIN * FROM events_statements_history_long", "performance_schema", true, true);
  expect_pfs("SELECT STRAIGHT_JOIN * FROM global_status, threads", "performance_schema", true, true);
  expect_pfs("SELECT STRAIGHT_JOIN * FROM global_status, events_statements_history_long", "d1", false, true);
  expect_pfs("SELECT STRAIGHT_JOIN COUNT(*) FROM d1.t a STRAIGHT_JOIN threads b ON 1=1", "performance_schema", true, true);
  expect_pfs("SELECT STRAIGHT_JOIN COUNT(*) FROM d1.t a STRAIGHT_JOIN events_statements_history_long b", "", false, true);
  expect_pfs("SELECT * FROM d1.t a STRAIGHT_JOIN performance_schema.threads b ON 1=1", "d1", true, true);
  expect_pfs("SELECT COUNT(*) FROM threads STRAIGHT_JOIN global_status ON 1=1", "performance_schema", true, true);
  expect_pfs("SELECT COUNT(*) FROM (d1.t a STRAIGHT_JOIN threads b ON 1=1)", "performance_schema", true, true);
  expect_pfs("SELECT COUNT(*) FROM (d1.t a STRAIGHT_JOIN performance_schema.threads b ON 1=1)", "d1", true, true);
  expect_pfs("SELECT STRAIGHT_JOIN * FROM threads AS performance_schema", "performance_schema", true, true);

  // --- LC-5: { OJ ... } outer-join braces ---------------------------------------------------
  expect_pfs("SELECT * FROM { OJ performance_schema.events_statements_history_long }", "d1", true, true);
  expect_pfs("SELECT * FROM { oj d1.t LEFT OUTER JOIN performance_schema.threads ON 1=0 }", "d1", true, true);
  expect_pfs("SELECT * FROM { OJ (SELECT 1 AS x) a LEFT OUTER JOIN (SELECT 1 AS y) b ON a.x=b.y }, performance_schema.threads", "d1", true, true);
  expect_pfs("SELECT * FROM { OJ global_status LEFT OUTER JOIN performance_schema.global_variables ON 1=1 }", "performance_schema", true, false);
  // Unqualified under a PFS current schema.
  expect_pfs("SELECT * FROM { OJ threads }", "performance_schema", true, true);
  expect_pfs("SELECT * FROM { OJ global_status }", "performance_schema", true, false);
  // A non-OJ brace opens an expression frame; the identifier after it is still a table
  // position in the enclosing table list (fail closed).
  expect_pfs("SELECT * FROM {foo} performance_schema.threads", "d1", true, true);

  // --- LC-6: a dotted word is an identifier, never a clause keyword -------------------------
  expect_pfs("SELECT * FROM (SELECT 1 AS `order`) a JOIN d1.t b ON a.order = 1, performance_schema.threads", "d1", true, true);
  expect_pfs("SELECT a.with FROM performance_schema.threads JOIN (SELECT 1 AS `with`) a ON 1=0", "d1", true, true);
  expect_pfs("SELECT * FROM d1.t WHERE t.from = 1 AND t.join = 2, performance_schema.threads", "d1", true, true);
  // Unqualified under a PFS current schema: a comma after an ON condition is still a
  // table-list comma (the grammar's table_reference_list continues after ON), and the
  // dotted keywords inside the condition must not corrupt that state. t.order is the
  // discriminating one: ORDER is a kClExpr keyword, so without the !dotted_i guard the
  // dotted a.order would switch the frame to kClExpr, the comma would stop arming, and
  // the unqualified tail would be ALLOWED (a fail-open the qualified branch cannot show).
  expect_pfs("SELECT * FROM d1.t JOIN d2.t2 ON t.order = 1, threads", "performance_schema", true, true);
  expect_pfs("SELECT * FROM d1.t JOIN d2.t2 ON t.where = 1, threads", "performance_schema", true, true);
  expect_pfs("SELECT * FROM d1.t JOIN d2.t2 ON t.order = 1, global_status", "performance_schema", true, false);
  // Positive: dotted keywords in expression position never disturb the state machine.
  expect_pfs("SELECT a.order FROM d1.t WHERE a.order = 1", "d1", true, false);
  expect_pfs("UPDATE IGNORE d1.t SET i = 1", "d1", true, false);

  // --- LC-7: parenthesized UNION / EXCEPT / INTERSECT open a query block --------------------
  expect_pfs("SELECT * FROM ((SELECT 1) UNION SELECT THREAD_ID FROM performance_schema.threads LIMIT 1) u", "d1", true, true);
  expect_pfs("WHERE x IN ((SELECT 1) UNION SELECT THREAD_ID FROM performance_schema.threads)", "d1", true, true);
  expect_pfs("SELECT THREAD_ID FROM ((SELECT 1) UNION SELECT THREAD_ID FROM threads LIMIT 1) u", "performance_schema", true, true);
  expect_pfs("SELECT * FROM ((SELECT 1) EXCEPT SELECT THREAD_ID FROM performance_schema.threads) u", "d1", true, true);
  expect_pfs("SELECT * FROM ((SELECT 1) INTERSECT SELECT THREAD_ID FROM performance_schema.threads) u", "d1", true, true);
  expect_pfs("SELECT * FROM (SELECT 1) a UNION ALL SELECT SQL_TEXT FROM performance_schema.events_statements_history u", "d1", true, true);
  expect_pfs("SELECT * FROM (SELECT 1) a UNION ALL SELECT 1 FROM d1.t u", "d1", true, false);

  // --- LC-3: version-gated executable comments (server_version supplied) --------------------
  // The body's qualified performance_schema reference makes each pair distinguishable under
  // the fail-closed qualified branch, not just the unqualified one.
  expect_pfs("SELECT /*!999999 performance_schema.threads */ 1 FROM d1.t", "d1", true, false, 80411);  // skipped -> allow
  expect_pfs("SELECT /*!999999 performance_schema.threads */ 1 FROM d1.t", "d1", true, true, 0);       // tokenized -> deny
  // /*M! is never an executable comment on MySQL regardless of digits or server_version:
  // body skipped in both readings, outer FROM d1.t remains the only table reference.
  expect_pfs("SELECT /*M!999999 performance_schema.threads */ 1 FROM d1.t", "d1", true, false, 80411);
  expect_pfs("SELECT /*M!999999 performance_schema.threads */ 1 FROM d1.t", "d1", true, false, 0);
  expect_pfs("SELECT /*M!80000 performance_schema.threads */ 1 FROM d1.t", "d1", true, false, 0);
  // 80000 <= 80411: the body executes on the server, so it is code at any server_version.
  expect_pfs("SELECT 1 FROM d1.t /*!80000 JOIN performance_schema.events_stages_current */", "d1", true, true, 80411);
  // 6-digit marker equal to the server version executes (live-verified on 8.4.11: the body ran).
  expect_pfs("SELECT /*!080411 performance_schema.threads */ 1 FROM d1.t", "d1", true, true, 80411);
  expect_pfs("SELECT /*!080412 performance_schema.threads */ 1 FROM d1.t", "d1", true, false, 80411);  // 80412 > 80411 -> skipped
  // 7+ digit markers follow the SAME 5-digit version rule (sql_lex.cc version_str):
  // 6th digit joins version only if ASCII space follows it; else version = first 5 digits.
  // For 9999999 version is 99999 (> 80411 -> server skips whole body; live-verified 8.4.11:
  // SELECT 1 /*!9999999 UNION SELECT PROCESSLIST_INFO FROM performance_schema.threads */
  // returned single row 1). Over-scanning this skipped body is NOT fail-closed: leaked
  // tokens can forge CTE scope or disarm table_start. At server_version=0 we never skip (read_only and
  // default callers) so the 9999999 body is still scanned and denied below.
  expect_pfs("SELECT /*!9999999 performance_schema.threads */ 1 FROM d1.t", "d1", true, false, 80411);
  expect_pfs("SELECT /*!9999999 performance_schema.threads */ 1 FROM d1.t", "d1", true, true, 0);

  // --- F3/R2/R3 (maintainer rule): no performance_schema alias exemption anywhere ---------
  // Explicit AS, implicit and backquoted aliases named performance_schema never exempt a
  // non-allow-listed performance_schema.X reference, wherever X is non-allow-listed.
  expect_pfs("SELECT performance_schema.threads FROM d1.t AS performance_schema WHERE x = 1", "d1", true, true);
  expect_pfs("SELECT performance_schema.VARIABLE_NAME FROM performance_schema.global_status performance_schema", "performance_schema", true, true);
  expect_pfs("SELECT performance_schema.VARIABLE_NAME FROM global_status `performance_schema`", "performance_schema", true, true);
  // Correlated references inside subqueries and outer-scope qualifiers are denied too.
  expect_pfs("SELECT * FROM d1.t AS performance_schema WHERE (SELECT performance_schema.events_statements_current) = 777", "d1", true, true);
  expect_pfs("SELECT * FROM d1.t AS performance_schema WHERE EXISTS (SELECT 1 FROM d1.u WHERE u.i = performance_schema.i)", "d1", true, true);
  expect_pfs("SELECT g.i FROM d1.t AS g WHERE EXISTS (SELECT 1 FROM d1.u WHERE u.i = g.i)", "d1", true, false);
  // Inner-subquery, CTE-body and set-op right-branch references never leak an exemption.
  expect_pfs("SELECT performance_schema.threads FROM (SELECT 1 AS z FROM d1.u AS performance_schema) x", "d1", true, true);
  expect_pfs("WITH c AS (SELECT 1 FROM d1.t AS performance_schema) SELECT performance_schema.threads FROM d1.u", "d1", true, true);
  expect_pfs("SELECT * FROM (SELECT 1 FROM d1.t AS performance_schema) d1, performance_schema.threads", "d1", true, true);
  expect_pfs("SELECT performance_schema.threads FROM d1.t WHERE (SELECT 1) IN ((SELECT 1) UNION SELECT 1 FROM d1.u AS performance_schema)", "d1", true, true);
  expect_pfs("SELECT performance_schema.events_statements_current FROM d1.t AS performance_schema, performance_schema.events_statements_current", "d1", true, true);
  // Three-part references with a non-allow-listed middle name are denied; an allow-listed
  // middle table name passes because pfs_table_allowed is checked on the token after '.'.
  expect_pfs("SELECT performance_schema.events_statements_current.SQL_TEXT FROM d1.t AS performance_schema", "d1", true, true);
  // An allow-listed table after the qualifier, and the alias itself has no "." after it:
  // allowed since a performance_schema without a "." is refused in SHOW statements only.
  expect_pfs("SELECT performance_schema.global_status.VARIABLE_NAME FROM d1.t AS performance_schema", "d1", true, false);
  expect_pfs("SELECT performance_schema.i FROM (d1.t AS performance_schema) x WHERE performance_schema.i > 0", "d1", true, true);
  // A COLUMN alias named performance_schema never exempts a following reference either;
  // the 2-part performance_schema.i reference is denied (MySQL itself rejects the query
  // because a column alias is not visible in WHERE).
  expect_pfs("SELECT 1 AS performance_schema FROM d1.t WHERE performance_schema.i = 1", "d1", true, true);
  // The alias alone, with no "." after it, names nothing in the Performance Schema.
  expect_pfs("SELECT 1 AS performance_schema FROM d1.t", "d1", true, false);

  // --- Multi-DELETE with a schema-qualified target (live-probed on 8.4.11) ------------------
  // MySQL 8.4.11 REJECTS a schema-qualified multi-DELETE target outright:
  //   DELETE performance_schema.setup_consumers FROM d1.t WHERE 0
  //     -> ERROR 1109 Unknown table 'setup_consumers' in MULTI DELETE
  // (same with a trailing "AS performance_schema" alias, and for the allow-listed
  // global_status target; the aliased-source form "DELETE x FROM
  // performance_schema.setup_consumers AS x JOIN ..." parses but the server denies DELETE
  // on PFS even for root: ERROR 1142). The plan's DELETE factor-arming is therefore NOT
  // added — its condition (server acceptance) did not hold. The scanner fails closed on
  // both forms (the non-allow-listed middle name setup_consumers is denied under any alias).
  expect_pfs("DELETE performance_schema.setup_consumers FROM d1.t WHERE 0", "d1", true, true);
  expect_pfs("DELETE performance_schema.setup_consumers FROM d1.t AS performance_schema WHERE 0", "d1", true, true);
  expect_pfs("DELETE performance_schema.global_status FROM d1.t WHERE 0", "d1", true, false);

  // LATERAL and JSON_TABLE factors are derived data sources, not PFS base tables (only
  // their unquoted keyword tokens are excluded; inner FROM factors stay scanned).
  expect_pfs("SELECT * FROM d1.t, LATERAL (SELECT 1) b", "performance_schema", true, false);
  expect_pfs("SELECT * FROM LATERAL (SELECT 1) b", "performance_schema", true, false);
  expect_pfs("SELECT * FROM JSON_TABLE('[1]', '$[*]' COLUMNS (a INT PATH '$')) jt", "performance_schema", true, false);
  expect_pfs("SELECT * FROM JSON_TABLE('[1]', '$[*]' COLUMNS (a INT PATH '$')) jt", "", false, false);
  expect_pfs("SELECT * FROM `JSON_TABLE`", "performance_schema", true, true);
  expect_pfs("SELECT * FROM LATERAL (SELECT COUNT(*) FROM threads) l", "performance_schema", true, true);
  expect_pfs("SELECT * FROM JSON_TABLE('[]', '$[*]' COLUMNS (x INT PATH '$')), threads", "performance_schema", true, true);

  // User variables after INTO or FROM are not table references; real table factors in
  // the same statement are still checked.
  expect_pfs("SELECT 1 INTO @n", "performance_schema", true, false);
  expect_pfs("SELECT 1 INTO @n, @m FROM d1.t", "performance_schema", true, false);
  expect_pfs("SELECT 1 INTO @n", "", false, false);
  expect_pfs("PREPARE s FROM @sql", "performance_schema", true, false);
  expect_pfs("PREPARE s FROM @sql; EXECUTE s USING @p; DEALLOCATE PREPARE s", "performance_schema", true, false);
  expect_pfs("SELECT @performance_schema", "performance_schema", true, false);
  expect_pfs("SELECT 1 INTO @n FROM threads", "performance_schema", true, true);
  expect_pfs("SELECT @n FROM events_statements_current", "performance_schema", true, true);

  // --- Coverage audit additions: LC-3 5-digit skip, CTE names/state, kExpr set ops, aliases ---
  // 5-digit version marker > server_version skips like 6-digit; at server_version=0 body scans.
  expect_pfs("SELECT /*!90000 performance_schema.threads */ 1 FROM d1.t", "d1", true, false, 80411);
  expect_pfs("SELECT /*!90000 performance_schema.threads */ 1 FROM d1.t", "d1", true, true, 0);
  // Backquoted CTE names enter the CTE scope; bodies are still scanned for physical reads.
  expect_pfs("WITH `threads` AS (SELECT 1) SELECT * FROM `threads`", "performance_schema", true, false);
  expect_pfs("WITH `c` AS (SELECT 1 AS n) SELECT n FROM `c`", "performance_schema", true, false);
  expect_pfs("WITH `threads` AS (SELECT SQL_TEXT FROM performance_schema.threads) SELECT * FROM `threads`", "performance_schema", true, true);
  // Set operators inside an expression (IN (...)) convert kExpr to a clause frame (LC-7).
  expect_pfs("SELECT * FROM global_status WHERE 1 IN ((SELECT 1) UNION SELECT 1 FROM threads)", "performance_schema", true, true);
  expect_pfs("SELECT * FROM global_status WHERE 1 IN ((SELECT 1) EXCEPT SELECT 1 FROM threads)", "performance_schema", true, true);
  expect_pfs("SELECT * FROM global_status WHERE 1 IN ((SELECT 1) INTERSECT SELECT 1 FROM threads)", "performance_schema", true, true);
  expect_pfs("SELECT * FROM global_status WHERE 1 IN ((SELECT 1) UNION SELECT THREAD_ID FROM threads)", "", false, true);
  expect_pfs("SELECT * FROM global_status WHERE 1 IN ((SELECT 1) UNION SELECT 1 FROM global_status)", "performance_schema", true, false);
  // Qualified performance_schema.c after ON is denied unconditionally as a non-allow-listed
  // performance_schema qualifier, regardless of surrounding join/ON syntax.
  expect_pfs("SELECT performance_schema.threads FROM d1.t a JOIN d2.t2 b ON performance_schema.c = 1", "d1", true, true);
  expect_pfs("SELECT performance_schema.threads FROM d1.t a JOIN d2.t2 b ON x = 1 AND performance_schema.c = 1", "d1", true, true);
  // Implicit performance_schema aliases after a derived-table ')', after a backquoted
  // table name or inside a kTable factor never exempt performance_schema.i.
  expect_pfs("SELECT performance_schema.i FROM (SELECT 1 AS i) performance_schema", "d1", true, true);
  expect_pfs("SELECT performance_schema.i FROM `t` performance_schema", "d1", true, true);
  expect_pfs("SELECT performance_schema.i FROM (d1.t performance_schema) WHERE performance_schema.i > 0", "d1", true, true);
  // Ordinary implicit aliases on derived tables stay allowed when qualifying columns.
  expect_pfs("SELECT ps2.i FROM (SELECT 1 AS i) ps2", "d1", true, false);
  expect_pfs("SELECT * FROM (SELECT 1) performance_schema, performance_schema.threads", "d1", true, true);
  expect_pfs("SELECT * FROM `t` performance_schema, performance_schema.threads", "d1", true, true);
  // CTE-definition state clears to kCteNone after last body: main-query table comma is a table.
  expect_pfs("WITH c AS (SELECT 1) SELECT * FROM d1.t, threads", "performance_schema", true, true);
  expect_pfs("WITH c AS (SELECT 1) SELECT * FROM d1.t, events_statements_current", "performance_schema", false, true);
  // (VALUES ROW(...)) after FROM is a query-expression derived table (kClause + kClExpr).
  expect_pfs("SELECT * FROM (VALUES ROW(1)) AS v", "performance_schema", true, false);
  expect_pfs("SELECT * FROM (VALUES ROW(threads)) AS v", "performance_schema", true, false);
  expect_pfs("SELECT * FROM (VALUES ROW(1)) AS v, threads", "performance_schema", true, true);
  // GROUP/ORDER/SET switch to kClExpr: their commas are item/column commas, not table commas.
  expect_pfs("SELECT x, threads FROM d1.t GROUP BY x, threads", "performance_schema", true, false);
  expect_pfs("SELECT x, threads FROM d1.t ORDER BY x, threads", "performance_schema", true, false);
  expect_pfs("UPDATE d1.t SET a = 1, threads = 2", "performance_schema", true, false);
  expect_pfs("SELECT x, events_statements_current FROM d1.t GROUP BY x, events_statements_current", "d1", false, false);
  expect_pfs("SELECT x, threads FROM threads GROUP BY x, threads", "performance_schema", true, true);
  expect_pfs("UPDATE threads SET a = 1, threads = 2", "performance_schema", true, true);
  // LATERAL exemption is for the unquoted keyword only (kw_is), like JSON_TABLE above.
  expect_pfs("SELECT * FROM `LATERAL`", "performance_schema", true, true);
  // --- R3 F1: GROUP BY ... WITH ROLLUP is not a CTE list -----------------------
  expect_pfs("SELECT i, COUNT(*) FROM d1.t GROUP BY i WITH ROLLUP WINDOW w AS (ORDER BY i), threads AS (ORDER BY i) UNION ALL SELECT PROCESSLIST_INFO, 1 FROM threads", "performance_schema", true, true);
  expect_pfs("SELECT i, COUNT(*) FROM d1.t GROUP BY i WITH ROLLUP WINDOW w AS (ORDER BY i), threads AS (ORDER BY i) UNION ALL SELECT PROCESSLIST_INFO, 1 FROM threads", "d1", false, true);
  expect_pfs("SELECT i, COUNT(*) FROM d1.t GROUP BY i WITH ROLLUP HAVING COUNT(*) >= 0 UNION ALL SELECT 1 FROM threads", "performance_schema", true, true);
  expect_pfs("SELECT i, COUNT(*) FROM d1.t GROUP BY i WITH ROLLUP", "performance_schema", true, false);
  expect_pfs("WITH `rollup` AS (SELECT 1 AS x) SELECT x FROM `rollup`", "performance_schema", true, false);
  expect_pfs("EXPLAIN WITH threads AS (SELECT 1 AS x) SELECT x FROM threads", "performance_schema", true, false);
  expect_pfs("EXPLAIN WITH c AS (SELECT SQL_TEXT FROM performance_schema.threads) SELECT * FROM c", "d1", true, true);
  expect_pfs("SELECT 1; WITH threads AS (SELECT 1 AS x) SELECT x FROM threads", "performance_schema", true, false);

  // --- R3 F2: trailing-dot decimal numbers are not identifier dots -----------
  expect_pfs("SELECT PROCESSLIST_INFO, 1. FROM threads", "performance_schema", true, true);
  expect_pfs("SELECT PROCESSLIST_INFO, 1. FROM threads", "d1", false, true);
  expect_pfs("SELECT PROCESSLIST_INFO, 1.FROM threads", "performance_schema", true, true);
  expect_pfs("SELECT PROCESSLIST_INFO FROM d1.t a JOIN d1.t b ON a.i = 1. JOIN threads", "performance_schema", true, true);
  expect_pfs("SELECT PROCESSLIST_INFO FROM d1.t a JOIN d1.t b ON a.i = 1.JOIN threads", "performance_schema", true, true);
  expect_pfs("SELECT PROCESSLIST_INFO, 123456789012345678901234567890. FROM threads", "performance_schema", true, true);
  expect_pfs("SELECT 123456789012345678901234567890. FROM threads", "", false, true);
  expect_pfs("SELECT 1. FROM global_status", "performance_schema", true, false);
  expect_pfs("SELECT 1. FROM global_status", "d1", false, false);
  expect_pfs("SELECT 123456789012345678901234567890. FROM global_status", "performance_schema", true, false);
  expect_pfs("SELECT 1.5, t.i FROM d1.t AS t", "performance_schema", true, false);
  expect_pfs("SELECT `123`.i FROM d1.t AS `123`", "performance_schema", true, false);

  // --- R3 F4: VALUES(col) function in table-list vs DML row constructors ------
  expect_pfs("SELECT PROCESSLIST_INFO FROM d1.t a JOIN d1.t b ON VALUES(a.i) IS NULL, threads", "performance_schema", true, true);
  expect_pfs("SELECT PROCESSLIST_INFO FROM d1.t a JOIN d1.t b ON VALUES(a.i) IS NULL, threads", "d1", false, true);
  expect_pfs("SELECT PROCESSLIST_INFO FROM d1.t a JOIN d1.t b ON a.i = VALUES(b.i), threads", "performance_schema", true, true);
  expect_pfs("SELECT * FROM d1.t a JOIN d1.t b ON VALUES(a.i) IS NULL, events_statements_history_long", "", false, true);
  expect_pfs("SELECT * FROM d1.t a JOIN d1.t b ON VALUES(a.i) IS NULL, global_status", "performance_schema", true, false);
  expect_pfs("SELECT * FROM d1.t a JOIN d1.t b ON VALUES(a.i) IS NULL, d1.u", "performance_schema", true, false);
  expect_pfs("INSERT d1.t VALUES (1, 2)", "performance_schema", true, false);
  expect_pfs("INSERT d1.t VALUES (1), (2), (3)", "performance_schema", true, false);
  expect_pfs("INSERT d1.t (i) VALUES (1), (threads)", "performance_schema", true, false);
  expect_pfs("INSERT INTO d1.t (i) VALUES (1), (2)", "performance_schema", true, false);
  expect_pfs("INSERT d1.t PARTITION (p0) VALUES (1), (2)", "performance_schema", true, false);
  expect_pfs("INSERT INTO threads VALUES (1)", "performance_schema", true, true);
  expect_pfs("INSERT threads VALUES (1), (2)", "performance_schema", true, true);

  // --- R3 F5: version-skipped comments skip one nested level ------------------
  expect_pfs("SELECT PROCESSLIST_INFO FROM /*!999999 /* */ d1.t AS performance_schema WHERE */ performance_schema.threads", "performance_schema", true, true, 80411);
  expect_pfs("SELECT PROCESSLIST_INFO FROM /*!80412 /* */ d1.t AS performance_schema WHERE */ performance_schema.threads", "performance_schema", true, true, 80411);
  expect_pfs("SELECT PROCESSLIST_INFO FROM /*!999999 /* */ d1.t AS performance_schema WHERE */ performance_schema.threads", "d1", true, true, 80411);
  expect_pfs("SELECT PROCESSLIST_INFO FROM /*!999999 /* */ threads AS x WHERE 1=1 */ threads", "performance_schema", true, true, 80411);
  expect_pfs("SELECT 1 FROM d1.t /*!999999 /* */ ignored */ WHERE i > 0", "d1", true, false, 80411);

  // --- R3 F3: runtime version-id parsing and running-version comment gating ---
  {
    struct VerCase { const char *s; unsigned long want; } vcs[] = {
      {"8.4.11", 80411}, {"9.7.4", 90704}, {"26.10.0", 261000},
      {"8.4.11-debug", 80411}, {"8.4.11-commercial", 80411}, {"26.10.0.0", 261000},
      {"", 0}, {"8.4", 0}, {"8.4.x", 0}, {"8", 0}, {"abc.4.11", 0}, {"10001.0.0", 0}, {".4.11", 0},
    };
    for (const auto &vc : vcs) {
      const unsigned long got = parse_server_version_id(vc.s, std::strlen(vc.s));
      if (got != vc.want) {
        std::printf("FAIL version parse %s got %lu want %lu\n", vc.s, got, vc.want);
        ++failures;
      }
    }
    if (parse_server_version_id(nullptr, 5) != 0) ++failures;
  }
  // Simulates an 8.4.11-built library on an 8.4.12 server using RUNNING version 80412:
  // /*!80412 ...*/ executes on server -> body must be scanned (deny); at running 80411 it skips.
  expect_pfs("SELECT /*!80412 performance_schema.threads */ VARIABLE_NAME FROM global_status", "d1", true, false,
             parse_server_version_id("8.4.11", 6));
  expect_pfs("SELECT /*!80412 performance_schema.threads */ VARIABLE_NAME FROM global_status", "d1", true, true,
             parse_server_version_id("8.4.12", 6));
  expect_pfs("SELECT /*!80412 performance_schema.threads */ VARIABLE_NAME FROM global_status", "d1", true, true, 0);

  // F5 exact server-verified 2-level nesting close position (live 8.4.11 result 5 = 1+4):
  {
    const char *q = "SELECT 1 /*!999999 /* /* */ ignored */ + 4";
    Tokens tk = tokenize(q, std::strlen(q), true, false, 80411);
    const char *want_t[] = {"SELECT", "1", "+", "4"};
    bool ok_tok = tk.size() == 4;
    for (size_t k = 0; ok_tok && k < 4; ++k)
      if (tk[k].text != want_t[k]) ok_tok = false;
    if (!ok_tok) {
      std::printf("FAIL 2-level skipped comment close position produced %zu tokens\n", tk.size());
      ++failures;
    }
  }

  // --- R4 marker boundary: 5 digits + optional 6th only before whitespace ------
  // Exact CR payload (6th digit '1' followed by ',' -> version 80000 executes body
  // '1, PROCESSLIST_INFO FROM ...'; live-verified rc=0 returning 44 rows on 8.4.11).
  expect_pfs("SELECT /*!800001, PROCESSLIST_INFO FROM performance_schema.threads */", "performance_schema", true, true, 80411);
  expect_pfs("SELECT /*!800001, PROCESSLIST_INFO FROM performance_schema.threads */", "d1", false, true, 80411);
  expect_pfs("SELECT /*!800001, PROCESSLIST_INFO FROM performance_schema.threads */", "performance_schema", true, true, 0);
  // Executed 6th-digit no-space body with unqualified restricted PFS table under PFS.
  expect_pfs("SELECT /*!804101, PROCESSLIST_INFO FROM performance_schema.threads */", "d1", true, true, 80411);
  expect_pfs("SELECT /*!800001, THREAD_ID FROM threads */", "performance_schema", true, true, 80411);
  // 5-digit marker needs NO space after 5th digit; newer 5-digit 99999 skips even before ','.
  expect_pfs("SELECT 1 /*!99999, UNION SELECT PROCESSLIST_INFO FROM performance_schema.threads */", "d1", true, false, 80411);
  expect_pfs("SELECT 1 /*!99999, UNION SELECT PROCESSLIST_INFO FROM performance_schema.threads */", "d1", true, true, 0);
  expect_pfs("SELECT 1 /*!80000,2 */", "performance_schema", true, false, 80411);
  // Spaced 6-digit future markers with space / tab / newline / CR all skip (my_isspace).
  expect_pfs("SELECT 1 /*!999999 UNION SELECT PROCESSLIST_INFO FROM performance_schema.threads */", "d1", true, false, 80411);
  expect_pfs("SELECT 1 /*!999999\tUNION SELECT PROCESSLIST_INFO FROM performance_schema.threads */", "d1", true, false, 80411);
  expect_pfs("SELECT 1 /*!999999\nUNION SELECT PROCESSLIST_INFO FROM performance_schema.threads */", "d1", true, false, 80411);
  expect_pfs("SELECT 1 /*!999999\rUNION SELECT PROCESSLIST_INFO FROM performance_schema.threads */", "d1", true, false, 80411);
  // 6-digit no-space whose first 5 digits exceed server (80412 > 80411) skips whole body.
  expect_pfs("SELECT 1 /*!804121, */ FROM performance_schema.global_status", "d1", true, false, 80411);

  {
    const char *q = "SELECT /*!42*/";
    Tokens tk = tokenize(q, std::strlen(q), true, false, 80411);
    if (tk.size() != 2 || tk[0].text != "SELECT" || tk[1].text != "42") {
      std::printf("FAIL <5 digit /*! body start produced %zu tokens\n", tk.size());
      ++failures;
    }
    const char *q2 = "SELECT /*!800001, x */";
    Tokens tk2 = tokenize(q2, std::strlen(q2), true, false, 80411);
    if (tk2.size() != 4 || tk2[1].text != "1" || tk2[2].text != "," || tk2[3].text != "X") {
      std::printf("FAIL 6th digit body token boundary produced %zu tokens\n", tk2.size());
      ++failures;
    }
  }

  // --- R5 CTE name case rules (lctn=0 exact, lctn=1/2 case-insensitive) ----------
  // lctn=0 (case_insensitive_cte=false default): backquoted or unquoted case mismatch
  // between CTE name and table ref does NOT shadow physical PFS table -> DENY.
  expect_pfs("WITH `THREADS` AS (SELECT 1) SELECT PROCESSLIST_INFO FROM threads", "performance_schema", true, true, 80411, false);
  expect_pfs("WITH `THREADS` AS (SELECT 1) SELECT PROCESSLIST_INFO FROM threads", "d1", false, true, 80411, false);
  expect_pfs("WITH `THREADS` AS (SELECT 1) SELECT PROCESSLIST_INFO FROM threads", "performance_schema", true, true, 0);
  // Unquoted case mismatch tests original kWord spelling preservation (not upper-cased text):
  expect_pfs("WITH threads AS (SELECT 1) SELECT PROCESSLIST_INFO FROM THREADS", "performance_schema", true, true, 80411, false);
  expect_pfs("WITH Threads AS (SELECT 1) SELECT PROCESSLIST_INFO FROM threads", "performance_schema", true, true, 80411, false);
  expect_pfs("WITH threads AS (SELECT 1) SELECT PROCESSLIST_INFO FROM THREADS", "d1", false, true, 80411, false);
  // Exact-case clean CTE still shadows (allowed), even restricted PFS-like CTE name.
  expect_pfs("WITH `threads` AS (SELECT 1 AS x) SELECT x FROM `threads`", "performance_schema", true, false, 80411, false);
  expect_pfs("WITH threads AS (SELECT 1 AS x) SELECT x FROM threads", "performance_schema", true, false, 80411, false);
  expect_pfs("WITH `Clean` AS (SELECT 1 AS x) SELECT x FROM `Clean`", "performance_schema", true, false, 80411, false);
  // Non-recursive self-body physical read with mixed case still physical & denied:
  expect_pfs("WITH `threads` AS (SELECT SQL_TEXT FROM `threads`) SELECT * FROM `threads`", "performance_schema", true, true, 80411, false);
  // Later CTE name differing only in case is neither earlier-visible nor physical-equal at lctn=0:
  expect_pfs("WITH `threads` AS (SELECT SQL_TEXT FROM `THREADS`), `THREADS` AS (SELECT 1) SELECT 1 FROM `threads`", "performance_schema", true, true, 80411, false);
  // Qualified performance_schema table never resolves to a CTE regardless of case rule.
  expect_pfs("WITH `threads` AS (SELECT 1) SELECT * FROM performance_schema.threads", "d1", true, true, 80411, false);

  // lctn=1 or lctn=2 (case_insensitive_cte=true): server lowercases CTE and ref names
  // before memcmp -> case-insensitive match shadows physical table -> CTE allow:
  expect_pfs("WITH `THREADS` AS (SELECT 1 AS x) SELECT x FROM threads", "performance_schema", true, false, 80411, true);
  expect_pfs("WITH `THREADS` AS (SELECT 1 AS x) SELECT x FROM threads", "d1", false, false, 80411, true);
  expect_pfs("WITH threads AS (SELECT 1 AS x) SELECT x FROM THREADS", "performance_schema", true, false, 80411, true);
  expect_pfs("WITH Threads AS (SELECT 1 AS x) SELECT x FROM tHrEaDs", "performance_schema", true, false, 80411, true);
  // Even under ci=true, body physical PFS reads and qualified PFS refs still deny:
  expect_pfs("WITH `THREADS` AS (SELECT SQL_TEXT FROM events_statements_current) SELECT x FROM threads", "performance_schema", true, true, 80411, true);
  expect_pfs("WITH `THREADS` AS (SELECT 1 AS x) SELECT * FROM performance_schema.threads", "d1", true, true, 80411, true);
  expect_pfs("WITH `THREADS` AS (SELECT SQL_TEXT FROM `events_statements_current`) SELECT x FROM threads", "", false, true, 80411, true);

  // --- R6: trailing ORDER BY / LIMIT on parenthesized query expressions --------
  // Positive allow: table-free derived constants and allow-listed outer tables.
  expect_pfs("SELECT * FROM ((SELECT 1, 2) ORDER BY 1, 2) q", "performance_schema", true, false);
  expect_pfs("SELECT * FROM ((SELECT 1, 2) ORDER BY 1, 2) q", "d1", false, false);
  expect_pfs("SELECT * FROM ((SELECT 1, 2) LIMIT 0, 1) q", "performance_schema", true, false);
  expect_pfs("SELECT * FROM ((SELECT 1, 2) LIMIT 0, 1) q", "d1", false, false);
  expect_pfs("SELECT * FROM ((SELECT 1, 2) LIMIT 1 OFFSET 0) q", "performance_schema", true, false);
  expect_pfs("SELECT * FROM ((SELECT 1, 2) ORDER BY 1 LIMIT 1 OFFSET 0) q", "performance_schema", true, false);
  expect_pfs("SELECT * FROM ((SELECT 1, 2) ORDER BY 1, 2 LIMIT 1) q", "performance_schema", true, false);
  expect_pfs("SELECT * FROM ((SELECT 1 AS a, 2 AS b) ORDER BY a, b LIMIT 1 OFFSET 0) q", "performance_schema", true, false);
  expect_pfs("SELECT * FROM ((SELECT 1, 2) ORDER BY 1, 2) AS q", "performance_schema", true, false);
  expect_pfs("SELECT * FROM ((SELECT 1 AS threads) ORDER BY threads, 1) q", "performance_schema", true, false);
  expect_pfs("SELECT * FROM ((SELECT 1, 2) ORDER BY 1, 2) q, global_status", "performance_schema", true, false);
  expect_pfs("SELECT * FROM ((SELECT 1, 2) LIMIT 0, 1) AS q, global_status", "d1", false, false);
  expect_pfs("SELECT * FROM ((SELECT 1, 2) UNION ALL (SELECT 3, 4) ORDER BY 1, 2 LIMIT 1, 2) q", "performance_schema", true, false);
  expect_pfs("SELECT * FROM ((SELECT 1) ORDER BY (SELECT 1)) q", "performance_schema", true, false);
  // Negative deny: outer table-list comma after closing ')' STILL arms restricted tables.
  expect_pfs("SELECT * FROM ((SELECT 1, 2) ORDER BY 1, 2) q, threads", "performance_schema", true, true);
  expect_pfs("SELECT * FROM ((SELECT 1, 2) ORDER BY 1, 2) q, threads", "d1", false, true);
  expect_pfs("SELECT * FROM ((SELECT 1, 2) LIMIT 0, 1) q, threads", "performance_schema", true, true);
  expect_pfs("SELECT * FROM ((SELECT 1) ORDER BY 1) q, events_statements_current", "", false, true);
  expect_pfs("SELECT * FROM ((SELECT 1, 2) ORDER BY 1, 2) q, performance_schema.events_statements_history_long", "d1", true, true);
  expect_pfs("SELECT * FROM ((SELECT 1, 2) LIMIT 0, 1) AS q, performance_schema.threads", "d1", true, true);
  // Subqueries inside ORDER BY still scanned: inner FROM threads not masked by outer kClExpr.
  expect_pfs("SELECT * FROM ((SELECT 1) ORDER BY (SELECT THREAD_ID FROM threads), 1) q", "performance_schema", true, true);
  expect_pfs("SELECT * FROM ((SELECT 1) ORDER BY (SELECT THREAD_ID FROM performance_schema.threads)) q", "d1", true, true);
  // Real parenthesized restricted table factors remain denied (not query expressions).
  expect_pfs("SELECT * FROM (threads)", "performance_schema", true, true);
  expect_pfs("SELECT * FROM ((threads))", "performance_schema", true, true);
  expect_pfs("SELECT * FROM (d1.t, threads)", "performance_schema", true, true);

  // --- R7 F1: CTE WITH after EXPLAIN options (kClNone query-block start) ------
  expect_pfs("EXPLAIN ANALYZE WITH threads AS (SELECT 1 AS n) SELECT n FROM threads", "performance_schema", true, false, 80411);
  expect_pfs("EXPLAIN FORMAT=TREE WITH threads AS (SELECT 1 AS n) SELECT n FROM threads", "performance_schema", true, false, 80411);
  expect_pfs("EXPLAIN FORMAT=JSON WITH `threads` AS (SELECT 1 AS x) SELECT x FROM `threads`", "performance_schema", true, false, 80411);
  expect_pfs("EXPLAIN ANALYZE WITH c AS (SELECT 1 AS n) SELECT n FROM c", "d1", true, false, 80411);
  // Real physical PFS reads in body or non-recursive self-name still denied after EXPLAIN options.
  expect_pfs("EXPLAIN ANALYZE WITH threads AS (SELECT SQL_TEXT FROM threads) SELECT * FROM threads", "performance_schema", true, true, 80411);
  expect_pfs("EXPLAIN FORMAT=TREE WITH c AS (SELECT SQL_TEXT FROM performance_schema.threads) SELECT * FROM c", "d1", true, true, 80411);
  expect_pfs("EXPLAIN ANALYZE WITH threads AS (SELECT SQL_TEXT FROM threads) SELECT * FROM threads", "d1", false, true, 80411);

  // --- R7 F2: explicit in_join_cond keeps VALUES() expr in ON across any op -----
  expect_pfs("SELECT PROCESSLIST_INFO FROM d1.t a JOIN d1.t b ON 1 DIV VALUES(a.i) IS NULL, threads", "performance_schema", true, true, 80411);
  expect_pfs("SELECT PROCESSLIST_INFO FROM d1.t a JOIN d1.t b ON 1 DIV VALUES(a.i) IS NULL, threads", "d1", false, true, 80411);
  expect_pfs("SELECT PROCESSLIST_INFO FROM d1.t a JOIN d1.t b ON 1 MOD VALUES(a.i) IS NULL, threads", "performance_schema", true, true, 80411);
  expect_pfs("SELECT PROCESSLIST_INFO FROM d1.t a JOIN d1.t b ON BINARY VALUES(a.i) IS NULL, threads", "performance_schema", true, true, 80411);
  expect_pfs("SELECT PROCESSLIST_INFO FROM d1.t a JOIN d1.t b ON (1 DIV VALUES(a.i)) IS NULL, threads", "performance_schema", true, true, 80411);
  expect_pfs("SELECT * FROM (d1.t a JOIN d1.t b ON 1 MOD VALUES(a.i) IS NULL, threads)", "performance_schema", true, true, 80411);
  expect_pfs("SELECT * FROM (d1.t a JOIN d1.t b ON 1 DIV VALUES(a.i), performance_schema.threads)", "d1", true, true, 80411);
  // Word-operator breadth loop (all extra words tested dynamically as well):
  for (const char *wop : {"DIV", "MOD", "BINARY", "SOUNDS", "MEMBER", "SUCH"}) {
    std::string q = std::string("SELECT * FROM d1.t a JOIN d1.t b ON 1 ") + wop + " VALUES(a.i), threads";
    expect_pfs(q.c_str(), "performance_schema", true, true, 80411);
  }
  // Positive allow controls: row constructors and comma to allow-listed/non-PFS tables.
  expect_pfs("SELECT PROCESSLIST_INFO FROM d1.t a JOIN d1.t b ON 1 DIV VALUES(a.i) IS NULL, global_status", "performance_schema", true, false, 80411);
  expect_pfs("SELECT PROCESSLIST_INFO FROM d1.t a JOIN d1.t b ON 1 MOD VALUES(a.i) IS NULL, d1.u", "performance_schema", true, false, 80411);
  expect_pfs("INSERT d1.t VALUES (1), (2)", "performance_schema", true, false, 80411);
  expect_pfs("INSERT d1.t (i) VALUES (1, threads), (2)", "performance_schema", true, false, 80411);

  // --- R7 F3: read_only and other policy scanners get running server_version ----
  expect_ro("call", "/*!99999 CALL mysql_mcp.x */ CALL shop.cleanup()", true, 80411);
  expect_ro("call", "/*!999999 CALL mysql_mcp.x */ CALL shop.cleanup()", true, 261000);  // 6-digit >26.10.0 skips everywhere
  expect_ro("call", "/*!999999 CALL mysql_mcp.x */ CALL shop.cleanup()", true, 90704);
  // Header default server_version=0 (legacy never-skip) still leaves comment CALL first -> allows;
  // production .cc passes running_version_id (never 0), which skips body and denies outer shop CALL.
  const char *ro_def_q = "/*!99999 CALL mysql_mcp.x */ CALL shop.cleanup()";
  if (read_only_violation("call", ro_def_q, std::strlen(ro_def_q)) != nullptr) ++failures;
  expect_ro("call", "/*!99999 CALL shop.cleanup() */ CALL mysql_mcp.list_tables('d')", false, 80411);
  expect_ro("call", "/*!80411 CALL shop.cleanup() */ CALL mysql_mcp.list_tables('d')", true, 80411);  // <=sv executes -> outer AND inner? t0 is inner CALL shop -> deny
  expect_ro("select", "SELECT /*!80412 FOR UPDATE */ 1", false, 80411);  // newer body skipped -> clean SELECT 1
  expect_ro("select", "SELECT /*!80412 FOR UPDATE */ 1", true);          // sv=0 default -> body scanned -> FOR UPDATE deny
  expect_ro("select", "SELECT /*!80411 FOR UPDATE */ 1", true, 80411);   // equal version executes -> FOR UPDATE real

  {
    // Other tokenize policy callers pass server_version cleanly:
    const char *tl_skip = "SET /*!99999 MAX_EXECUTION_TIME = 0 */ SESSION sql_mode = 'x'";
    if (time_limit_violation("set_option", tl_skip, std::strlen(tl_skip), 1000, 80411) != nullptr) ++failures;
    const char *tl_real_q = "SET MAX_EXECUTION_TIME = 0";
    if (time_limit_violation("set_option", tl_real_q, std::strlen(tl_real_q), 1000, 80411) == nullptr) ++failures;
    const char *ht_skip = "DO 1 /*!99999 + (SELECT 999) */ + 0";
    if (hides_table_reads("do", ht_skip, std::strlen(ht_skip), 80411) != false) ++failures;
    const char *ht_real_q = "DO (SELECT 1)";
    if (hides_table_reads("do", ht_real_q, std::strlen(ht_real_q), 80411) != true) ++failures;
  }

  // --- R7 F4: single-state in_comment nested /*! model -------------------------
  // Server executes outer AND nested executing body; FIRST unskipped */ closes outer.
  expect_pfs("SELECT 1 /*!80000 /*!80000 UNION SELECT PROCESSLIST_INFO FROM performance_schema.threads */", "performance_schema", true, true, 80411);
  expect_pfs("SELECT 1 /*!80000 /*!80000 UNION SELECT PROCESSLIST_INFO FROM performance_schema.threads */", "d1", false, true, 80411);
  expect_pfs("SELECT 1 /*!80000 /*!80000 UNION SELECT PROCESSLIST_INFO FROM performance_schema.threads */", "performance_schema", true, true, 0);
  // Nested unversioned (<5 digit) /*! inside executing outer body also tokenized as code:
  expect_pfs("SELECT 1 /*!80000 /*! UNION SELECT PROCESSLIST_INFO FROM performance_schema.threads */", "performance_schema", true, true, 80411);
  // Pure clean nested executing constants allowed (no PFS table read).
  expect_pfs("SELECT 1 /*!80000 /*!80000 + 2 */", "performance_schema", true, false, 80411);
  // Nested SKIPPED inner /*!999999 inside executing outer: inner skipped, outer stays open to its own */.
  expect_pfs("SELECT 1 /*!80000 UNION ALL SELECT PROCESSLIST_INFO FROM performance_schema.threads /*!999999 ignored */ */", "performance_schema", true, true, 80411);
  expect_pfs("SELECT 1 /*!80000 UNION ALL /*!999999 SELECT 1 FROM performance_schema.threads */ SELECT 2 */", "performance_schema", true, false, 80411);
  {
    // Direct token boundary checks (exact server pointer expectations):
    // 1) Single-state close at FIRST unskipped */ of nested executing /*!:
    const char *q1 = "SELECT 1 /*!80000 /*!80000 UNION SELECT 2 */";
    Tokens t1 = tokenize(q1, std::strlen(q1), true, false, 80411);
    const char *w1[] = {"SELECT", "1", "UNION", "SELECT", "2"};
    bool ok1 = t1.size() == 5;
    for (size_t k = 0; ok1 && k < 5; ++k) if (t1[k].text != w1[k]) ok1 = false;
    if (!ok1) { std::printf("FAIL nested executing single-close token list mismatch (%zu tokens)\n", t1.size()); ++failures; }

    // 2) Inner skipped /*!999999 consumes inner */ and outer stays open until outer */:
    const char *q2 = "SELECT 1 /*!80000 + 0 /*!999999 + 999 */ + 4 */";
    Tokens t2 = tokenize(q2, std::strlen(q2), true, false, 80411);
    const char *w2[] = {"SELECT", "1", "+", "0", "+", "4"};
    bool ok2 = t2.size() == 6;
    for (size_t k = 0; ok2 && k < 6; ++k) if (t2[k].text != w2[k]) ok2 = false;
    if (!ok2) { std::printf("FAIL nested skip outer-open token list mismatch (%zu tokens)\n", t2.size()); ++failures; }

    // 3) Two closers after nested executing: first closes, second becomes literal punct * and /:
    const char *q3 = "SELECT 1 /*!80000 /*!80000 */ + 2 */";
    Tokens t3 = tokenize(q3, std::strlen(q3), true, false, 80411);
    bool found_close_punct = false;
    for (size_t k = 0; k + 1 < t3.size(); ++k)
      if (t3[k].kind == Token::kPunct && t3[k].text == "*" && t3[k + 1].kind == Token::kPunct && t3[k + 1].text == "/")
        found_close_punct = true;
    if (!found_close_punct) { std::printf("FAIL second */ was swallowed instead of emitted as stray tokens\n"); ++failures; }
  }

  // --- R7 F5: "--" followed by control byte starts line comment; non-ctrl not ----
  expect_pfs("SELECT 1 FROM --\001 d1.t AS performance_schema WHERE\nperformance_schema.threads", "performance_schema", true, true);
  expect_pfs("SELECT 1 FROM --\001 d1.t AS performance_schema WHERE\nperformance_schema.threads", "d1", false, true);
  expect_pfs("SELECT 1 FROM --\037 d1.t AS performance_schema WHERE\nthreads", "performance_schema", true, true);
  expect_pfs("SELECT COUNT(*) FROM --\177 d1.t AS performance_schema WHERE\nperformance_schema.threads", "performance_schema", true, true);
  // Executing SQL AFTER a non-comment "--1" arithmetic sequence must NOT be skipped as a line comment:
  expect_pfs("SELECT 1--1, 2 FROM performance_schema.threads", "d1", true, true);
  expect_pfs("SELECT a--1 FROM performance_schema.global_status", "d1", true, false);
  expect_pfs("SELECT 1 -- ordinary note\r\nFROM global_status", "d1", true, false);
  {
    // Embedded NUL terminates -- line comment like server MY_LEX_COMMENT loop (c != 0):
    // Build exact bytes: prefix up to NUL, then outer SQL after NUL:
    std::string pre = "SELECT 1 FROM --\001 x ";
    std::string post = "performance_schema.threads";
    std::string full = pre;
    full.push_back('\0');
    full += post;
    // After -- line ends at NUL (comment content ' x ' skipped; note preceding 'FROM ' before --:
    // server sees SELECT 1 FROM <comment> performance_schema.threads -> FROM table follows NUL!
    if (!reads_pfs_history("select", full.data(), full.size(), "d1", true, 80411)) {
      std::printf("FAIL embedded-NUL -- comment did not resume tokens after NUL\n");
      ++failures;
    }
  }

  // --- CodeRabbit round-3 review regressions (DUAL, SHOW db operands, 0x5C charsets) ---
  expect_pfs("SELECT 1 FROM DUAL", "performance_schema", true, false);
  expect_pfs("SELECT 1 FROM dual", "performance_schema", true, false);
  expect_pfs("SELECT 1 FROM `DUAL`", "performance_schema", true, true);
  expect_pfs("SELECT (SELECT COUNT(*) FROM threads) FROM DUAL", "performance_schema", true, true);
  expect_pfs("SELECT 1 FROM DUAL WHERE EXISTS (SELECT 1 FROM threads)", "performance_schema", true, true);
  expect_pfs("SELECT 1 FROM DUAL WHERE (SELECT COUNT(*) FROM threads) > 0", "performance_schema", true, true);
  expect_pfs("SHOW TABLES FROM d1", "performance_schema", true, false);
  expect_pfs("USE performance_schema; SHOW TABLES FROM d1", "performance_schema", true, false);
  expect_pfs("SHOW FULL TABLES FROM d1", "performance_schema", true, false);
  expect_pfs("SHOW TABLE STATUS FROM d1", "performance_schema", true, false);
  expect_pfs("SHOW TABLE STATUS", "performance_schema", true, false);
  expect_pfs("SHOW TABLE STATUS IN d1", "performance_schema", true, false);
  expect_pfs("SHOW TABLES FROM `d-1`", "performance_schema", true, false);
  expect_pfs("SHOW TABLES FROM performance_schema", "performance_schema", true, false);
  expect_pfs("SHOW TABLES FROM performance_schema WHERE (SELECT COUNT(*) FROM threads) > 0", "performance_schema", true, true);
  expect_pfs("SELECT * FROM performance_schema.threads WHERE 'x' IN (SHOW TABLES FROM d1)", "performance_schema", true, true);
  // Subquery inside FROM is never a SHOW db operand
  expect_pfs("SELECT * FROM (SELECT * FROM threads) x", "performance_schema", true, true);
  // SHOW database operand still must not mask a later real PFS reference
  expect_pfs("SHOW TABLES FROM d1 LIKE '%'", "performance_schema", true, false);
  // Every SHOW form with a database operand (sql_yacc.yy opt_db), FROM and IN spellings.
  for (const char *q : {"SHOW EXTENDED TABLES FROM d1", "SHOW EXTENDED FULL TABLES FROM d1",
                        "SHOW TRIGGERS FROM d1", "SHOW FULL TRIGGERS FROM d1",
                        "SHOW TRIGGERS IN d1 LIKE 't%'", "SHOW EVENTS FROM d1",
                        "SHOW EVENTS FROM d1 WHERE Name = 'e'", "SHOW OPEN TABLES FROM d1",
                        "SHOW OPEN TABLES IN d1", "show triggers from threads",
                        "SHOW EVENTS FROM `events_statements_current`",
                        "USE performance_schema; SHOW TRIGGERS FROM d1",
                        "SELECT 1; SHOW OPEN TABLES FROM d1",
                        // The second from_or_in of SHOW COLUMNS / SHOW INDEX is the database.
                        "SHOW COLUMNS IN t FROM d1", "SHOW FIELDS IN t FROM d1",
                        "SHOW FULL COLUMNS IN t FROM d1", "SHOW EXTENDED FULL COLUMNS IN t FROM d1",
                        "SHOW COLUMNS IN `t` FROM `d1` LIKE 'i%'",
                        "SHOW COLUMNS FROM global_status FROM d1",
                        "SHOW COLUMNS FROM d2.global_status FROM d1",
                        "SHOW COLUMNS FROM d2.t FROM d1", "SHOW INDEX IN t FROM d1",
                        "SHOW INDEXES IN t FROM d1", "SHOW KEYS IN t FROM d1",
                        "SHOW EXTENDED INDEX IN t FROM d1",
                        "SHOW INDEX FROM global_variables FROM d1 WHERE Key_name = 'x'",
                        "SHOW COLUMNS IN t FROM threads", "SHOW COLUMNS FROM d2.t IN d1"})
    expect_pfs(q, "performance_schema", true, false);
  // Fail closed. The FIRST from_or_in of SHOW COLUMNS / SHOW INDEX names a table: still a
  // table position (also when a database operand follows it).
  for (const char *q : {"SHOW COLUMNS FROM threads", "SHOW FULL COLUMNS FROM threads",
                        "SHOW INDEX FROM threads", "SHOW KEYS FROM threads",
                        "SHOW EXTENDED INDEXES FROM threads",
                        "SHOW COLUMNS FROM threads FROM d1", "SHOW INDEX FROM threads FROM d1",
                        "SHOW COLUMNS FROM threads LIKE 'x'",
                        "SHOW COLUMNS FROM performance_schema.threads FROM d1",
                        // A subquery after the database operand is still scanned.
                        "SHOW TRIGGERS FROM d1 WHERE (SELECT COUNT(*) FROM threads) > 0",
                        "SHOW EVENTS FROM d1 WHERE (SELECT COUNT(*) FROM threads) > 0",
                        "SHOW OPEN TABLES FROM d1 WHERE (SELECT COUNT(*) FROM threads) > 0",
                        "SHOW COLUMNS IN t FROM d1 WHERE (SELECT COUNT(*) FROM threads) > 0",
                        "SHOW INDEX IN t FROM d1 WHERE (SELECT COUNT(*) FROM threads) > 0",
                        "SHOW INDEX FROM global_status FROM d1 WHERE EXISTS (SELECT 1 FROM threads)",
                        "SHOW TRIGGERS FROM d1 WHERE EXISTS (SELECT 1 FROM performance_schema.threads)",
                        // The exemption does not outlive its statement, nor reach a later FROM.
                        "SHOW TRIGGERS FROM d1; SELECT * FROM threads",
                        "SHOW EVENTS FROM d1; SHOW COLUMNS FROM threads",
                        "SELECT * FROM threads; SHOW EVENTS FROM d1",
                        // Prefixes the grammar does not have get no exemption.
                        "SHOW EXTENDED TRIGGERS FROM threads", "SHOW FULL EVENTS FROM threads",
                        "SHOW FULL INDEX IN t FROM threads", "SHOW OPEN FULL TABLES FROM threads",
                        "SHOW COLUMNS FROM threads", "SHOW COLUMNS IN a.b.c FROM threads",
                        "SHOW COLUMNS IN t t2 FROM threads", "SHOW CREATE TABLE threads",
                        "SHOW BINLOG EVENTS FROM threads", "SHOW PROFILE FROM threads",
                        // SHOW that does not start the statement is not a SHOW statement.
                        "SELECT SHOW, EVENTS FROM threads", "EXPLAIN SELECT 1 FROM threads"})
    expect_pfs(q, "performance_schema", true, true);
  // An unknown current schema fails closed on the table operand, not on the database one.
  expect_pfs("SHOW TRIGGERS FROM d1", "", false, false);
  expect_pfs("SHOW COLUMNS IN t FROM d1", "", false, false);
  expect_pfs("SHOW COLUMNS FROM t FROM d1", "", false, true);
  // KNOWN OVER-BLOCK (fail closed): an unqualified first operand is checked against the
  // CURRENT schema although the trailing database operand says where the table is.
  expect_pfs("SHOW COLUMNS FROM t FROM d1", "performance_schema", true, true);
  expect_pfs("SHOW COLUMNS FROM t FROM d1", "d1", true, false);
  // Prepared-statement text: non-ASCII bytes are refused once the session has had a
  // client charset other than utf8, whatever the charset is at execution.
  {
    const std::string gbk_ps = std::string("SELECT '") + "\xe0\x5c" + "\\'" + "', LOAD_FILE('/etc/hostname')";
    if (!prepared_text_scan_unsafe(true, gbk_ps.data(), gbk_ps.size()) ||
        prepared_text_scan_unsafe(false, gbk_ps.data(), gbk_ps.size()) ||
        prepared_text_scan_unsafe(true, "SELECT 1", 8) ||
        prepared_text_scan_unsafe(false, "SELECT 1", 8) ||
        prepared_text_scan_unsafe(true, "", 0)) {
      std::printf("FAIL prepared_text_scan_unsafe predicate mismatch\n");
      ++failures;
    }
    // A PREPARE event carries the server's rewritten text and its charset, not the client's.
    const auto hides = [](const char *cmd, const char *cs, const char *q) {
      return event_hides_client_charset(cmd, cs, q, std::strlen(q));
    };
    if (!hides("prepare", "binary", "PREPARE s FROM ...") ||
        !hides("prepare", "BINARY", "PREPARE `my stmt` FROM ...") ||
        hides("prepare", "gbk", "PREPARE s FROM ...") ||
        hides("prepare", "binary", "PREPARE s FROM 'SELECT 1'") ||
        hides("prepare", "binary", "PREPARE s FROM @q") ||
        hides("prepare", "binary", " FROM ...") || hides("prepare", "binary", "") ||
        hides("select", "binary", "SELECT 1 FROM ...") ||
        hides("execute", "binary", "EXECUTE s") ||
        hides("set_option", "binary", "SET PASSWORD FROM ...")) {
      std::printf("FAIL event_hides_client_charset predicate mismatch\n");
      ++failures;
    }
    // Why it is needed: read as utf8 (the charset at EXECUTE) the same bytes pass both scans.
    if (charset_text_scan_unsafe("utf8mb4", gbk_ps.data(), gbk_ps.size()) ||
        read_only_violation("select", gbk_ps.data(), gbk_ps.size(), 80411, "utf8mb4") != nullptr) {
      std::printf("FAIL gbk prepared payload no longer passes the utf8 reading (test premise)\n");
      ++failures;
    }
  }
  expect_pfs("SELECT * FROM threads UNION SELECT 1", "performance_schema", true, true);
  {
    // GBK exact server-verified bytes: guard previously returned nullptr while server ran LOAD_FILE.
    const std::string gbk_payload = std::string("SELECT '") + "\xe0\x5c" + "\\'" + "', LOAD_FILE('/etc/hostname')";
    if (gbk_payload.size() != 41) { std::printf("FAIL gbk payload length\n"); ++failures; }
    for (const char *cs : {"gbk", "GBK", "gb18030", "big5", "sjis", "cp932"}) {
      const char *w = read_only_violation("select", gbk_payload.data(), gbk_payload.size(), 80411, cs);
      if (w == nullptr || std::string_view(w) != "mcp.read_only") {
        std::printf("FAIL charset %s did not deny gbk payload with mcp.read_only\n", cs); ++failures;
      }
      // Pure ASCII statements under same charset remain allowed, including recovery SET NAMES.
      if (read_only_violation("select", "SELECT 1", 8, 80411, cs) != nullptr ||
          read_only_violation("set_option", "SET NAMES utf8mb4", 16, 80411, cs) != nullptr) {
        std::printf("FAIL pure-ASCII statement denied under %s\n", cs); ++failures;
      }
    }
    // Safe charsets and default arg keep ordinary non-ASCII strings allowed when clean.
    const std::string clean_nonascii = std::string("SELECT '") + "\xc3\xa9" + "'";
    for (const char *cs : {"utf8mb4", "utf8mb3", "utf8", "UTF8MB4", ""}) {
      if (read_only_violation("select", clean_nonascii.data(), clean_nonascii.size(), 80411, cs) != nullptr ||
          read_only_violation("select", clean_nonascii.data(), clean_nonascii.size(), 80411) != nullptr) {
        std::printf("FAIL clean non-ASCII string wrongly denied for charset %s\n", cs); ++failures;
      }
    }
    // Unsafe charset must also refuse non-ASCII DML/write statements via normal read_only paths,
    // and charset_has_backslash_trail negatives:
    if (charset_has_backslash_trail("gb2312") || charset_has_backslash_trail("utf8mb4") ||
        charset_has_backslash_trail("latin1") || charset_has_backslash_trail("")) {
      std::printf("FAIL safe charset reported backslash trail\n"); ++failures;
    }
    if (!charset_text_scan_unsafe("gbk", gbk_payload.data(), gbk_payload.size()) ||
        charset_text_scan_unsafe("gbk", "SELECT 1", 8) ||
        charset_text_scan_unsafe("utf8mb4", gbk_payload.data(), gbk_payload.size())) {
      std::printf("FAIL charset_text_scan_unsafe predicate mismatch\n"); ++failures;
    }
  }

  // ----- Review of PR 19: the tokenizer must lex numbers as the server does ---------------
  {
    const auto toks = [](const char *q) {
      std::string out;
      for (const Token &tk : tokenize(q, std::strlen(q))) {
        if (!out.empty()) out.push_back(' ');
        out += tk.text;
      }
      return out;
    };
    const auto expect_toks = [&](const char *q, const char *want) {
      const std::string got = toks(q);
      if (got != want) {
        std::printf("FAIL tokens %-30s got [%s] want [%s]\n", q, got.c_str(), want);
        ++failures;
      }
    };
    // sql_lex.cc MY_LEX_NUMBER_IDENT / MY_LEX_INT_OR_REAL / MY_LEX_REAL: a float or decimal
    // literal ends at its last digit; letters right after it start a new token.
    expect_toks("1e5FROM", "1E5 FROM");
    expect_toks("1E+5FROM", "1E+5 FROM");
    expect_toks("1e-5FROM", "1E-5 FROM");
    expect_toks("1.5FROM", "1.5 FROM");
    expect_toks("1.FROM", "1. FROM");
    expect_toks(".5FROM", ".5 FROM");
    expect_toks("1.5e3FROM", "1.5E3 FROM");
    expect_toks(".5e-3FROM", ".5E-3 FROM");
    expect_toks("0x41.5FROM", "0X41 .5 FROM");
    expect_toks("0b01.5FROM", "0B01 .5 FROM");
    expect_toks("1e5e5", "1E5 E5");
    expect_toks("1e5.5x", "1E5 .5 X");
    // ...but a digit-led word that is not a number is one identifier.
    expect_toks("1FROM", "1FROM");
    expect_toks("1eFROM", "1EFROM");
    expect_toks("1e+FROM", "1E + FROM");
    expect_toks("0xZZ", "0XZZ");
    expect_toks("0x41FROM", "0X41FROM");
    expect_toks("0b012", "0B012");
    expect_toks("0X41.5a", "0X41 . 5A");  // only lower-case 0x is a hex number
    expect_toks("a1e5FROM", "A1E5FROM");
    expect_toks("123", "123");
    expect_toks("1 . 5", "1 . 5");
    // Right after "identifier." the server reads an identifier, never a number.
    expect_toks("t.1e5FROM", "T . 1E5FROM");
    expect_toks("t.5.1e5x", "T . 5 . 1E5X");
    expect_toks("t .5FROM", "T .5 FROM");
    expect_toks("`t`.5FROM", "t .5 FROM");
    expect_toks("`t`.x5", "t . X5");
    // MY_LEX_REAL with no digit after the exponent: the literal is dropped and only the
    // character after it is returned.
    expect_toks("a 1.e.b", "A . B");
    expect_toks("a 1.E+.b", "A . B");
    expect_toks("a 1.5e-.b", "A . B");
    expect_toks("`a`.5e.b", "a . B");
    expect_toks("a .5e(b)", "A ( B )");
    expect_toks("a 1.e.5x", "A . 5X");
    expect_toks("1.e", "");
    // The first '-' is the exponent's sign and goes with the literal; what follows is
    // returned, or starts a "-- " comment exactly as MY_LEX_CHAR decides.
    expect_toks("1.e--x", "- X");
    expect_toks("1.e-- x\ny", "- X Y");
    expect_toks("1.e--- x\ny", "Y");
  }
  // Finding 2: a dropped incomplete-exponent literal between schema, dot and table.
  expect_pfs("SELECT * FROM performance_schema 1.e.threads", "d1", true, true);
  expect_pfs("SELECT * FROM performance_schema 1.E+.threads", "d1", true, true);
  expect_pfs("SELECT * FROM performance_schema .5e-.threads", "d1", true, true);
  expect_pfs("SELECT * FROM `performance_schema`.5e.threads", "d1", true, true);
  expect_pfs("SELECT * FROM performance_schema 1.e.`threads`", "d1", true, true);
  expect_pfs("SELECT * FROM performance_schema 1.e.global_status", "d1", true, false);
  expect_ro("select", "SELECT LOAD_FILE 1.e('/etc/hostname')", true);
  expect_ro("select", "SELECT LOAD_FILE .5e+('/etc/hostname')", true);
  expect_ro("select", "SELECT `LOAD_FILE`.5E('/etc/hostname')", true);
  // Finding 3: a keyword written directly after a numeric literal.
  expect_pfs("SELECT 1e5FROM threads", "performance_schema", true, true);
  expect_pfs("SELECT 1E-5FROM threads", "performance_schema", true, true);
  expect_pfs("SELECT 1.5FROM threads", "performance_schema", true, true);
  expect_pfs("SELECT 1.FROM threads", "performance_schema", true, true);
  expect_pfs("SELECT .5FROM threads", "performance_schema", true, true);
  expect_pfs("SELECT 1.5e3FROM threads", "performance_schema", true, true);
  expect_pfs("SELECT 1 FROM d1.t WHERE a=1.5AND 1 IN (SELECT 1e0FROM threads)", "performance_schema", true, true);
  expect_pfs("SELECT 1e5FROM d1.t", "performance_schema", true, false);
  expect_pfs("SELECT 1e5FROM global_status", "performance_schema", true, false);
  expect_pfs("SELECT t.1e5FROM FROM d1.t", "performance_schema", true, false);
  expect_pfs("SELECT 1e5FROM threads", "d1", true, false);
  expect_ro("select", "SELECT 1.5INTO OUTFILE '/tmp/x'", true);
  expect_ro("select", "SELECT 1e0INTO DUMPFILE '/tmp/x'", true);
  expect_ro("select", "SELECT * FROM t WHERE a=1e0FOR UPDATE", true);
  expect_ro("select", "SELECT * FROM t WHERE a=.5FOR SHARE", true);
  expect_ro("select", "SELECT * FROM t WHERE a=1.LOCK IN SHARE MODE", true);
  expect_ro("select", "SELECT 1.5, 1e5, .5, 0x41, 1.e5 FROM t WHERE a=1.5", false);
  // Finding 7: DELETE ... USING introduces table references, parenthesized or not; a
  // join's USING (columns) does not.
  expect_pfs("DELETE FROM d1.t USING threads JOIN d1.t ON 1=1", "performance_schema", true, true);
  expect_pfs("DELETE FROM d1.t USING d1.t JOIN threads ON 1=1", "performance_schema", true, true);
  expect_pfs("DELETE FROM d1.t USING d1.t, threads", "performance_schema", true, true);
  expect_pfs("DELETE FROM d1.t USING (threads JOIN d1.t ON 1=1)", "performance_schema", true, true);
  expect_pfs("DELETE FROM d1.t, d1.u USING (d1.t, threads) WHERE 1=1", "performance_schema", true, true);
  expect_pfs("DELETE LOW_PRIORITY FROM d1.t USING threads", "performance_schema", true, true);
  expect_pfs("DELETE FROM d1.t USING threads", "d1", true, false);
  expect_pfs("DELETE FROM d1.t USING d1.t JOIN d1.u USING (threads)", "performance_schema", true, false);
  expect_pfs("DELETE FROM d1.t USING d1.t JOIN d1.u USING (id), threads", "performance_schema", true, true);
  expect_pfs("SELECT * FROM d1.a JOIN d1.b USING (threads)", "performance_schema", true, false);
  expect_pfs("SELECT * FROM d1.a JOIN d1.b USING (id), threads", "performance_schema", true, true);
  expect_pfs("SELECT * FROM d1.a STRAIGHT_JOIN d1.b USING (threads)", "performance_schema", true, false);
  {
    // Finding 4: every client charset but utf8 can lex a high byte differently from the
    // byte-wise scan. latin1 reads 0xA0 as whitespace, so FROM<A0>performance_schema.threads
    // and LOAD_FILE<A0>( are two server tokens each.
    const std::string pfs_a0 = std::string("SELECT * FROM") + "\xa0" + "performance_schema.threads";
    const std::string file_a0 = std::string("SELECT LOAD_FILE") + "\xa0" + "('/etc/hostname')";
    const std::string clean = std::string("SELECT '") + "\xc3\xa9" + "'";
    for (const char *cs : {"latin1", "LATIN1", "latin2", "cp1251", "ascii", "binary", "gb2312",
                           "ujis", "euckr", "gbk"}) {
      if (!charset_text_scan_unsafe(cs, pfs_a0.data(), pfs_a0.size())) {
        std::printf("FAIL charset %s: non-ASCII statement not flagged unsafe to scan\n", cs); ++failures;
      }
      const char *w = read_only_violation("select", file_a0.data(), file_a0.size(), 80411, cs);
      if (w == nullptr || std::string_view(w) != "mcp.read_only") {
        std::printf("FAIL charset %s: LOAD_FILE<A0>( not denied\n", cs); ++failures;
      }
      if (read_only_violation("select", clean.data(), clean.size(), 80411, cs) == nullptr) {
        std::printf("FAIL charset %s: non-ASCII statement allowed\n", cs); ++failures;
      }
      if (charset_text_scan_unsafe(cs, "SELECT 1", 8) ||
          read_only_violation("select", "SELECT 1", 8, 80411, cs) != nullptr ||
          read_only_violation("set_option", "SET NAMES utf8mb4", 16, 80411, cs) != nullptr) {
        std::printf("FAIL charset %s: pure-ASCII statement denied\n", cs); ++failures;
      }
    }
    for (const char *cs : {"utf8mb4", "utf8mb3", "utf8", "UTF8MB4"}) {
      if (charset_text_scan_unsafe(cs, clean.data(), clean.size()) ||
          read_only_violation("select", clean.data(), clean.size(), 80411, cs) != nullptr) {
        std::printf("FAIL charset %s: clean non-ASCII string denied\n", cs); ++failures;
      }
    }
  }

  // ----- Second review of PR 19 ------------------------------------------------------------
  {
    // '@' ends a word and starts a variable token (MY_LEX_USER_END / MY_LEX_HOSTNAME /
    // MY_LEX_SYSTEM_VAR); a word directly before ".identifier" is an identifier.
    const auto toks = [](const char *q) {
      std::string out;
      for (const Token &tk : tokenize(q, std::strlen(q))) {
        if (!out.empty()) out.push_back(' ');
        out += tk.text;
      }
      return out;
    };
    const auto expect_toks = [&](const char *q, const char *want) {
      const std::string got = toks(q);
      if (got != want) {
        std::printf("FAIL tokens %-30s got [%s] want [%s]\n", q, got.c_str(), want);
        ++failures;
      }
    };
    expect_toks("SET@@global.x=1", "SET @@GLOBAL . X = 1");
    expect_toks("SET@@max_execution_time=0", "SET @@MAX_EXECUTION_TIME = 0");
    expect_toks("(SELECT@a:=1)", "( SELECT @A : = 1 )");
    expect_toks("@a.b.c FROM", "@A.B.C FROM");
    expect_toks("@a$_1,x", "@A$_1 , X");
    expect_toks("@'a' x", "@ X");
    expect_toks("@`a` x", "@ a X");
    expect_toks("@@`a`", "@@ a");
    expect_toks("root@localhost", "ROOT @LOCALHOST");
    expect_toks("a@@b", "A @@B");
    expect_toks("@1e5FROM", "@1E5FROM");
    expect_toks("where.a", "WHERE . A");
    expect_toks("where .a", "WHERE . A");
    expect_toks("where. a", "WHERE . A");
    expect_toks("a.b.c", "A . B . C");
    expect_toks("from.5x", "FROM . 5X");
    expect_toks("`where`.a", "where . A");
  }
  // 1. A keyword written directly before '@'.
  expect_ro("set_option", "SET@@global.max_connections=1", true);
  expect_ro("set_option", "SET@@persist.max_connections=1", true);
  expect_ro("set_option", "SET@@persist_only.max_connections=1", true);
  expect_ro("set_option", "SET@@session.sql_mode=''", false);
  expect_ro("set_option", "SET@a=1", false);
  expect_hidden("set_option", "SET @x=(SELECT@a:=authentication_string FROM mysql.user LIMIT 1)", true);
  expect_hidden("do", "DO (SELECT@a:=authentication_string FROM mysql.user LIMIT 1)", true);
  expect_hidden("set_option", "SET @x=@a", false);
  expect_pfs("SELECT (SELECT@a:=processlist_info FROM threads LIMIT 1)", "performance_schema", true, true);
  expect_pfs("SELECT@a:=1 FROM threads", "performance_schema", true, true);
  expect_pfs("SELECT 1 FROM@a", "performance_schema", true, false);
  expect_pfs("SELECT 1 INTO@a FROM d1.t", "performance_schema", true, false);
  {
    // 1 and 2: the time floor, with '@' glued to SET and with quoted variable names.
    struct { const char *sql; bool denied; } cases[] = {
        {"SET@@max_execution_time=0", true},
        {"SET@@session.max_execution_time=0", true},
        {"SET `max_execution_time`=0", true},
        {"SET @@session.`max_execution_time`=0", true},
        {"SET @@`max_execution_time`=0", true},
        {"SET SESSION `max_execution_time`=0", true},
        {"SET \"max_execution_time\"=0", true},  // ANSI_QUOTES reading
        {"SET `max_execution_time`=500", false},
        {"SET@@max_execution_time=500", false},
        {"SET @max_execution_time=0", false},  // a user variable
    };
    for (const auto &c : cases) {
      const char *why = time_limit_violation("set_option", c.sql, std::strlen(c.sql), 1000);
      if ((why != nullptr) != c.denied) {
        std::printf("FAIL time limit %-45s want %s\n", c.sql, c.denied ? "deny" : "allow");
        ++failures;
      }
    }
  }
  // 3. A reserved word as a table alias, written before ".column": an identifier on the
  // server, so it must not switch the clause and disarm the table-list comma after it.
  expect_pfs("SELECT * FROM (SELECT 1 a) AS `where` JOIN (SELECT 1 a) AS d ON where.a = d.a, threads",
             "performance_schema", true, true);
  expect_pfs("SELECT * FROM (SELECT 1 a) AS `set` JOIN (SELECT 1 a) AS d ON set.a = d.a, threads",
             "performance_schema", true, true);
  expect_pfs("SELECT * FROM (SELECT 1 a) AS `limit` JOIN (SELECT 1 a) AS d ON limit.a = d.a, threads",
             "performance_schema", true, true);
  expect_pfs("SELECT * FROM (SELECT 1 a) AS `select` JOIN (SELECT 1 a) AS d ON (select.a) = d.a, threads",
             "performance_schema", true, true);
  expect_pfs("SELECT * FROM d1.t AS `where` JOIN d1.u AS d ON where.a = d.a, d1.v",
             "performance_schema", true, false);
  expect_pfs("SELECT where.a FROM (SELECT 1 a) AS `where`", "performance_schema", true, false);
  expect_pfs("SELECT * FROM d1.t WHERE a IN (1, 2), threads", "performance_schema", true, false);
  {
    // 4. Charsets: utf8 is read as the server reads it; a measured charset is safe for
    // bytes 0x00-0x7E; anything else (swe7, an unknown name) only for the recovery SET.
    const auto unsafe = [](const char *cs, const std::string &q) {
      return charset_text_scan_unsafe(cs, q.data(), q.size());
    };
    const auto expect_unsafe = [&](const char *cs, const std::string &q, bool want) {
      if (unsafe(cs, q) != want) {
        std::printf("FAIL charset %s: [%s] want %s\n", cs, q.c_str(), want ? "unsafe" : "safe");
        ++failures;
      }
    };
    for (const char *cs : {"swe7", "SWE7", "klingon", "utf16"}) {
      expect_unsafe(cs, "SELECT 1", true);
      expect_unsafe(cs, "SELECT * FROM global_status ~WHERE, threads", true);
      expect_unsafe(cs, "SET NAMES utf8mb4", false);
      expect_unsafe(cs, "  set names UTF8MB4 ;\n", false);
      expect_unsafe(cs, "SET NAMES utf8mb4, @a=1", true);
      expect_unsafe(cs, "SET NAMES utf8mb4; SELECT 1", true);
      expect_unsafe(cs, "SET NAMES latin1", true);
      expect_unsafe(cs, "", true);
      if (read_only_violation("select", "SELECT 1", 8, 80411, cs) == nullptr ||
          read_only_violation("set_option", "SET NAMES utf8mb4", 17, 80411, cs) != nullptr) {
        std::printf("FAIL charset %s: read_only decision\n", cs); ++failures;
      }
    }
    for (const char *cs : {"latin1", "latin2", "cp1251", "gbk", "binary", "ascii", "macroman"}) {
      expect_unsafe(cs, "SELECT 1", false);
      expect_unsafe(cs, "SELECT 2 --\x7f 5", true);  // 0x7F after "--" is not a comment everywhere
      expect_unsafe(cs, "SELECT '\xe9'", true);
    }
    for (const char *cs : {"utf8mb4", "utf8mb3", "utf8", ""}) {
      expect_unsafe(cs, "SELECT 2 --\x7f 5", false);
      expect_unsafe(cs, "SELECT '\xc3\xa9'", false);
    }
  }

  {
    // Client statements: utf8mb4 only. "binary" is what the server reports for rewritten
    // statements and is left to the measured-charset rule.
    const auto refused = [](const char *cs, const std::string &q) {
      return client_charset_refused(cs, q.data(), q.size());
    };
    for (const char *cs : {"latin1", "gbk", "swe7", "ascii", "klingon", ""}) {
      if (!refused(cs, "SELECT 1") || refused(cs, "SET NAMES utf8mb4") ||
          refused(cs, " set names utf8mb4;") || !refused(cs, "SET NAMES utf8mb3") ||
          !refused(cs, "SET NAMES utf8mb4; SELECT 1")) {
        std::printf("FAIL client charset %s: decision\n", cs); ++failures;
      }
    }
    for (const char *cs : {"utf8mb4", "UTF8MB4", "utf8mb3", "utf8", "binary"}) {
      if (refused(cs, "SELECT 1") || refused(cs, "SELECT '\xc3\xa9'")) {
        std::printf("FAIL client charset %s: refused\n", cs); ++failures;
      }
    }
    if (charset_unmeasured("latin1") || charset_unmeasured("utf8mb4") ||
        charset_unmeasured("binary") || !charset_unmeasured("swe7") ||
        !charset_unmeasured("klingon")) {
      std::printf("FAIL charset_unmeasured\n"); ++failures;
    }
    // Prepared text: after an unmeasured charset everything is refused; after a measured
    // one, bytes outside 0x00-0x7E.
    if (!prepared_text_scan_unsafe(false, "SELECT 1", 8, true) ||
        !prepared_text_scan_unsafe(true, "SELECT 1", 8, true) ||
        prepared_text_scan_unsafe(true, "SELECT 1", 8, false) ||
        !prepared_text_scan_unsafe(true, "SELECT 2 --\x7f 5", 14, false) ||
        prepared_text_scan_unsafe(false, "SELECT '\xc3\xa9'", 11, false)) {
      std::printf("FAIL prepared_text_scan_unsafe with unmeasured flag\n"); ++failures;
    }
  }

  // Third review: hides_table_reads reads every quoting mode. Under ANSI_QUOTES the
  // subquery below is code; in both non-ANSI readings it sits inside a string.
  expect_hidden("set_option",
                "SET @a = '\\'', @\"\\\" = 1, @v = (SELECT COUNT(*) FROM d2.t), @\"x\" = 1, @b = 'y'",
                true);
  expect_hidden("do", "DO '\\'', \"\\\", (SELECT 1 FROM d2.t), \"x\", 'y'", true);
  expect_hidden("set_option", "SET @a = \"(SELECT 1)\"", false);
  expect_hidden("set_option", "SET @a = '(SELECT 1)'", false);

  {
    // sys under mcp.deny_system_schemas: any sys-qualified name, and any statement while
    // sys is (or may be) the current schema except the USE that leaves it.
    const auto expect_sys = [](const char *cmd, const char *sql, const char *schema, bool known,
                               bool want) {
      if (uses_sys_schema(cmd, sql, std::strlen(sql), schema, known) != want) {
        std::printf("FAIL sys %-10s %-55s schema %s want %s\n", cmd, sql, schema,
                    want ? "deny" : "allow");
        ++failures;
      }
    };
    expect_sys("select", "SELECT * FROM sys.processlist", "d1", true, true);
    expect_sys("select", "SELECT * FROM `sys`.`session`", "d1", true, true);
    expect_sys("select", "SELECT * FROM \"sys\".\"session\"", "d1", true, true);
    expect_sys("select", "SELECT * FROM SYS . x$processlist", "d1", true, true);
    expect_sys("select", "SELECT * FROM (SELECT * FROM sys.x$processlist) d", "d1", true, true);
    expect_sys("select", "SELECT sys.ps_thread_stack(1, TRUE)", "d1", true, true);
    expect_sys("call", "CALL sys.ps_setup_show_enabled(1, 1)", "d1", true, true);
    expect_sys("select", "SELECT sys.* FROM d1.t AS sys", "d1", true, true);
    expect_sys("select", "SELECT * FROM sys 1.e.processlist", "d1", true, true);
    expect_sys("select", "SELECT * FROM processlist", "sys", true, true);
    expect_sys("select", "SELECT 1", "sys", true, true);
    expect_sys("select", "SELECT 1", "SYS", true, true);
    expect_sys("select", "SELECT 1", "", false, true);
    expect_sys("change_db", "USE d1", "sys", true, false);
    expect_sys("select", "SELECT DATABASE()", "sys", true, false);
    expect_sys("select", "select database()", "sys", true, false);
    expect_sys("select", "SELECT DATABASE(), 1", "sys", true, true);
    expect_sys("select", "SELECT DATABASE() FROM processlist", "sys", true, true);
    expect_sys("change_db", "USE d1", "", false, false);
    expect_sys("select", "SELECT 1", "d1", true, false);
    expect_sys("select", "SELECT 'sys.processlist', sys FROM d1.t", "d1", true, false);
    expect_sys("select", "SELECT * FROM d1.sys", "d1", true, false);
    expect_sys("select", "SELECT * FROM d1.sys_log, d1.t WHERE system = 1", "d1", true, false);
    expect_sys("select", "SELECT @@sys.x, @sys.y", "d1", true, false);
  }

  // ----- CodeRabbit thread 5055478781: latin1 0xA0 token-split regressions ----------------
  // ctype-latin1.cc gives 0xA0 the same ctype table value as space 0x20, so a server under
  // SET NAMES latin1 splits tokens at 0xA0 where the byte-wise lexer (is_ident_char: bytes
  // >= 0x80 are word characters) glues them into one word. Each statement below must be
  // denied with mcp.read_only under latin1 (both the charset pre-check layer and the text
  // scan), and the same bytes must stay safe to scan under utf8mb4.
  {
    const std::string cases[] = {
        std::string("SELECT") + "\xa0" + "LOAD_FILE('/etc/hostname')",
        std::string("SELECT 1 FROM t FOR") + "\xa0" + "UPDATE",
        std::string("SELECT 1 INTO") + "\xa0" + "OUTFILE '/tmp/mcp_guard_unit_only.outfile'",
    };
    // The exact complete word the byte-wise lexer must glue 0xA0 into (tokenize upper-cases
    // words; these are already upper-case). A token merely CONTAINING 0xA0 would also hold
    // if the lexer split FOR, 0xA0, UPDATE into separate tokens, so the check is equality
    // against the whole expected glued kWord.
    const std::string expected_glued[] = {
        std::string("SELECT") + "\xa0" + "LOAD_FILE",
        std::string("FOR") + "\xa0" + "UPDATE",
        std::string("INTO") + "\xa0" + "OUTFILE",
    };
    for (size_t ci = 0; ci < sizeof(cases) / sizeof(cases[0]); ++ci) {
      const std::string &q = cases[ci];
      // Sanity: byte 0xA0 present exactly once, and the byte-wise lexer glues it into a
      // word (one token holds it) where the latin1 server would split.
      size_t a0 = 0;
      for (char c : q)
        if (static_cast<unsigned char>(c) == 0xA0) ++a0;
      if (a0 != 1) {
        std::printf("FAIL latin1 <A0> case %zu: expected exactly one 0xA0 byte, got %zu\n", ci, a0);
        ++failures;
      }
      const Tokens toks = tokenize(q.data(), q.size(), true, false, 80411);
      bool found_glued = false;
      for (const auto &tk : toks)
        if (tk.kind == Token::kWord && tk.text == expected_glued[ci]) found_glued = true;
      if (!found_glued) {
        std::printf("FAIL latin1 <A0> case %zu: byte-wise lexer did not produce expected "
                    "glued kWord\n",
                    ci);
        ++failures;
      }
      // Layer 1: the statement-callback charset refusal refuses it before any text scan.
      if (!client_charset_refused("latin1", q.data(), q.size())) {
        std::printf("FAIL latin1 <A0> case %zu: client_charset_refused did not refuse it\n", ci);
        ++failures;
      }
      // Layer 2: read_only_violation denies it with mcp.read_only.
      const char *w = read_only_violation("select", q.data(), q.size(), 80411, "latin1");
      if (w == nullptr || std::string_view(w) != "mcp.read_only") {
        std::printf("FAIL latin1 <A0> case %zu: read_only_violation did not deny with "
                    "mcp.read_only\n",
                    ci);
        ++failures;
      }
      // The rule is charset-specific: the same bytes are safe to scan under utf8mb4.
      if (charset_text_scan_unsafe("utf8mb4", q.data(), q.size())) {
        std::printf("FAIL latin1 <A0> case %zu: utf8mb4 flagged the bytes unsafe to scan\n", ci);
        ++failures;
      }
    }
    // Positive control: pure ASCII under latin1 is still allowed, so the denials above
    // are not vacuous.
    if (read_only_violation("select", "SELECT 1", 8, 80411, "latin1") != nullptr) {
      std::printf("FAIL latin1 <A0>: pure-ASCII SELECT 1 denied under latin1\n");
      ++failures;
    }
  }

  // ----- Fourth review of PR 19: the position scanner is gone ---------------------------
  {
    const auto expect_p = [](const char *cmd, const char *sql, const char *schema, bool known,
                             bool want) {
      if (reads_pfs_history(cmd, sql, std::strlen(sql), schema, known, 80411) != want) {
        std::printf("FAIL pfs rule %-10s %-60s schema %s want %s\n", cmd, sql, schema,
                    want ? "deny" : "allow");
        ++failures;
      }
    };
    // The bypass: a WITH nested in a CTE body made the scanner take the physical table
    // for a CTE. In performance_schema every statement is refused now.
    const char *ps = "performance_schema";
    expect_p("select", "WITH a AS (WITH threads AS (SELECT 1) SELECT 1) SELECT PROCESSLIST_INFO FROM threads", ps, true, true);
    expect_p("select", "WITH a AS (SELECT 1), b AS (WITH threads AS (SELECT 1) SELECT 1) SELECT * FROM threads", ps, true, true);
    expect_p("select", "WITH threads AS (SELECT 1) SELECT * FROM threads", ps, true, true);
    expect_p("select", "SELECT 1", ps, true, true);
    expect_p("select", "SELECT * FROM global_status", ps, true, true);
    expect_p("select", "SELECT 1", "PERFORMANCE_SCHEMA", true, true);
    expect_p("select", "SELECT 1", "", false, true);
    expect_p("show_tables", "SHOW TABLES", ps, true, true);
    expect_p("prepare", "PREPARE s FROM 'SELECT * FROM threads'", ps, true, true);
    // The way out.
    expect_p("change_db", "USE d1", ps, true, false);
    expect_p("change_db", "USE d1", "", false, false);
    expect_p("select", "SELECT DATABASE()", ps, true, false);
    expect_p("select", "SELECT DATABASE(), (SELECT COUNT(*) FROM threads)", ps, true, true);
    // Going in is not refused; everything after it is.
    expect_p("change_db", "USE performance_schema", "d1", true, false);
    // Elsewhere: only performance_schema.<allow-listed table>.
    expect_p("select", "SELECT * FROM performance_schema.global_status", "d1", true, false);
    expect_p("select", "SELECT * FROM `performance_schema`.`global_variables` v", "d1", true, false);
    expect_p("select", "SELECT performance_schema.global_status.VARIABLE_NAME FROM performance_schema.global_status", "d1", true, false);
    expect_p("select", "SELECT * FROM performance_schema.mcp_tool_calls", "d1", true, false);
    expect_p("select", "WITH a AS (WITH b AS (SELECT 1) SELECT 1) SELECT * FROM a", "d1", true, false);
    // Under ANSI_QUOTES the second literal is an identifier, with no "." after it: a
    // column, refused in a SHOW statement only.
    expect_p("select", "SELECT 'performance_schema.threads', \"performance_schema\"", "d1", true, false);
    expect_p("show_tables", "SHOW TABLES WHERE \"performance_schema\" = 1", "d1", true, true);
    expect_p("select", "SELECT 'x', \"performance_schema\".threads", "d1", true, true);  // ANSI reading
    expect_p("select", "SELECT 'performance_schema.threads'", "d1", true, false);
    expect_p("select", "SELECT * FROM performance_schema.threads", "d1", true, true);
    expect_p("select", "SELECT * FROM PERFORMANCE_SCHEMA . threads", "d1", true, true);
    expect_p("select", "SELECT * FROM performance_schema 1.e.threads", "d1", true, true);
    expect_p("select", "SELECT * FROM \"performance_schema\".threads", "d1", true, true);
    expect_p("select", "SELECT performance_schema.* FROM d1.t performance_schema", "d1", true, true);
    expect_p("select", "TABLE performance_schema.threads", "d1", true, true);
    expect_p("show_fields", "SHOW COLUMNS FROM threads FROM performance_schema", "d1", true, true);
    expect_p("show_fields", "SHOW COLUMNS FROM threads IN `performance_schema`", "d1", true, true);
    expect_p("show_tables", "SHOW TABLES FROM performance_schema", "d1", true, true);
    expect_p("show_table_status", "SHOW TABLE STATUS IN performance_schema", "d1", true, true);
    expect_p("select", "SELECT performance_schema FROM d1.t", "d1", true, false);
    expect_p("select", "SELECT * FROM performance_schema.global_status, performance_schema.threads", "d1", true, true);
    expect_p("select", "SELECT @performance_schema, @@performance_schema", "d1", true, false);
  }
  {
    // One tokenization per distinct reading: the flags matter only at a backslash and
    // at a double quote.
    const auto count = [](const char *q) { return read_statement(q, std::strlen(q)).facts.size(); };
    if (count("SELECT 'a', `b` FROM t") != 1 || count("SELECT \"a\"") != 2 ||
        count("SELECT 'a\\'b'") != 2 || count("SELECT \"a\\\"b\"") != 4 || count("") != 1) {
      std::printf("FAIL readings count\n");
      ++failures;
    }
    // A reading skipped is a reading that equals one made: all four agree on such text.
    for (const char *q : {"SELECT 'a', `b` FROM t", "SELECT \"a\"", "SELECT 'a\\'b'"}) {
      const auto same = [&](bool e1, bool a1, bool e2, bool a2) {
        const Tokens x = tokenize(q, std::strlen(q), e1, a1);
        const Tokens y = tokenize(q, std::strlen(q), e2, a2);
        if (x.size() != y.size()) return false;
        for (size_t k = 0; k < x.size(); ++k)
          if (x[k].kind != y[k].kind || x[k].text != y[k].text) return false;
        return true;
      };
      const bool bs = std::strchr(q, '\\') != nullptr, dq = std::strchr(q, '"') != nullptr;
      if ((!bs && (!same(true, false, false, false) || !same(true, true, false, true))) ||
          (!dq && (!same(true, false, true, true) || !same(false, false, false, true)))) {
        std::printf("FAIL skipped reading differs: %s\n", q);
        ++failures;
      }
    }
    // The size cap.
    if (statement_too_long_to_scan(kMaxScannedStatementBytes) ||
        !statement_too_long_to_scan(kMaxScannedStatementBytes + 1)) {
      std::printf("FAIL statement size cap\n");
      ++failures;
    }
    // Cost is linear in the text: 40,000 CTE names and references took 10 s in the
    // scanner; a statement at the size cap, a token per byte, in all four readings.
    std::string cte = "WITH ";
    for (int k = 0; k < 40000; ++k) cte += (k ? ", c" : "c") + std::to_string(k) + " AS (SELECT 1)";
    cte += " SELECT * FROM ";
    for (int k = 0; k < 40000; ++k) cte += (k ? ", c" : "c") + std::to_string(k);
    std::string cap = "SELECT \"\\\\\"";
    while (cap.size() + 2 <= kMaxScannedStatementBytes) cap += ",1";
    for (const std::string *q : {&cte, &cap}) {
      const auto t0 = std::chrono::steady_clock::now();
      const Readings r = read_statement(q->data(), q->size(), 80411);
      const bool denied = reads_pfs_history("select", q->data(), q->size(), r, "d1", true) ||
                          uses_sys_schema("select", q->data(), q->size(), r, "d1", true) ||
                          hides_table_reads("select", r) ||
                          read_only_violation("select", q->data(), q->size(), r) != nullptr;
      const long ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                          std::chrono::steady_clock::now() - t0).count();
      // The bound is far above the measured cost (about 1 s without optimisation, 2 s
      // on a CI runner) and far below what the quadratic lookup took: it catches a
      // return of that, not a slow machine.
      if (denied || ms > 15000) {
        std::printf("FAIL scan cost: %zu bytes, %zu readings, %ld ms, denied=%d\n", q->size(),
                    r.facts.size(), ms, denied ? 1 : 0);
        ++failures;
      } else {
        std::printf("ok scan cost: %zu bytes, %zu readings, %ld ms\n", q->size(), r.facts.size(), ms);
      }
    }
  }


  // ----- Seventh review of PR 19: a performance_schema without a "." ---------------------
  {
    const auto expect_p = [](const char *cmd, const char *sql, bool want) {
      if (reads_pfs_history(cmd, sql, std::strlen(sql), "d1", true, 80411) != want) {
        std::printf("FAIL bare pfs %-12s %-70s want %s\n", cmd, sql, want ? "deny" : "allow");
        ++failures;
      }
    };
    // The regression: the tool pack's search with an apostrophe in the pattern. The
    // server writes the parameter as 'it\'s'; without backslash escapes that string ends
    // at the backslash and the list of system schemas is read as code.
    const char *search =
        "SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_NAME LIKE 'it\\'s' AND "
        "TABLE_SCHEMA NOT IN ('information_schema', 'performance_schema', 'mysql', 'sys')";
    expect_p("select", search, false);
    expect_p("select", "SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA <> \"performance_schema\"", false);
    {
      // The same search has no "sys." in any reading either, and reads no file.
      const Readings r = read_statement(search, std::strlen(search), 80411);
      if (r.facts.size() != 2 || uses_sys_schema("select", search, std::strlen(search), r, "d1", true) ||
          read_only_violation("select", search, std::strlen(search), r) != nullptr ||
          hides_table_reads("select", r)) {
        std::printf("FAIL tool pack search with an apostrophe: refused by another check\n");
        ++failures;
      }
      // The broken reading is the one that has the identifier.
      const Tokens broken = tokenize(search, std::strlen(search), false, false, 80411);
      const PfsNames names = pfs_names(broken);
      if (!names.bare || names.qualified || sys_schema_tokens(broken)) {
        std::printf("FAIL tool pack search: the reading without backslash escapes\n");
        ++failures;
      }
    }
    // Still refused: the SHOW forms that take a schema name on its own, also when the
    // name is an identifier in one reading only.
    expect_p("show_tables", "SHOW TABLES FROM performance_schema", true);
    expect_p("show_tables", "SHOW FULL TABLES IN `performance_schema` LIKE 'th%'", true);
    expect_p("show_table_status", "SHOW TABLE STATUS FROM performance_schema", true);
    expect_p("show_fields", "SHOW COLUMNS FROM threads FROM performance_schema", true);
    expect_p("show_keys", "SHOW INDEX FROM threads IN performance_schema", true);
    expect_p("show_triggers", "SHOW TRIGGERS FROM performance_schema", true);
    expect_p("show_events", "SHOW EVENTS IN performance_schema", true);
    expect_p("show_open_tables", "SHOW OPEN TABLES FROM performance_schema", true);
    expect_p("show_create_db", "SHOW CREATE DATABASE performance_schema", true);
    expect_p("show_create_db", "SHOW CREATE SCHEMA IF NOT EXISTS PERFORMANCE_SCHEMA", true);
    expect_p("show_tables", "SHOW TABLES FROM \"performance_schema\"", true);  // ANSI reading
    expect_p("show_tables", "SHOW TABLES FROM/**/performance_schema/**/", true);
    expect_p("show_tables", "SHOW TABLES WHERE 'it\\'s' AND 'performance_schema' <> ''", true);  // over-blocked
    expect_p("show_tables", "SHOW TABLES FROM d1 LIKE 'performance_schema'", false);
    expect_p("show_fields", "SHOW COLUMNS FROM performance_schema.global_status", false);
    expect_p("show_fields", "SHOW COLUMNS FROM performance_schema.threads", true);
    // Still refused in every statement: the qualified name outside the allow-list, also
    // when only the reading without backslash escapes (or with ANSI quotes) has it.
    for (const char *cmd : {"select", "show_tables", "do", "set_option", "call", "ha_open", "check",
                            "create_table", "update", "prepare", "explain_other"}) {
      expect_p(cmd, "SELECT * FROM performance_schema.threads", true);
      expect_p(cmd, "SELECT * FROM performance_schema . threads", true);
      expect_p(cmd, "SELECT * FROM performance_schema/**/./**/threads", true);
      expect_p(cmd, "SELECT * FROM performance_schema.`threads`", true);
      expect_p(cmd, "SELECT performance_schema.* FROM d1.t", true);
      expect_p(cmd, "SELECT performance_schema.", true);
      expect_p(cmd, "SELECT 'it\\'s', x FROM performance_schema.threads -- '", true);
      expect_p(cmd, "SELECT 'it\\'s', ' FROM performance_schema.threads -- '", true);
      expect_p(cmd, "SELECT \"x\", \" FROM performance_schema.threads -- \"", false);  // a string in every reading...
      expect_p(cmd, "SELECT \"x\\\", \" FROM performance_schema.threads -- \"", true);  // ...but not here
      expect_p(cmd, "SELECT * FROM \"performance_schema\".\"threads\"", true);
      expect_p(cmd, "SELECT * FROM performance_schema /*!999999 x */ .threads", true);
      expect_p(cmd, "SELECT * FROM performance_schema /*M! x */ . threads", true);
      expect_p(cmd, "SELECT * FROM performance_schema -- x\n.threads", true);
      expect_p(cmd, "SELECT * FROM performance_schema 1.e.threads", true);
      expect_p(cmd, "SELECT * FROM performance_schema.global_status, performance_schema, performance_schema.threads", true);
    }
    // What a bare name is, outside SHOW: a table, column or alias of the current schema.
    expect_p("select", "SELECT * FROM performance_schema", false);
    expect_p("select", "SELECT performance_schema, t.i FROM d1.t AS t", false);
    expect_p("select", "SELECT * FROM d1.t AS performance_schema WHERE performance_schema.i = 1", true);  // qualified: over-blocked
    expect_p("ha_open", "HANDLER performance_schema OPEN", false);
    expect_p("ha_open", "HANDLER performance_schema.threads OPEN", true);
    // A PREPARE as the server shows it: its own text with the statement name in utf8,
    // reported as "binary". The component reads it as utf8; under the rule for binary
    // (bytes 0x00-0x7E only) a non-ASCII statement name was refused.
    {
      const char *q = "PREPARE caf\xc3\xa9 FROM ...";
      const size_t n = std::strlen(q);
      if (!event_hides_client_charset("prepare", "binary", q, n) ||
          charset_text_scan_unsafe("utf8mb3", q, n) || client_charset_refused("utf8mb3", q, n) ||
          read_only_violation("prepare", q, n, 80411, "utf8mb3") != nullptr ||
          read_only_violation("prepare", q, n, 80411, "binary") == nullptr) {
        std::printf("FAIL rewritten PREPARE with a non-ASCII statement name\n");
        ++failures;
      }
    }
    if (!takes_bare_schema_name("show_tables") || !takes_bare_schema_name("show_create_db") ||
        takes_bare_schema_name("select") || takes_bare_schema_name("show") ||
        takes_bare_schema_name("")) {
      std::printf("FAIL takes_bare_schema_name\n");
      ++failures;
    }
  }

  std::printf("%s (%d failures)\n", failures ? "FAILED" : "ok", failures);
  return failures ? 1 : 0;
}
