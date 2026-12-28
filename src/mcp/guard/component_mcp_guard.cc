/*
   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License, version 2.0,
   as published by the Free Software Foundation.

   This program is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
   GNU General Public License, version 2.0, for more details.
*/

// component_mcp_guard: server-side guard for mysql-mcp-server sessions
// (RFC 0001 §5.2, askdba/mysql-mcp-server docs/rfc).
//
// MCP session: a connection whose account holds the MCP_USER dynamic privilege (and not
// MCP_ADMIN, so GRANT ALL to an administrator does not put it under the guard). It is
// decided at connect and change-user time and kept in a per-THD slot. Every statement
// and table access of an MCP session is checked against the mcp.* policy:
//
//   mcp.enabled              OFF: refuse MCP connections and statements (kill switch).
//   mcp.read_only            ON (default): only read statements, by sql_command, plus
//                            SELECT without server-file reads, INTO OUTFILE/DUMPFILE or row
//                            locks, session SET, and CALL into the mysql_mcp tool pack.
//   mcp.deny_system_schemas  ON (default): no table access in mysql, sys, or Performance
//                            Schema statement/transaction/stage history.
//   mcp.allowed_schemas      Comma-separated schemas MCP sessions may read; empty: all.
//   mcp.max_execution_time_ms  Time limit for their statements (session max_execution_time
//                            for SELECT, and a watchdog for every statement class), which
//                            they cannot raise; 0: none.
//   mcp.log_denials          ON (default): refusals go to the error log, 10 a minute.
//
// Denials fail with ER_OPTION_PREVENTS_STATEMENT ("... running with the mcp.read_only
// option ..."), like the server's own read_only. SET GLOBAL / PERSIST of mcp.* needs
// MCP_ADMIN on top of SYSTEM_VARIABLES_ADMIN. Status variables: mcp.sessions_connected,
// mcp.statements_total, mcp.statements_denied, mcp.table_access_denied,
// mcp.watchdog_kills.

#include <mysql/components/component_implementation.h>
#include <mysql/components/service_implementation.h>
#include <mysql/components/services/component_status_var_service.h>
#include <mysql/components/services/component_sys_var_service.h>
#include <mysql/components/services/audit_api_connection_service.h>
#include <mysql/components/services/audit_api_message_service.h>
#include <mysql/components/services/dynamic_privilege.h>
#include <mysql/components/services/defs/mysql_string_defs.h>
#include <mysql/components/services/log_builtins.h>
#include <mysql/components/services/mysql_current_thread_reader.h>
#include <mysql/components/services/mysql_command_services.h>
#include <mysql/components/services/mysql_runtime_error_service.h>
#include <mysql/components/services/mysql_string.h>
#include <mysql/components/services/mysql_system_variable.h>
#include <mysql/components/services/mysql_thd_attributes.h>
#include <mysql/components/services/mysql_thd_store_service.h>
#include <mysql/components/services/pfs_plugin_table_service.h>
#include <mysql/components/services/reference_caching.h>
#include <mysql/components/services/security_context.h>
#include "mysql_version.h"
// From 9.0 the session's max_execution_time can be read (mysql_system_variable_reader), so a
// COM_RESET_CONNECTION that clears it is caught at the next statement of the MCP session; the
// guard then needs no command events, which every client's commands would otherwise pay for
// (about 1% of a point select's instructions). 8.4 lacks the reader and keeps them.
#if MYSQL_VERSION_ID >= 90000
#define MCP_GUARD_READS_SESSION_VARIABLES 1
#else
#include <mysql/components/util/event_tracking/event_tracking_command_consumer_helper.h>
#endif
#include <mysql/components/util/event_tracking/event_tracking_connection_consumer_helper.h>
#include <mysql/components/util/event_tracking/event_tracking_global_variable_consumer_helper.h>
#include <mysql/components/util/event_tracking/event_tracking_query_consumer_helper.h>
#include <mysql/components/util/event_tracking/event_tracking_table_access_consumer_helper.h>

#include <dlfcn.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <new>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "mcp_guard_policy.h"
#include "mcp_guard_watchdog.h"
// In-tree layout of MYSQL_H for the session THD (same access as component_mcp_session_probe).
#include "sql/server_component/mysql_command_services_imp.h"

REQUIRES_SERVICE_PLACEHOLDER(dynamic_privilege_register);
REQUIRES_SERVICE_PLACEHOLDER(global_grants_check);
// Unused, required so the guard fails closed: the server delivers event tracking to components
// through component_reference_cache, and without it the guard would load but see no statements
// (an MCP_USER session would run unguarded). With this requirement INSTALL COMPONENT fails
// instead, and so does component_mcp, which requires the guard.
REQUIRES_SERVICE_PLACEHOLDER(reference_caching_channel);
REQUIRES_SERVICE_PLACEHOLDER(mysql_current_thread_reader);
REQUIRES_SERVICE_PLACEHOLDER(mysql_command_factory);
REQUIRES_SERVICE_PLACEHOLDER(mysql_command_options);
REQUIRES_SERVICE_PLACEHOLDER(mysql_command_query);
REQUIRES_SERVICE_PLACEHOLDER(mysql_command_query_result);
REQUIRES_SERVICE_PLACEHOLDER(mysql_command_field_info);
REQUIRES_SERVICE_PLACEHOLDER(mysql_command_error_info);
REQUIRES_SERVICE_PLACEHOLDER(mysql_command_thread);
REQUIRES_SERVICE_PLACEHOLDER(mysql_thd_security_context);
REQUIRES_SERVICE_PLACEHOLDER(mysql_thd_attributes);
REQUIRES_SERVICE_PLACEHOLDER(mysql_thd_store);
REQUIRES_SERVICE_PLACEHOLDER(component_sys_variable_register);
REQUIRES_SERVICE_PLACEHOLDER(component_sys_variable_unregister);
REQUIRES_SERVICE_PLACEHOLDER(status_variable_registration);
REQUIRES_SERVICE_PLACEHOLDER(mysql_runtime_error);
REQUIRES_SERVICE_PLACEHOLDER(mysql_system_variable_update_integer);
#ifdef MCP_GUARD_READS_SESSION_VARIABLES
REQUIRES_SERVICE_PLACEHOLDER(mysql_system_variable_reader);
#endif
REQUIRES_SERVICE_PLACEHOLDER(mysql_string_factory);
REQUIRES_SERVICE_PLACEHOLDER(mysql_string_converter);
REQUIRES_SERVICE_PLACEHOLDER(log_builtins);
REQUIRES_SERVICE_PLACEHOLDER(log_builtins_string);
REQUIRES_SERVICE_PLACEHOLDER(mysql_security_context_options);
REQUIRES_SERVICE_PLACEHOLDER(mysql_audit_api_message);
REQUIRES_SERVICE_PLACEHOLDER(mysql_audit_api_connection);
REQUIRES_SERVICE_PLACEHOLDER(pfs_plugin_table_v1);
REQUIRES_SERVICE_PLACEHOLDER(pfs_plugin_column_string_v2);
REQUIRES_SERVICE_PLACEHOLDER(pfs_plugin_column_bigint_v1);
REQUIRES_SERVICE_PLACEHOLDER(pfs_plugin_column_timestamp_v2);

// LogEvent() uses these.
SERVICE_TYPE(log_builtins) *log_bi = nullptr;
SERVICE_TYPE(log_builtins_string) *log_bs = nullptr;

namespace {

// ER_OPTION_PREVENTS_STATEMENT: "The MySQL server is running with the %s option so it
// cannot execute this statement". Same code as the server's read_only; stable since 5.0.
constexpr int kErOptionPreventsStatement = 1290;
// ER_SPECIFIC_ACCESS_DENIED_ERROR: "Access denied; you need (at least one of) the %-.128s
// privilege(s) for this operation".
constexpr int kErSpecificAccessDenied = 1227;
// ER_LOG_PRINTF_MSG: the error log code for a free-form component message (MY-011071 on
// 8.4, 9.7 and 26.10).
constexpr int kErLogPrintfMsg = 11071;

constexpr const char *kMcpUser = "MCP_USER";
constexpr const char *kMcpAdmin = "MCP_ADMIN";

// ----- Dynamic privileges -------------------------------------------------------------

// MCP_USER marks accounts used by mysql-mcp-server; MCP_ADMIN may change mcp.* policy.
// Both names are reserved for this component (see sql/mcp/README.md).
constexpr const char *kPrivileges[] = {kMcpUser, kMcpAdmin};
constexpr size_t kPrivilegeCount = sizeof(kPrivileges) / sizeof(kPrivileges[0]);

// Which privileges this load of the component registered. The server registry has no
// owner or reference count (registering an existing name reports success), so, like
// Oracle's component_mysql_rest_service, unregister only what this component's own
// calls registered, and never a name whose registration failed.
bool registered[kPrivilegeCount] = {};

bool unregister_privileges() {
  bool failed = false;
  for (size_t i = 0; i < kPrivilegeCount; ++i) {
    if (!registered[i]) continue;
    if (mysql_service_dynamic_privilege_register->unregister_privilege(
            kPrivileges[i], std::strlen(kPrivileges[i]))) {
      failed = true;
      continue;
    }
    registered[i] = false;
  }
  return failed;
}

bool register_privileges() {
  for (size_t i = 0; i < kPrivilegeCount; ++i) {
    if (mysql_service_dynamic_privilege_register->register_privilege(
            kPrivileges[i], std::strlen(kPrivileges[i]))) {
      unregister_privileges();  // roll back only the ones registered above
      return true;
    }
    registered[i] = true;
  }
  return false;
}

// True when the session running on thd holds the global privilege priv.
bool thd_has_grant(MYSQL_THD thd, const char *priv) {
  Security_context_handle ctx = nullptr;
  if (mysql_service_mysql_thd_security_context->get(thd, &ctx) || ctx == nullptr)
    return false;
  return mysql_service_global_grants_check->has_global_grant(ctx, priv, std::strlen(priv));
}

MYSQL_THD current_thd_or_null() {
  MYSQL_THD thd = nullptr;
  if (mysql_service_mysql_current_thread_reader->get(&thd)) return nullptr;
  return thd;
}

// ----- System variables ---------------------------------------------------------------

bool opt_enabled = true;
bool opt_read_only = true;
bool opt_deny_system_schemas = true;
bool opt_log_denials = true;
#ifdef MCP_GUARD_TEST_HOOKS
// Test-only fault injection for the kill-identity mismatch branch (CMake option
// MCP_GUARD_TEST_HOOKS, default OFF — absent from published release builds).
bool opt_test_kill_mismatch = false;
// Test-only: drop the statement end events of MCP sessions, as when the server raises
// none for an accepted start (another audit consumer refused the same start event).
bool opt_test_drop_statement_end = false;
// Test-only: every watchdog kill first sleeps this many milliseconds, before it has a
// session: a kill that is blocked, as on the component registry's lock during an
// UNINSTALL COMPONENT.
unsigned long opt_test_kill_delay_ms = 0;
#endif
unsigned long opt_max_execution_time_ms = 0;  // 0: no floor
unsigned long opt_tool_calls_history_size = 1000;  // rows of performance_schema.mcp_tool_calls
char *opt_allowed_schemas = nullptr;  // server-managed (PLUGIN_VAR_MEMALLOC)

// Parsed mcp.allowed_schemas, swapped as a whole on update; readers copy the pointer.
struct AllowedSchemas {
  bool restrict = false;  // the value is not blank
  std::vector<std::string> names;
};
std::mutex allowed_mutex;
std::shared_ptr<const AllowedSchemas> allowed_schemas = std::make_shared<const AllowedSchemas>();

std::shared_ptr<const AllowedSchemas> current_allowed_schemas() {
  std::lock_guard<std::mutex> lock(allowed_mutex);
  return allowed_schemas;
}

void set_allowed_schemas(const char *v) {
  const std::string_view sv = v ? std::string_view(v) : std::string_view();
  auto parsed = std::make_shared<AllowedSchemas>();
  parsed->restrict = mcp_guard::restricts_schemas(sv);
  parsed->names = mcp_guard::parse_schema_list(sv);
  std::lock_guard<std::mutex> lock(allowed_mutex);
  allowed_schemas = parsed;
}

void update_allowed_schemas(MYSQL_THD, SYS_VAR *, void *var_ptr, const void *save) {
  const char *v = *static_cast<const char *const *>(save);
  *static_cast<const char **>(var_ptr) = v;
  set_allowed_schemas(v);
}

struct BoolVar {
  const char *name;
  const char *comment;
  bool *value;
  bool def;
};

constexpr size_t kBoolVarCount = 4;
const BoolVar kBoolVars[kBoolVarCount] = {
    {"enabled", "Allow mysql-mcp-server (MCP_USER) sessions; OFF refuses them all",
     &opt_enabled, true},
    {"read_only", "MCP sessions may only read, whatever their grants", &opt_read_only, true},
    {"deny_system_schemas", "MCP sessions may not access mysql, sys, or PFS statement history",
     &opt_deny_system_schemas, true},
    {"log_denials", "Write refused MCP statements to the error log (at most 10 a minute)",
     &opt_log_denials, true},
};

bool bool_registered[kBoolVarCount] = {};
#ifdef MCP_GUARD_TEST_HOOKS
bool test_mismatch_registered = false;
bool test_drop_end_registered = false;
bool test_kill_delay_registered = false;
#endif
bool allowed_registered = false;
bool time_registered = false;
bool history_registered = false;

// Returns true if a variable could not be unregistered; it then stays marked as
// registered and deinit fails, so the server keeps this library (and the update callback
// the variable points to) loaded.
bool unregister_sysvars() {
  bool failed = false;
  for (size_t i = 0; i < kBoolVarCount; ++i) {
    if (!bool_registered[i]) continue;
    if (mysql_service_component_sys_variable_unregister->unregister_variable("mcp",
                                                                            kBoolVars[i].name))
      failed = true;
    else
      bool_registered[i] = false;
  }
  if (allowed_registered) {
    if (mysql_service_component_sys_variable_unregister->unregister_variable("mcp",
                                                                            "allowed_schemas"))
      failed = true;
    else
      allowed_registered = false;
  }
  if (time_registered) {
    if (mysql_service_component_sys_variable_unregister->unregister_variable(
            "mcp", "max_execution_time_ms"))
      failed = true;
    else
      time_registered = false;
  }
  if (history_registered) {
    if (mysql_service_component_sys_variable_unregister->unregister_variable(
            "mcp", "tool_calls_history_size"))
      failed = true;
    else
      history_registered = false;
  }
#ifdef MCP_GUARD_TEST_HOOKS
  if (test_mismatch_registered) {
    if (mysql_service_component_sys_variable_unregister->unregister_variable(
            "mcp", "test_kill_identity_mismatch"))
      failed = true;
    else
      test_mismatch_registered = false;
  }
  if (test_drop_end_registered) {
    if (mysql_service_component_sys_variable_unregister->unregister_variable(
            "mcp", "test_drop_statement_end"))
      failed = true;
    else
      test_drop_end_registered = false;
  }
  if (test_kill_delay_registered) {
    if (mysql_service_component_sys_variable_unregister->unregister_variable(
            "mcp", "test_kill_delay_ms"))
      failed = true;
    else
      test_kill_delay_registered = false;
  }
#endif
  return failed;
}

// lower_case_table_names (read-only, set at initialization): names in table access
// events are lowercase when it is 1 or 2, so mcp.allowed_schemas is then compared
// case-insensitively.
bool case_insensitive_names = false;

void read_lower_case_table_names() {
  char buf[16] = {0};
  void *p = buf;
  size_t len = sizeof(buf) - 1;
  // get_variable() is deprecated in 9.x in favour of mysql_system_variable_reader, which
  // 8.4 LTS does not have; it is still provided by every supported server.
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
  const bool err = mysql_service_component_sys_variable_register->get_variable(
      "mysql_server", "lower_case_table_names", &p, &len);
#pragma GCC diagnostic pop
  if (!err && len > 0)
    case_insensitive_names = !(len == 1 && static_cast<const char *>(p)[0] == '0');
}

// Running server version as MYSQL_VERSION_ID (read once at init from read-only global
// sysvar version — immutable for the mysqld lifetime). mcp_guard_init refuses to load
// if it cannot be read or parsed (passing 0 to tokenize would tokenize server-skipped
// bodies whose tokens could forge ps_alias/CTE exemptions for outer tables).
unsigned long running_version_id = 0;

bool read_running_server_version_id() {
  char buf[128] = {0};
  void *p = buf;
  size_t len = sizeof(buf) - 1;
  // get_variable() is deprecated in 9.x in favour of mysql_system_variable_reader, which
  // 8.4 LTS does not have; it is still provided by every supported server.
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
  const bool err = mysql_service_component_sys_variable_register->get_variable(
      "mysql_server", "version", &p, &len);
#pragma GCC diagnostic pop
  if (err || p == nullptr || len == 0) {
    running_version_id = 0;
    return false;
  }
  const unsigned long id =
      mcp_guard::parse_server_version_id(static_cast<const char *>(p), len);
  if (id == 0) {
    running_version_id = 0;
    return false;
  }
  running_version_id = id;
  return true;
}

bool register_sysvars() {
  for (size_t i = 0; i < kBoolVarCount; ++i) {
    BOOL_CHECK_ARG(bool) arg;
    arg.def_val = kBoolVars[i].def;
    if (mysql_service_component_sys_variable_register->register_variable(
            "mcp", kBoolVars[i].name, PLUGIN_VAR_BOOL | PLUGIN_VAR_RQCMDARG,
            kBoolVars[i].comment, nullptr, nullptr, &arg, kBoolVars[i].value))
      return true;
    bool_registered[i] = true;
  }
  STR_CHECK_ARG(str) str_arg;
  str_arg.def_val = nullptr;
  if (mysql_service_component_sys_variable_register->register_variable(
          "mcp", "allowed_schemas", PLUGIN_VAR_STR | PLUGIN_VAR_MEMALLOC | PLUGIN_VAR_RQCMDARG,
          "Comma-separated schemas whose tables MCP sessions may access; blank: all",
          nullptr, update_allowed_schemas, &str_arg, &opt_allowed_schemas))
    return true;
  allowed_registered = true;
  INTEGRAL_CHECK_ARG(ulong) time_arg;
  time_arg.def_val = 0;
  time_arg.min_val = 0;
  time_arg.max_val = 4294967295UL;
  time_arg.blk_sz = 0;
  if (mysql_service_component_sys_variable_register->register_variable(
          "mcp", "max_execution_time_ms",
          PLUGIN_VAR_LONG | PLUGIN_VAR_UNSIGNED | PLUGIN_VAR_RQCMDARG,
          "Time limit in milliseconds for statements of MCP sessions, which they cannot raise; 0: none",
          nullptr, nullptr, &time_arg, &opt_max_execution_time_ms))
    return true;
  time_registered = true;
  {
    INTEGRAL_CHECK_ARG(ulong) history_arg;
    history_arg.def_val = 1000;
    history_arg.min_val = 0;
    history_arg.max_val = 100000;
    history_arg.blk_sz = 0;
    if (mysql_service_component_sys_variable_register->register_variable(
            "mcp", "tool_calls_history_size",
            PLUGIN_VAR_LONG | PLUGIN_VAR_UNSIGNED | PLUGIN_VAR_RQCMDARG | PLUGIN_VAR_READONLY,
            "Tool calls kept in performance_schema.mcp_tool_calls (read-only; 0: none)", nullptr,
            nullptr, &history_arg, &opt_tool_calls_history_size))
      return true;
    history_registered = true;
  }
#ifdef MCP_GUARD_TEST_HOOKS
  {
    BOOL_CHECK_ARG(bool) test_arg;
    test_arg.def_val = false;
    if (mysql_service_component_sys_variable_register->register_variable(
            "mcp", "test_kill_identity_mismatch", PLUGIN_VAR_BOOL | PLUGIN_VAR_RQCMDARG,
            "Test only: force kill-identity mismatch so KILL QUERY is refused", nullptr,
            nullptr, &test_arg, &opt_test_kill_mismatch))
      return true;
    test_mismatch_registered = true;
    if (mysql_service_component_sys_variable_register->register_variable(
            "mcp", "test_drop_statement_end", PLUGIN_VAR_BOOL | PLUGIN_VAR_RQCMDARG,
            "Test only: ignore the statement end events of MCP sessions", nullptr, nullptr,
            &test_arg, &opt_test_drop_statement_end))
      return true;
    test_drop_end_registered = true;
    INTEGRAL_CHECK_ARG(ulong) delay_arg;
    delay_arg.def_val = 0;
    delay_arg.min_val = 0;
    delay_arg.max_val = 60000;
    delay_arg.blk_sz = 0;
    if (mysql_service_component_sys_variable_register->register_variable(
            "mcp", "test_kill_delay_ms",
            PLUGIN_VAR_LONG | PLUGIN_VAR_UNSIGNED | PLUGIN_VAR_RQCMDARG,
            "Test only: milliseconds every watchdog kill waits before it connects", nullptr,
            nullptr, &delay_arg, &opt_test_kill_delay_ms))
      return true;
    test_kill_delay_registered = true;
  }
#endif
  // A persisted or command-line value is stored without the update callback: parse it.
  set_allowed_schemas(opt_allowed_schemas);
  return false;
}

// ----- Status variables ---------------------------------------------------------------

std::atomic<long long> sessions_connected{0};
std::atomic<long long> statements_total{0};
std::atomic<long long> statements_denied{0};
std::atomic<long long> table_access_denied{0};
std::atomic<long long> watchdog_kills{0};  // KILL QUERY statements the watchdog has sent
static_assert(sizeof(std::atomic<long long>) == sizeof(long long),
              "status variables read the atomics as plain long long");

SHOW_VAR status_vars[] = {
    {"mcp.sessions_connected", reinterpret_cast<char *>(&sessions_connected), SHOW_LONGLONG,
     SHOW_SCOPE_GLOBAL},
    {"mcp.statements_total", reinterpret_cast<char *>(&statements_total), SHOW_LONGLONG,
     SHOW_SCOPE_GLOBAL},
    {"mcp.statements_denied", reinterpret_cast<char *>(&statements_denied), SHOW_LONGLONG,
     SHOW_SCOPE_GLOBAL},
    {"mcp.table_access_denied", reinterpret_cast<char *>(&table_access_denied), SHOW_LONGLONG,
     SHOW_SCOPE_GLOBAL},
    {"mcp.watchdog_kills", reinterpret_cast<char *>(&watchdog_kills), SHOW_LONGLONG,
     SHOW_SCOPE_GLOBAL},
    {nullptr, nullptr, SHOW_LONGLONG, SHOW_SCOPE_GLOBAL}};
bool status_registered = false;

// Watchdog kill-session identity gate. Set on the watchdog thread around the KILL
// QUERY execution: the query callback runs on that same thread while the command
// executes (the only point where the kill session's THD is readable), and refuses
// the statement unless the session's effective account is exactly the registered
// one — fail closed, before the KILL runs. Null on every other thread.
thread_local const std::string *tls_kill_account = nullptr;
thread_local bool tls_kill_identity_rejected = false;

// Watchdog-internal kill-session marker (CodeRabbit F5). While mcp.enabled=OFF (an
// operator's containment switch) the guard refuses new MCP statements; without an
// exemption the kill switch would silently disable cancellation of already-admitted
// work: the watchdog's kill session would be refused at connect and its KILL QUERY
// refused as a statement, and the worker would retry every tick forever. The flag is
// set only on the watchdog thread, scoped by RAII around the ENTIRE kill_query
// operation (before connect, restored after close on every exit path, preserving the
// previous value), and exempts only that internal session from the two !opt_enabled
// refusal points (connection and query callbacks). The tls_kill_account
// effective-account identity gate, the KILL target restrictions and ordinary client
// sessions are unaffected. The table-access callback needs no exemption: KILL QUERY
// raises no table-access event (audited).
thread_local bool tls_watchdog_internal = false;
struct WatchdogInternalScope {
  bool prev;
  WatchdogInternalScope() : prev(tls_watchdog_internal) { tls_watchdog_internal = true; }
  ~WatchdogInternalScope() { tls_watchdog_internal = prev; }
};

// The statement watchdog (mcp_guard_watchdog.h) and the kill it sends.
using mcp_guard::StatementWatchdog;
using KillResult = StatementWatchdog::KillResult;

void log_watchdog(unsigned long long connection_id, const std::string &what) {
  if (log_bi == nullptr) return;
  LogEvent()
      .type(LOG_TYPE_ERROR)
      .prio(WARNING_LEVEL)
      .errcode(kErLogPrintfMsg)
      .subsys("mcp_guard")
      .component("component: mcp_guard")
      .message("mcp_guard: watchdog: MCP connection %llu: %s", connection_id, what.c_str());
}

// The session THD behind a command-service handle (set by connect).
MYSQL_THD session_thd(MYSQL_H h) {
  auto *handle = reinterpret_cast<Mysql_handle *>(h);
  return handle == nullptr || handle->mysql == nullptr ? nullptr
                                                       : static_cast<MYSQL_THD>(handle->mysql->thd);
}

// Whether the connection a kill is for is running no statement at all, asked on the kill
// session, which is a session of the same account: SHOW PROCESSLIST lists an account's
// own connections without any privilege, and is a statement the guard's own rules let
// an MCP session run under every setting. Command is "Sleep" exactly while the
// connection is between client commands; a statement the watchdog has a ticket for was
// registered inside its command and is removed before that command is over, so a ticket
// whose connection sleeps has outlived its statement (the end was not reported).
// False when that cannot be seen: the statement failed, or the connection is not listed.
// It is not listed for a session that does not run under the registered account's user
// name at that moment (proxy authentication; inside a SQL SECURITY DEFINER routine),
// which are the sessions whose KILL the server refuses with error 1095: for those the
// kill goes on as before.
bool target_is_idle(MYSQL_H h, unsigned long long connection_id) {
  static constexpr std::string_view kList = "SHOW PROCESSLIST";
  if (mysql_service_mysql_command_query->query(h, kList.data(), kList.size())) return false;
  MYSQL_RES_H res = nullptr;
  if (mysql_service_mysql_command_query_result->store_result(h, &res) || res == nullptr)
    return false;
  // Id, User, Host, db, Command, ...: on 8.4 through 26.10, from the processlist or from
  // performance_schema.processlist (performance_schema_show_processlist).
  constexpr unsigned kIdColumn = 0, kCommandColumn = 4;
  const std::string id = std::to_string(connection_id);
  bool idle = false;
  unsigned int columns = 0;
  if (!mysql_service_mysql_command_field_info->num_fields(res, &columns) &&
      columns > kCommandColumn) {
    MYSQL_ROW_H row = nullptr;
    while (!mysql_service_mysql_command_query_result->fetch_row(res, &row) && row != nullptr) {
      if (row[kIdColumn] == nullptr || id != row[kIdColumn]) continue;
      idle = row[kCommandColumn] != nullptr && std::strcmp(row[kCommandColumn], "Sleep") == 0;
      break;
    }
  }
  mysql_service_mysql_command_query_result->free_result(res);
  return idle;
}

// One kill, on the watchdog thread (StatementWatchdog::Hooks::kill).
KillResult kill_query(const StatementWatchdog::Target &e, StatementWatchdog::KillGate &gate) {
  // F5: RAII-scoped over the whole operation — set before connect, restored after
  // close on every early return, previous value preserved.
  WatchdogInternalScope wscope;
#ifdef MCP_GUARD_TEST_HOOKS
  // A kill that is blocked before it has a session, as on the registry lock.
  if (opt_test_kill_delay_ms != 0)
    std::this_thread::sleep_for(std::chrono::milliseconds(opt_test_kill_delay_ms));
#endif
  MYSQL_H h = nullptr;
  if (mysql_service_mysql_command_factory->init(&h) || h == nullptr) return KillResult::kRetry;
  if (mysql_service_mysql_command_options->set(h, MYSQL_COMMAND_PROTOCOL, "local") ||
      mysql_service_mysql_command_options->set(h, MYSQL_COMMAND_USER_NAME, e.user.c_str()) ||
      mysql_service_mysql_command_options->set(h, MYSQL_COMMAND_HOST_NAME, e.host.c_str()) ||
      mysql_service_mysql_command_factory->connect(h)) {
    mysql_service_mysql_command_factory->close(h);
    return KillResult::kRetry;
  }
  // Command-service sessions start unaudited (Srv_session sets m_audited=false), so an
  // unannounced session's KILL raises NO statement event and the query callback's
  // identity gate below would never run. Emit CONNECT to turn auditing on (and
  // DISCONNECT before close on every path out of an announced session); fail closed
  // (retry without running KILL) if the session cannot be announced to the guard.
  MYSQL_THD kthd = session_thd(h);
  if (kthd == nullptr || mysql_service_mysql_audit_api_connection == nullptr ||
      mysql_service_mysql_audit_api_connection->emit(kthd, MYSQL_AUDIT_CONNECTION_CONNECT) != 0) {
    if (kthd != nullptr && mysql_service_mysql_audit_api_connection != nullptr)
      mysql_service_mysql_audit_api_connection->emit(kthd, MYSQL_AUDIT_CONNECTION_DISCONNECT);
    mysql_service_mysql_command_factory->close(h);
    return KillResult::kRetry;
  }
  // Fail closed: the query callback (on this thread while the command runs) refuses the
  // statement unless the kill session's effective account is exactly the registered
  // one, so the KILL only takes effect on an exact match.
  const std::string account = e.user + "@" + e.host;
  // A refused or pointless KILL is recognised below by error number, and on 8.4 (where
  // the command service does not report a statement's error number, see below) by the
  // message text, which the server writes in the session's lc_messages. Pin the kill
  // session to en_US so that text is the English one whatever the global lc_messages
  // is. Best effort: if the SET fails the number is still matched, and an unrecognised
  // error is retried as before. It runs before the identity gate is armed, as an
  // ordinary session SET of this internal session.
  static constexpr std::string_view kEnglish = "SET SESSION lc_messages = 'en_US'";
  mysql_service_mysql_command_query->query(h, kEnglish.data(), kEnglish.size());
  tls_kill_account = &account;
#ifdef MCP_GUARD_TEST_HOOKS
  std::string test_wrong_account;
  if (opt_test_kill_mismatch) {
    test_wrong_account = "mismatch-" + account;
    tls_kill_account = &test_wrong_account;
  }
#endif
  tls_kill_identity_rejected = false;
  // A connection that is running no statement gets no KILL, and its ticket is dropped:
  // the statement it was for ended without the guard being told (see target_is_idle and
  // StatementWatchdog). The look is under the identity gate like the KILL (a refused
  // look sees nothing, and the KILL below is then refused and reported as before). Not
  // logged: with another audit consumer that refuses statements, every refusal ends
  // here. registered() tells that apart from a statement whose end has just been
  // reported, where the ticket is going anyway.
  if (target_is_idle(h, e.connection_id)) {
    const bool lost_end = gate.registered();
    tls_kill_account = nullptr;
    mysql_service_mysql_audit_api_connection->emit(kthd, MYSQL_AUDIT_CONNECTION_DISCONNECT);
    mysql_service_mysql_command_factory->close(h);
    return lost_end ? KillResult::kIdle : KillResult::kCancelled;
  }
  const std::string sql = "KILL QUERY " + std::to_string(e.connection_id);
  // The gate, as late as it can be: the session is connected and announced, and what
  // follows is the KILL statement alone. A statement that has ended by now gets no KILL;
  // one that ends from here on waits, in StatementWatchdog::remove(), until landed().
  if (!gate.admit()) {
    tls_kill_account = nullptr;
    tls_kill_identity_rejected = false;
    mysql_service_mysql_audit_api_connection->emit(kthd, MYSQL_AUDIT_CONNECTION_DISCONNECT);
    mysql_service_mysql_command_factory->close(h);
    return KillResult::kCancelled;
  }
  ++watchdog_kills;
  const bool sent = mysql_service_mysql_command_query->query(h, sql.data(), sql.size()) == 0;
  gate.landed();  // before anything else: close() below takes the registry lock
  const bool id_rejected = tls_kill_identity_rejected;
  tls_kill_account = nullptr;
  tls_kill_identity_rejected = false;
  unsigned int err = 0;
  char msg[1024] = {0};
  char *msg_ptr = msg;
  if (!sent) {
    mysql_service_mysql_command_error_info->sql_errno(h, &err);
    // On a "local" protocol connection the command backend reports a statement's
    // error through its own context (sql_error), not through the client library's
    // mysql_errno, which stays 0 on 8.4 (checked against the 8.4.11 source:
    // csi_advanced_command routes errors to the consumer's Dom_ctx; 9.7.2 and 26.10.0
    // read the number from that context, so there sql_errno is right). Match the
    // message as well as the number: the kill session's lc_messages was set to en_US
    // above, so the text matched below is not a localized one. Use the returned
    // pointer (sql_error copies into the caller's buffer on 8.4-26.10 and sets
    // msg_ptr to it).
    mysql_service_mysql_command_error_info->sql_error(h, &msg_ptr);
  }
  const std::string err_msg = msg_ptr != nullptr ? msg_ptr : "";
  mysql_service_mysql_audit_api_connection->emit(kthd, MYSQL_AUDIT_CONNECTION_DISCONNECT);
  mysql_service_mysql_command_factory->close(h);
  if (id_rejected) {
    log_watchdog(e.connection_id,
                 "kill session's effective account is not the registered one; KILL "
                 "refused before it ran; statement left running");
    return KillResult::kPermanent;
  }
  if (sent || err == 1094 || std::strstr(err_msg.c_str(), "Unknown thread id") != nullptr)
    return KillResult::kSent;  // ER_NO_SUCH_THREAD: the statement already finished
  if (err == 1095 || std::strstr(err_msg.c_str(), "not owner of thread") != nullptr) {
    // "You are not owner of thread" (1095): MySQL checks KILL against the user the
    // target session is running as at that moment. Two cases look the same here:
    //  - a proxy-authenticated session (login: the proxy user, effective: the MCP
    //    account), which the impersonated account can never kill;
    //  - a session that is inside a SQL SECURITY DEFINER routine right now, running
    //    as the definer. That passes: once the routine returns, the KILL works.
    // Dropping the ticket on 1095 let a statement escape the floor for good by being
    // inside a definer routine when its one kill arrived (DO f(), f(), ..., SLEEP(n)).
    // So the ticket is kept and the kill tried again at the re-kill interval, not the
    // 1 s retry, with one log line per statement. For a proxy session that means a
    // kill session every 5 s for as long as the statement runs.
    if (!e.denied_logged)
      log_watchdog(e.connection_id,
                   std::string("KILL QUERY denied (error 1095): the target session is not "
                               "running as the registered account (proxy authentication, "
                               "or inside a SQL SECURITY DEFINER routine): ") +
                       err_msg + "; statement left running, kill retried every 5 s");
    return KillResult::kDenied;
  }
  return KillResult::kRetry;
}

// A ticket given up after StatementWatchdog::Timing::max_kills KILLs (Hooks::dropped).
void watchdog_gave_up(const StatementWatchdog::Target &e) {
  log_watchdog(e.connection_id,
               "the statement is still registered after " +
                   std::to_string(StatementWatchdog::Timing().max_kills) +
                   " KILL QUERY statements; no more are sent for it, and it is left to "
                   "the server's own limits");
}

void watchdog_thread_init() { mysql_service_mysql_command_thread->init(); }
void watchdog_thread_end() { mysql_service_mysql_command_thread->end(); }

StatementWatchdog::Hooks watchdog_hooks() {
  StatementWatchdog::Hooks hooks;
  hooks.thread_init = watchdog_thread_init;
  hooks.thread_end = watchdog_thread_end;
  hooks.kill = kill_query;
  hooks.dropped = watchdog_gave_up;
  return hooks;
}

StatementWatchdog statement_watchdog(watchdog_hooks());

// ----- MCP session marker (per THD) ---------------------------------------------------

// Per-session state of an MCP session, in a THD slot (null for other sessions).
// applied_time_limit when no limit has been applied to the current session variables.
constexpr unsigned long kTimeLimitNotApplied = ~0UL;

struct SessionState {
  unsigned long applied_time_limit = kTimeLimitNotApplied;  // last mcp.max_execution_time_ms set
  std::string account;              // priv_user@priv_host
  unsigned long long call_seq = 0;  // performance_schema.mcp_tool_calls row of the current call
  std::string call_tool, call_req;  // its tool and request id
  bool in_call_statement = false;   // a labeled top-level statement is running
  uint64_t watch_ticket = 0;        // statement watchdog registration, or 0
  // The ticket of an earlier statement whose KILL was executing when the statement ended
  // and had not returned when the guard stopped waiting for it (StatementWatchdog::
  // remove() returned false), or 0. That KILL can still arrive, on whatever the session
  // runs then: its statements are refused until the KILL has returned.
  uint64_t late_kill_ticket = 0;
  // Top-level statement starts without a matching end: 1 for the outermost running
  // statement (the one that owns watch_ticket), higher for the prepared statement an
  // EXECUTE runs inside itself. Statements of a stored program raise nested
  // events, not these, so they do not count here. The count is not trusted to pair up:
  // the query callback heals it at each top-level start.
  unsigned nesting = 0;
  // An EXECUTE (a statement of its own, or one inside a stored program) was admitted and
  // the prepared statement it runs has not started yet, or has ended with an error after
  // which the EXECUTE runs it again (kRunAgainErrors). Only then can a top-level start
  // arrive inside an open statement.
  bool execute_pending = false;
  // The session has had a character_set_client other than utf8 (or one that could not be
  // read) since its prepared statements were last discarded: prepared text is then
  // refused non-ASCII bytes (mcp_guard::prepared_text_scan_unsafe).
  bool had_non_utf8_charset = false;
  // The session has had a client charset that is neither utf8 nor measured (swe7): then
  // all prepared-statement text is refused, pure ASCII included. Same lifetime.
  bool had_unmeasured_charset = false;
  std::chrono::steady_clock::time_point statement_start;
};

mysql_thd_store_slot session_slot = nullptr;

// The slot holds an MCP session's state, kNotMcp for a session classified as not MCP, or
// null for a session not classified yet. Sessions opened without connection events (the
// "local" sessions of the command services, which components such as component_mcp open
// with an impersonated account) are classified at their first statement.
SessionState not_mcp_marker;
SessionState *const kNotMcp = &not_mcp_marker;

// The errors a prepared statement's execution ends with when its EXECUTE is about to run
// it again (sql_prepare.cc Prepared_statement::execute_loop, the same on 8.4.11 and
// 26.10.0): ER_NEED_REPREPARE, after a table it uses was changed (up to three times), and
// the two that move it between the primary and a secondary engine,
// ER_PREPARE_FOR_SECONDARY_ENGINE and ER_PREPARE_FOR_PRIMARY_ENGINE. Each execution
// raises its own top-level start and end, the end with that error as its status.
bool execution_is_run_again(int status) {
  return status == 1615 || status == 13359 || status == 13775;
}

// The session's watched statement has ended (or lost its end): drop its ticket. See
// StatementWatchdog for what this waits for, and for the one case in which the
// statement's KILL can still arrive afterwards, which is remembered in the state.
void unwatch(SessionState *state, unsigned long long connection_id) {
  if (!statement_watchdog.remove(state->watch_ticket)) {
    state->late_kill_ticket = state->watch_ticket;
    log_watchdog(connection_id,
                 "the KILL QUERY of a statement that has ended did not return in time; the "
                 "session's statements are refused until it has");
  }
  state->watch_ticket = 0;
}

// Frees an MCP session's state (the only allocated kind) and uncounts it.
void drop_state(SessionState *state) {
  if (state == nullptr || state == kNotMcp) return;
  statement_watchdog.remove(state->watch_ticket);
  delete state;
  --sessions_connected;
}

// Called by the server when the THD ends with a state still attached; command-service
// sessions end this way, without a disconnect event.
int free_session_slot(void *state) {
  drop_state(static_cast<SessionState *>(state));
  return 0;
}

SessionState *raw_session_state(MYSQL_THD thd) {
  if (thd == nullptr || session_slot == nullptr) return nullptr;
  return static_cast<SessionState *>(mysql_service_mysql_thd_store->get(thd, session_slot));
}

// The MCP session state of thd, or null if it is not an MCP session (or not classified).
SessionState *session_state(MYSQL_THD thd) {
  SessionState *state = raw_session_state(thd);
  return state == kNotMcp ? nullptr : state;
}


// Returns true on failure. An MCP session that cannot be marked would not be guarded, so
// the caller refuses it.
bool mark_session(MYSQL_THD thd, bool mcp) {
  if (session_slot == nullptr) return mcp;
  SessionState *state = session_state(thd);
  if ((state != nullptr) == mcp) {
    // Already right; an unclassified non-MCP session still gets the marker.
    if (!mcp && raw_session_state(thd) == nullptr)
      mysql_service_mysql_thd_store->set(thd, session_slot, kNotMcp);
    return false;
  }
  if (mcp) {
    state = new (std::nothrow) SessionState();
    if (state == nullptr) return true;
    if (mysql_service_mysql_thd_store->set(thd, session_slot, state)) {
      delete state;
      return true;
    }
    ++sessions_connected;
  } else {
    mysql_service_mysql_thd_store->set(thd, session_slot, kNotMcp);
    drop_state(state);
  }
  return false;
}

// ----- performance_schema.mcp_tool_calls ----------------------------------------------

// One tool call of mysql-mcp-server: the labeled statements (/* mcp:tool=... req=... */)
// with one request id on one connection.
struct CallRecord {
  unsigned long long seq = 0;  // 0: empty slot
  unsigned long long connection_id = 0;
  std::string account, tool, request_id;
  unsigned long long statements = 0, errors = 0, denied = 0, latency_us = 0;
  unsigned long long first_seen_us = 0, last_seen_us = 0;  // microseconds since the epoch
};

unsigned long long now_us() {
  return static_cast<unsigned long long>(std::chrono::duration_cast<std::chrono::microseconds>(
                                             std::chrono::system_clock::now().time_since_epoch())
                                             .count());
}

// A fixed-size ring of the most recent tool calls (mcp.tool_calls_history_size).
class CallLog {
 public:
  void resize(size_t n) {
    std::lock_guard<std::mutex> lock(mutex_);
    buf_.assign(n, CallRecord());
  }

  unsigned long long start(unsigned long long connection_id, const std::string &account,
                           const std::string &tool, const std::string &request_id) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (buf_.empty()) return 0;
    const unsigned long long seq = next_seq_++;
    CallRecord &r = buf_[(seq - 1) % buf_.size()];
    r = CallRecord();
    r.seq = seq;
    r.connection_id = connection_id;
    r.account = account;
    r.tool = tool;
    r.request_id = request_id;
    r.first_seen_us = r.last_seen_us = now_us();
    return seq;
  }

  // Applies f to the record of seq, if it is still in the ring.
  template <typename F>
  void update(unsigned long long seq, F f) {
    if (seq == 0) return;
    std::lock_guard<std::mutex> lock(mutex_);
    if (buf_.empty()) return;
    CallRecord &r = buf_[(seq - 1) % buf_.size()];
    if (r.seq == seq) f(r);
  }

  std::vector<CallRecord> snapshot() {
    std::vector<CallRecord> out;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      for (const CallRecord &r : buf_)
        if (r.seq != 0) out.push_back(r);
    }
    std::sort(out.begin(), out.end(),
              [](const CallRecord &a, const CallRecord &b) { return a.seq < b.seq; });
    return out;
  }

  unsigned long long size() {
    std::lock_guard<std::mutex> lock(mutex_);
    unsigned long long n = 0;
    for (const CallRecord &r : buf_) n += r.seq != 0;
    return n;
  }

 private:
  std::mutex mutex_;
  std::vector<CallRecord> buf_;
  unsigned long long next_seq_ = 1;
};

CallLog call_log;

// The table handle holds a snapshot taken when the table is opened. pos is the current
// row and is also the position the server saves (m_ref_length bytes, exposed by
// open_table) and restores before rnd_pos; next_pos is where rnd_next continues.
struct CallTableHandle {
  std::vector<CallRecord> rows = call_log.snapshot();
  size_t pos = 0;
  size_t next_pos = 0;
};

unsigned long long call_table_row_count() { return call_log.size(); }

int call_table_rnd_init(PSI_table_handle *h, bool) {
  auto *t = reinterpret_cast<CallTableHandle *>(h);
  t->pos = t->next_pos = 0;
  return 0;
}

int call_table_rnd_next(PSI_table_handle *h) {
  auto *t = reinterpret_cast<CallTableHandle *>(h);
  t->pos = t->next_pos;
  if (t->pos >= t->rows.size()) return PFS_HA_ERR_END_OF_FILE;
  t->next_pos = t->pos + 1;
  return 0;
}

// The server has written a saved position into pos.
int call_table_rnd_pos(PSI_table_handle *h) {
  auto *t = reinterpret_cast<CallTableHandle *>(h);
  return t->pos < t->rows.size() ? 0 : PFS_HA_ERR_END_OF_FILE;
}

void call_table_reset_position(PSI_table_handle *h) {
  auto *t = reinterpret_cast<CallTableHandle *>(h);
  t->pos = t->next_pos = 0;
}

int call_table_read_column(PSI_table_handle *h, PSI_field *f, unsigned int index) {
  auto *t = reinterpret_cast<CallTableHandle *>(h);
  if (t->pos >= t->rows.size()) return PFS_HA_ERR_END_OF_FILE;
  const CallRecord &r = t->rows[t->pos];
  auto *str = mysql_service_pfs_plugin_column_string_v2;
  auto *big = mysql_service_pfs_plugin_column_bigint_v1;
  auto *ts = mysql_service_pfs_plugin_column_timestamp_v2;
  switch (index) {
    case 0: big->set_unsigned(f, {r.connection_id, false}); break;
    case 1: str->set_varchar_utf8mb4(f, r.account.c_str()); break;
    case 2: str->set_varchar_utf8mb4(f, r.tool.c_str()); break;
    case 3: str->set_varchar_utf8mb4(f, r.request_id.c_str()); break;
    case 4: big->set_unsigned(f, {r.statements, false}); break;
    case 5: big->set_unsigned(f, {r.errors, false}); break;
    case 6: big->set_unsigned(f, {r.denied, false}); break;
    case 7: big->set_unsigned(f, {r.latency_us, false}); break;
    case 8: ts->set2(f, r.first_seen_us); break;
    case 9: ts->set2(f, r.last_seen_us); break;
    default: break;
  }
  return 0;
}

PSI_table_handle *call_table_open(PSI_pos **pos) {
  auto *t = new (std::nothrow) CallTableHandle();
  if (t != nullptr) *pos = reinterpret_cast<PSI_pos *>(&t->pos);
  return reinterpret_cast<PSI_table_handle *>(t);
}

void call_table_close(PSI_table_handle *h) { delete reinterpret_cast<CallTableHandle *>(h); }

PFS_engine_table_share_proxy call_table_share;
PFS_engine_table_share_proxy *call_table_shares[1] = {&call_table_share};
bool call_table_registered = false;

bool register_call_table() {
  call_table_share.m_table_name = "mcp_tool_calls";
  call_table_share.m_table_name_length = sizeof("mcp_tool_calls") - 1;
  call_table_share.m_table_definition =
      "CONNECTION_ID BIGINT UNSIGNED NOT NULL, ACCOUNT VARCHAR(288) NOT NULL, "
      "TOOL VARCHAR(64) NOT NULL, REQUEST_ID VARCHAR(64) NOT NULL, "
      "STATEMENTS BIGINT UNSIGNED NOT NULL, ERRORS BIGINT UNSIGNED NOT NULL, "
      "DENIED BIGINT UNSIGNED NOT NULL, LATENCY_US BIGINT UNSIGNED NOT NULL, "
      "FIRST_SEEN TIMESTAMP(6) NOT NULL, LAST_SEEN TIMESTAMP(6) NOT NULL";
  call_table_share.m_ref_length = sizeof(size_t);
  call_table_share.m_acl = READONLY;
  call_table_share.get_row_count = call_table_row_count;
  call_table_share.delete_all_rows = nullptr;
  call_table_share.m_proxy_engine_table = {.rnd_next = call_table_rnd_next,
                                           .rnd_init = call_table_rnd_init,
                                           .rnd_pos = call_table_rnd_pos,
                                           .index_init = nullptr,
                                           .index_read = nullptr,
                                           .index_next = nullptr,
                                           .read_column_value = call_table_read_column,
                                           .reset_position = call_table_reset_position,
                                           .write_column_value = nullptr,
                                           .write_row_values = nullptr,
                                           .update_column_value = nullptr,
                                           .update_row_values = nullptr,
                                           .delete_row_values = nullptr,
                                           .open_table = call_table_open,
                                           .close_table = call_table_close};
  if (mysql_service_pfs_plugin_table_v1->add_tables(call_table_shares, 1)) return true;
  call_table_registered = true;
  return false;
}

// Returns true if the table could not be removed (the library must then stay loaded).
bool unregister_call_table() {
  if (!call_table_registered) return false;
  if (mysql_service_pfs_plugin_table_v1->delete_tables(call_table_shares, 1)) return true;
  call_table_registered = false;
  return false;
}

// Records the start of a top-level statement of an MCP session: a labeled statement
// opens a new call row (or continues the current one, same request id).
void track_statement_start(SessionState *state, unsigned long long connection_id,
                           const char *query, size_t len) {
  std::string tool, req;
  if (!mcp_guard::parse_call_label(query, len, &tool, &req)) {
    state->in_call_statement = false;
    return;
  }
  if (req != state->call_req || state->call_seq == 0) {
    state->call_seq = call_log.start(connection_id, state->account, tool, req);
    state->call_tool = tool;
    state->call_req = req;
  }
  state->in_call_statement = true;
  state->statement_start = std::chrono::steady_clock::now();
  const unsigned long long now = now_us();
  call_log.update(state->call_seq, [&](CallRecord &r) {
    ++r.statements;
    r.last_seen_us = now;
  });
}

void track_statement_end(SessionState *state, int status) {
  if (!state->in_call_statement) return;
  state->in_call_statement = false;
  const auto took = std::chrono::steady_clock::now() - state->statement_start;
  const unsigned long long us = static_cast<unsigned long long>(
      std::chrono::duration_cast<std::chrono::microseconds>(took).count());
  const unsigned long long now = now_us();
  call_log.update(state->call_seq, [&](CallRecord &r) {
    r.latency_us += us;
    if (status != 0) ++r.errors;
    r.last_seen_us = now;
  });
}

// The account of the session on thd, as priv_user@priv_host.
std::string session_account(MYSQL_THD thd) {
  Security_context_handle ctx = nullptr;
  if (mysql_service_mysql_thd_security_context->get(thd, &ctx) || ctx == nullptr) return "";
  MYSQL_LEX_CSTRING user{nullptr, 0}, host{nullptr, 0};
  mysql_service_mysql_security_context_options->get(ctx, "priv_user", &user);
  mysql_service_mysql_security_context_options->get(ctx, "priv_host", &host);
  std::string out(user.str ? user.str : "", user.str ? user.length : 0);
  out += "@";
  out.append(host.str ? host.str : "", host.str ? host.length : 0);
  return out;
}

bool session_schema(MYSQL_THD thd, std::string *schema) {
  my_h_string value = nullptr;
  if (mysql_service_mysql_thd_attributes->get(thd, "schema", &value) || value == nullptr)
    return false;
  char buffer[321] = {0};
  const bool failed = mysql_service_mysql_string_converter->convert_to_buffer(
      value, buffer, sizeof(buffer) - 1, "utf8mb4");
  mysql_service_mysql_string_factory->destroy(value);
  if (failed) return false;
  schema->assign(buffer);
  return true;
}

// Session character_set_client name: THD::charset() is variables.character_set_client
// (sql_class.h) and the "query_charset" THD attribute writes a mysql_cstring_with_length
// struct pointing at cs->csname (static storage — do NOT call string_factory->destroy).
bool session_client_charset(MYSQL_THD thd, std::string *charset) {
  mysql_cstring_with_length value{nullptr, 0};
  if (thd == nullptr ||
      mysql_service_mysql_thd_attributes->get(thd, "query_charset", &value) ||
      value.str == nullptr || value.length == 0)
    return false;
  charset->assign(value.str, value.length);
  return true;
}

// True when the statement on thd runs under a binary-protocol COM_STMT_EXECUTE, i.e. its
// text is that of a prepared statement. The "command" THD attribute is the name of the
// client command being served (get_server_command_string: "Execute" for
// COM_STMT_EXECUTE; static storage, as query_charset above). Fail closed: an attribute
// that cannot be read counts as a prepared execution.
bool runs_under_stmt_execute(MYSQL_THD thd) {
  mysql_cstring_with_length value{nullptr, 0};
  if (thd == nullptr || mysql_service_mysql_thd_attributes->get(thd, "command", &value) ||
      value.str == nullptr)
    return true;
  return std::string_view(value.str, value.length) == "Execute";
}

// Emits a refusal as an audit message (MYSQL_AUDIT_MESSAGE_INTERNAL, component
// "mcp_guard", producer "component_mcp_guard"), for audit log consumers.
void audit_denial(const char *option, unsigned long long connection_id, const SessionState *state,
                  const std::string &what) {
  auto str = [](const char *k, const std::string &v) {
    mysql_event_message_key_value_t kv;
    kv.key = {k, std::strlen(k)};
    kv.value_type = MYSQL_AUDIT_MESSAGE_VALUE_TYPE_STR;
    kv.value.str = {v.c_str(), v.size()};
    return kv;
  };
  const std::string opt = option;
  const bool call = state != nullptr && state->in_call_statement;
  mysql_event_message_key_value_t kvs[5];
  size_t n = 0;
  kvs[n++] = str("option", opt);
  kvs[n].key = {"connection_id", sizeof("connection_id") - 1};
  kvs[n].value_type = MYSQL_AUDIT_MESSAGE_VALUE_TYPE_NUM;
  kvs[n++].value.num = static_cast<long long>(connection_id);
  kvs[n++] = str("statement", what);
  if (call) {
    kvs[n++] = str("tool", state->call_tool);
    kvs[n++] = str("request_id", state->call_req);
  }
  static const char kComponent[] = "mcp_guard";
  static const char kProducer[] = "component_mcp_guard";
  static const char kMessage[] = "refused";
  mysql_service_mysql_audit_api_message->emit(MYSQL_AUDIT_MESSAGE_INTERNAL, kComponent,
                                              sizeof(kComponent) - 1, kProducer,
                                              sizeof(kProducer) - 1, kMessage,
                                              sizeof(kMessage) - 1, kvs, n);
}

// Writes a refusal to the error log, at most kLogBurst lines per minute; the number left
// out is reported with the next line after the minute.
constexpr int kLogBurst = 10;
std::mutex log_mutex;
std::chrono::steady_clock::time_point log_window_start;
int log_window_count = 0;
long long log_suppressed = 0;

// reason: why, when the option's name does not say it (a charset or size refusal is
// reported under the first text check in effect); nullptr otherwise.
void log_denial(const char *option, unsigned long long connection_id, std::string_view what,
                const char *reason = nullptr) {
  if (!opt_log_denials || log_bi == nullptr) return;
  long long suppressed = 0;
  {
    std::lock_guard<std::mutex> lock(log_mutex);
    const auto now = std::chrono::steady_clock::now();
    if (now - log_window_start >= std::chrono::minutes(1)) {
      suppressed = log_suppressed;
      log_suppressed = 0;
      log_window_start = now;
      log_window_count = 0;
    }
    if (log_window_count >= kLogBurst) {
      ++log_suppressed;
      return;
    }
    ++log_window_count;
  }
  if (suppressed > 0)
    LogEvent()
        .type(LOG_TYPE_ERROR)
        .prio(WARNING_LEVEL)
        .errcode(kErLogPrintfMsg)
        .subsys("mcp_guard")
        .component("component: mcp_guard")
        .message("mcp_guard: %lld more MCP refusals in the last minute were not logged", suppressed);
  const std::string shown = mcp_guard::redact_for_log(what.data(), what.size());
  LogEvent()
      .type(LOG_TYPE_ERROR)
      .prio(WARNING_LEVEL)
      .errcode(kErLogPrintfMsg)
      .subsys("mcp_guard")
      .component("component: mcp_guard")
      .message("mcp_guard: refused by %s%s%s%s: MCP connection %llu: %s", option,
               reason != nullptr ? " (" : "", reason != nullptr ? reason : "",
               reason != nullptr ? ")" : "", connection_id, shown.c_str());
}

bool deny(const char *option, std::atomic<long long> &counter, unsigned long long connection_id,
          std::string_view what, SessionState *state = nullptr, const char *reason = nullptr) {
  ++counter;
  log_denial(option, connection_id, what, reason);
  audit_denial(option, connection_id, state, mcp_guard::redact_for_log(what.data(), what.size()));
  if (state != nullptr && state->in_call_statement)
    call_log.update(state->call_seq, [](CallRecord &r) { ++r.denied; });
  mysql_error_service_emit_printf(mysql_service_mysql_runtime_error, kErOptionPreventsStatement,
                                  0, option);
  return true;
}

// Sets the session's max_execution_time to mcp.max_execution_time_ms when the setting
// differs from what was last applied to this session: at connect, and at the next
// statement after an administrator changes it. Between changes the session may lower
// its own value (and cannot raise it). When the setting goes back to 0 the session
// value is left as it is.
my_h_string max_execution_time_name = nullptr;

void apply_time_limit(MYSQL_THD thd, SessionState *state,
                      unsigned long limit = opt_max_execution_time_ms) {
#ifdef MCP_GUARD_READS_SESSION_VARIABLES
  // Read the session's value. The guard's own last value (applied_time_limit) follows a changed
  // floor, up or down; a value the session lowered itself below it stays; 0 (never set, or
  // reset by COM_RESET_CONNECTION) or a value above the floor is replaced by the floor.
  if (state == nullptr) return;
  if (limit == 0) {
    // No floor: the session's value is its own from now on (the guard's is forgotten, so a
    // later explicit value equal to it is not taken for the guard's when a floor returns).
    state->applied_time_limit = kTimeLimitNotApplied;
    return;
  }
  if (max_execution_time_name == nullptr) return;
  char buf[32];
  char *val = buf;
  size_t len = sizeof(buf) - 1;
  if (!mysql_service_mysql_system_variable_reader->get(thd, "SESSION", "mysql_server",
                                                       "max_execution_time",
                                                       reinterpret_cast<void **>(&val), &len)) {
    const unsigned long current = std::strtoul(std::string(val, len).c_str(), nullptr, 10);
    const bool guard_value = current == state->applied_time_limit;
    if (current != 0 && current <= limit && !(guard_value && current != limit)) {
      // The session's own value: forget the guard's, so a later explicit value equal to it is
      // not taken for the guard's.
      if (!guard_value) state->applied_time_limit = kTimeLimitNotApplied;
      return;
    }
  }
  state->applied_time_limit = limit;
  mysql_service_mysql_system_variable_update_integer->set_unsigned(
      thd, "SESSION", nullptr, max_execution_time_name, limit);
#else
  if (state == nullptr || limit == state->applied_time_limit) return;
  state->applied_time_limit = limit;
  if (limit == 0 || max_execution_time_name == nullptr) return;
  mysql_service_mysql_system_variable_update_integer->set_unsigned(
      thd, "SESSION", nullptr, max_execution_time_name, limit);
#endif
}

// The MCP session state of thd, classifying a session that has not been classified yet
// (no connection event: a command-service "local" session, possibly impersonating an
// account) from its grants. failed is set if an MCP session could not be marked; the
// caller then refuses the statement, so it is never run unguarded.
SessionState *classify(MYSQL_THD thd, bool *failed) {
  *failed = false;
  if (thd == nullptr || session_slot == nullptr) return nullptr;
  SessionState *state = raw_session_state(thd);
  if (state == kNotMcp) return nullptr;
  if (state != nullptr) return state;
  const bool mcp = thd_has_grant(thd, kMcpUser) && !thd_has_grant(thd, kMcpAdmin);
  if (mark_session(thd, mcp)) {
    *failed = mcp;
    return nullptr;
  }
  state = session_state(thd);
  if (state != nullptr) {
    state->account = session_account(thd);
    apply_time_limit(thd, state);
  }
  return state;
}

}  // namespace

// ----- Event tracking -----------------------------------------------------------------

namespace Event_tracking_implementation {

// Connection events: decide (and on change-user re-decide) whether this is an MCP session.
mysql_event_tracking_connection_subclass_t
    Event_tracking_connection_implementation::filtered_sub_events =
        EVENT_TRACKING_CONNECTION_PRE_AUTHENTICATE;

bool Event_tracking_connection_implementation::callback(
    const mysql_event_tracking_connection_data *data) {
  MYSQL_THD thd = current_thd_or_null();
  if (thd == nullptr) return false;
  switch (data->event_subclass) {
    case EVENT_TRACKING_CONNECTION_CONNECT:
    case EVENT_TRACKING_CONNECTION_CHANGE_USER: {
      if (data->status != 0) return false;  // failed login: nothing to track
      const bool mcp = thd_has_grant(thd, kMcpUser) && !thd_has_grant(thd, kMcpAdmin);
      // F5: the watchdog's internal kill session is exempt from the admission switch;
      // ordinary MCP sessions are refused exactly as before.
      if (mcp && !opt_enabled && !tls_watchdog_internal) {
        mark_session(thd, false);  // refused: no disconnect event follows
        return deny("mcp.enabled", statements_denied, data->connection_id, "connection refused");
      }
      if (mark_session(thd, mcp))  // could not mark an MCP session: fail closed
        return deny("mcp_guard", statements_denied, data->connection_id,
                    "connection refused: session state unavailable");
      if (mcp) {
        SessionState *state = session_state(thd);
        // COM_CHANGE_USER resets session variables: apply the limit again.
        if (state != nullptr && data->event_subclass == EVENT_TRACKING_CONNECTION_CHANGE_USER) {
          state->applied_time_limit = kTimeLimitNotApplied;
          state->call_seq = 0;  // a new account starts new tool calls
          state->call_req.clear();
          // Change-user happens between statements, and discards the session's prepared
          // statements (THD::cleanup_connection), so the charset history starts again
          // with the charset the next statement is seen under.
          unwatch(state, data->connection_id);
          state->nesting = 0;
          state->execute_pending = false;
          state->had_non_utf8_charset = false;
          state->had_unmeasured_charset = false;
        }
        if (state != nullptr) state->account = session_account(thd);
        apply_time_limit(thd, state);
      }
      return false;
    }
    case EVENT_TRACKING_CONNECTION_DISCONNECT:
      mark_session(thd, false);
      return false;
    default:
      return false;
  }
}

#ifndef MCP_GUARD_READS_SESSION_VARIABLES
// Command events: COM_RESET_CONNECTION resets session variables (raising no connection
// event), so the time limit is applied again at the next statement.
mysql_event_tracking_command_subclass_t Event_tracking_command_implementation::filtered_sub_events =
    EVENT_TRACKING_COMMAND_START;

bool Event_tracking_command_implementation::callback(
    const mysql_event_tracking_command_data *data) {
  if (data->status != 0) return false;
  static constexpr std::string_view kReset = "Reset Connection";
  const std::string_view command(data->command.str ? data->command.str : "",
                                 data->command.str ? data->command.length : 0);
  if (command != kReset) return false;  // cheap check first: command events are frequent
  SessionState *state = session_state(current_thd_or_null());
  if (state != nullptr) state->applied_time_limit = kTimeLimitNotApplied;
  return false;
}
#endif

// Global variable events: SET GLOBAL / SET PERSIST of mcp.* needs MCP_ADMIN, on top of
// the SYSTEM_VARIABLES_ADMIN the server requires. Only a client's SET statement
// (sql_command "set_option") is checked: the server applies persisted values through the
// same path at startup and at INSTALL COMPONENT, with a bootstrap account that has no
// MCP_ADMIN, and those values were checked when they were persisted.
mysql_event_tracking_global_variable_subclass_t
    Event_tracking_global_variable_implementation::filtered_sub_events =
        EVENT_TRACKING_GLOBAL_VARIABLE_GET;

bool Event_tracking_global_variable_implementation::callback(
    const mysql_event_tracking_global_variable_data *data) {
  if (data->event_subclass != EVENT_TRACKING_GLOBAL_VARIABLE_SET) return false;
  const std::string_view name(data->variable_name.str ? data->variable_name.str : "",
                              data->variable_name.str ? data->variable_name.length : 0);
  if (name.size() < 4 || !mcp_guard::ieq(name.substr(0, 4), "mcp.")) return false;
  if (data->sql_command == nullptr || std::strcmp(data->sql_command, "set_option") != 0)
    return false;
  MYSQL_THD thd = current_thd_or_null();
  if (thd != nullptr && thd_has_grant(thd, kMcpAdmin)) return false;
  mysql_error_service_emit_printf(mysql_service_mysql_runtime_error, kErSpecificAccessDenied,
                                  0, kMcpAdmin);
  return true;
}

// Query events: statements, including those nested in stored programs and those run by
// EXECUTE, which raise their own event with their own sql_command.
mysql_event_tracking_query_subclass_t Event_tracking_query_implementation::filtered_sub_events =
    EVENT_TRACKING_QUERY_NESTED_STATUS_END;

bool Event_tracking_query_implementation::callback(const mysql_event_tracking_query_data *data) {
  MYSQL_THD thd = current_thd_or_null();
  // Watchdog kill session: the statement's session must be exactly the registered
  // account. This runs on the watchdog thread while the KILL QUERY executes — the
  // only point its THD is readable — and refuses the statement at its start, so a
  // grant entry that changed mid-statement cannot make the KILL take effect under
  // another identity. Fail closed: no readable session account, no KILL.
  if (tls_kill_account != nullptr) {
    const std::string acct = thd == nullptr ? std::string() : session_account(thd);
    if (acct != *tls_kill_account) {
      tls_kill_identity_rejected = true;
      mysql_error_service_emit_printf(mysql_service_mysql_runtime_error,
                                       kErOptionPreventsStatement, 0, "mcp_guard");
      return true;
    }
  }
  bool failed = false;
  SessionState *state = classify(thd, &failed);
  if (failed)
    return deny("mcp_guard", statements_denied, data->connection_id,
                "statement refused: session state unavailable");
  if (state == nullptr) return false;
  if (data->event_subclass == EVENT_TRACKING_QUERY_STATUS_END) {
#ifdef MCP_GUARD_TEST_HOOKS
    if (opt_test_drop_statement_end) return false;  // as if the server had raised none
#endif
    // Only the outermost statement's end removes the watchdog ticket: an EXECUTE raises
    // a top-level start and end for itself (nested ones inside a stored program) and a
    // top-level pair for the prepared statement it runs; the inner pair must not
    // unregister the outer's deadline while the outer statement is still running.
    if (state->nesting > 0) --state->nesting;
    if (state->nesting == 0) {
      unwatch(state, data->connection_id);
      state->execute_pending = false;
    } else if (execution_is_run_again(data->status)) {
      // The prepared statement of an EXECUTE that is still open ended with an error
      // after which the server runs it again: another top-level start follows inside
      // the open statement. Taking that one for a new client statement dropped the
      // outer statement's ticket, and the rest of a CALL then ran unwatched. Armed by
      // such an end only, and used up by the one start it is for, as the EXECUTE's own
      // is: a lost end still heals at the session's next statement but one.
      state->execute_pending = true;
    }
    track_statement_end(state, data->status);  // performance_schema.mcp_tool_calls
    return false;
  }
  const char *cmd = data->sql_command ? data->sql_command : "";
  const char *query = data->query.str ? data->query.str : "";
  const size_t len = data->query.str ? data->query.length : 0;
  const bool top_level_event = data->event_subclass == EVENT_TRACKING_QUERY_START;
  // The policy this statement is checked against, read once: an administrator can change
  // any of it while the checks run. Read twice, an option turned on in between found
  // the statement's readings not made (they are made only when a text check is in
  // effect) and its check passed over nothing.
  const bool read_only = opt_read_only;
  const bool deny_system_schemas = opt_deny_system_schemas;
  const std::shared_ptr<const AllowedSchemas> allowed = current_allowed_schemas();
  const unsigned long time_floor = opt_max_execution_time_ms;
  // The session's character_set_client, read at every statement start (nested ones too:
  // a stored program runs, and prepares, under the charset it was created with) whatever
  // the policy options are, so that had_non_utf8_charset is a history of the session. A
  // charset changes only through a statement, whose own start event still shows the old
  // one, or through COM_CHANGE_USER / COM_RESET_CONNECTION, which discard the session's
  // prepared statements; so the charset a top-level PREPARE (SQL or COM_STMT_PREPARE) was
  // lexed under is seen at a neighbouring statement even though the PREPARE event itself
  // does not show it (event_hides_client_charset) or does not exist. Not covered:
  //  - a statement prepared by a stored program that runs nothing else under its
  //    charset (the program is a PREPARE alone, or ends with SET NAMES and PREPARE). An
  //    MCP session can only reach such a program with mcp.read_only off, where a stored
  //    function already reads past the schema rules (docs, Limits);
  //  - a session that was connected, and prepared statements, before INSTALL COMPONENT
  //    (its history is unknown; nothing guarded it then).
  std::string client_charset;
  const bool charset_known = session_client_charset(thd, &client_charset);
  if (!charset_known ||
      (!mcp_guard::charset_is_utf8(client_charset) &&
       !mcp_guard::event_hides_client_charset(cmd, client_charset, query, len)))
    state->had_non_utf8_charset = true;
  if (!charset_known || mcp_guard::charset_unmeasured(client_charset))
    state->had_unmeasured_charset = true;
  // True when this event's text is (or, fail closed, may be) that of a prepared statement
  // being executed. The server shows the guard such text in three ways, none of them at
  // PREPARE (checked against 8.4.11, 9.7.2 and 26.10.0, sql_prepare.cc and sql_parse.cc):
  //  - SQL PREPARE s FROM ... : one event for the PREPARE statement itself (sql_command
  //    prepare, its own text; the prepared text is not in it when it comes from a
  //    user variable). The prepared statement is parsed without a query event.
  //  - SQL EXECUTE s: an event for the EXECUTE (execute, top-level, or nested in a
  //    stored program), then Prepared_statement::execute() makes the stored text the
  //    session's query and calls mysql_execute_command(thd, true): a TOP-LEVEL start/end
  //    pair inside the open EXECUTE, with the prepared statement's own sql_command and
  //    its text (parameter values written into it).
  //  - Binary protocol: COM_STMT_PREPARE raises no query event. COM_STMT_EXECUTE runs the
  //    same Prepared_statement::execute(): one top-level pair with the stored text, and
  //    nothing that marks it in the event; the session's command is then "Execute".
  bool prepared_text = false;
  if (top_level_event) {
    ++statements_total;
    // The nesting count and the watchdog ticket assume every accepted start is followed
    // by its end. It is not: no STATUS_END is raised when another audit consumer refuses
    // the same start event after the guard accepted it, nor on the server's early
    // returns between the two (mysql_execute_command). So the count is healed here
    // rather than trusted. A top-level start can only arrive inside an open statement
    // as the prepared statement of an EXECUTE that is pending, for its first execution
    // or for one the server repeats (statements of a stored program raise nested
    // events); any other one begins a new client statement, so
    // whatever is still open has lost its end: forget it and drop its ticket, which
    // would otherwise keep sending KILL QUERY to this connection every 5 s, with every
    // later statement counted as nested and never registered.
    // Left over: when the start that lost its end was an EXECUTE's own, the next
    // statement is taken for its prepared statement once (it runs under the old
    // deadline, so it can only be stopped early, and is checked as prepared text); the
    // statement after that heals.
    const bool inside_open = state->nesting > 0;
    if (inside_open) prepared_text = true;  // fail closed, also for the left-over case
    if (!(inside_open && state->execute_pending)) {
      unwatch(state, data->connection_id);  // no-op for ticket 0
      state->nesting = 0;
    }
    state->execute_pending = false;
    ++state->nesting;
    apply_time_limit(thd, state, time_floor);  // picks up a changed mcp.max_execution_time_ms
    track_statement_start(state, data->connection_id, query, len);
  }
  const std::string_view text(query, len);
  // A statement refused at its start raises no STATUS_END event: end it here.
  const auto refuse = [&](const char *option, const char *reason = nullptr) {
    const bool r = deny(option, statements_denied, data->connection_id, text, state, reason);
    if (top_level_event) {
      track_statement_end(state, 1);
      if (state->nesting > 0) --state->nesting;  // no STATUS_END follows a refusal
    }
    return r;
  };
  // The KILL QUERY of an earlier statement of this session may still arrive (see
  // SessionState::late_kill_ticket): it would interrupt this statement, which is within
  // its own time. Refused, by name, until that KILL has returned.
  if (top_level_event && state->late_kill_ticket != 0) {
    if (statement_watchdog.landing(state->late_kill_ticket))
      return refuse("mcp.max_execution_time_ms",
                    "the KILL QUERY of an earlier statement of this session, which ran "
                    "past the limit, has not returned yet; try again");
    state->late_kill_ticket = 0;
  }
  // F5: the watchdog's internal kill session runs its KILL QUERY even while admission
  // is closed; the identity gate above is unaffected and still runs first.
  if (!opt_enabled && !tls_watchdog_internal) return refuse("mcp.enabled");
  // Every check below reads the statement text byte-wise, so each of them depends on the
  // text being lexed by the server the way the scan reads it. The charset checks therefore
  // come first and apply whenever ANY text check is in effect, not only under
  // mcp.read_only or mcp.deny_system_schemas: with both off, the subquery scan of
  // mcp.allowed_schemas (hides_table_reads) and the time floor (time_limit_violation)
  // were open to the same latin1 0xA0 trick ("(<A0>SELECT" is a subquery on the server,
  // "max_execution_time<A0>=0" an assignment). The refusal names the first option in
  // effect, in the order the checks run.
  const char *scan_option =
      read_only ? "mcp.read_only"
      : deny_system_schemas ? "mcp.deny_system_schemas"
      : allowed->restrict ? "mcp.allowed_schemas"
      : time_floor != 0 ? "mcp.max_execution_time_ms"
      : nullptr;
  // The charset the text is read under. For a PREPARE the server shows its own rewrite,
  // "PREPARE <name> FROM ...", and reports "binary" (event_hides_client_charset). That
  // text was never lexed, by anything: it is the statement name as the server stores
  // identifiers, in utf8 (sql_yacc.yy IDENT_sys converts it from the client charset;
  // sql_rewrite.cc Rewriter_prepare appends it as it is), between two ASCII constants.
  // Read under the binary rule (bytes 0x00-0x7E only), PREPARE café FROM '...' was
  // refused for a utf8mb4 client. It is read as utf8 instead, in a session that has
  // only been seen under utf8; one that has had another charset keeps the binary rule
  // (as its prepared text does, prepared_text_scan_unsafe). The charset the PREPARE
  // really came under is not known here, and it does not have to be: a PREPARE
  // evaluates no expression and names no table, so no check below admits anything on
  // the strength of this text, and the text the session prepares is checked when it is
  // executed, against the session's charset history (had_non_utf8_charset, sampled
  // above at the statements around this one). A client of another charset is refused
  // there, and at every statement that does show its charset.
  const std::string_view scan_charset =
      !state->had_non_utf8_charset &&
              mcp_guard::event_hides_client_charset(cmd, client_charset, query, len)
          ? std::string_view("utf8mb3")
          : std::string_view(client_charset);
  if (scan_option != nullptr) {
    // Prepared text was lexed with the charset in effect at PREPARE, which need not be
    // the current one the checks below go by (PREPARE under gbk from a user variable,
    // SET NAMES utf8mb4, EXECUTE). Refused when it holds non-ASCII bytes and the session
    // has had a non-utf8 charset; see mcp_guard::prepared_text_scan_unsafe.
    if (mcp_guard::prepared_text_scan_unsafe(state->had_non_utf8_charset, query, len,
                                             state->had_unmeasured_charset) &&
        (prepared_text || runs_under_stmt_execute(thd)))
      return refuse(scan_option,
                    "prepared text with non-ASCII bytes in a session that ran statements "
                    "under another character set than utf8mb4; a stored routine runs "
                    "under the character set it was created with, so re-create it, or "
                    "re-import mysql_mcp.sql for the tool pack, under utf8mb4");
    if (!charset_known) return refuse(scan_option);
    // MCP clients talk utf8mb4 only: a statement the client sends under any other
    // charset is refused, but for SET NAMES utf8mb4 (mcp_guard::client_charset_refused).
    // A client statement is a top-level one that is not prepared text; the stored text
    // of an EXECUTE inside a stored program is top-level too but runs under the
    // program's creation charset, like the program's other statements, and gets the
    // measured-charset rule below with them. The watchdog's own kill session sends fixed
    // ASCII text under whatever the server's default client charset is.
    if (top_level_event && !prepared_text && !tls_watchdog_internal &&
        mcp_guard::client_charset_refused(scan_charset, query, len))
      return refuse(scan_option, "the client character set is not utf8mb4");
    if (mcp_guard::charset_text_scan_unsafe(scan_charset, query, len))
      return refuse(scan_option,
                    "non-ASCII text in a statement that runs under another character set "
                    "than utf8mb4");
    // The scans below cost time and memory in proportion to the text, in this callback,
    // where neither the watchdog nor KILL QUERY reaches.
    if (mcp_guard::statement_too_long_to_scan(len))
      return refuse(scan_option, "statement longer than 1 MiB");
  }
  // One set of readings (quoting modes) of the text for all the checks below.
  const mcp_guard::Readings readings =
      scan_option != nullptr ? mcp_guard::read_statement(query, len, running_version_id)
                             : mcp_guard::Readings{};
  if (read_only) {
    const char *why = mcp_guard::read_only_violation(cmd, query, len, readings, scan_charset);
    if (why != nullptr) return refuse(why);
  }
  if (deny_system_schemas) {
    std::string schema;
    const bool schema_known = session_schema(thd, &schema);
    // Performance Schema raises no table access event either: refused while it is the
    // current schema, and by name outside the allow-list.
    if (mcp_guard::reads_pfs_history(cmd, query, len, readings, schema, schema_known))
      return refuse("mcp.deny_system_schemas");
    // sys: views and routines over Performance Schema, which raise no table access event.
    if (mcp_guard::uses_sys_schema(cmd, query, len, readings, schema, schema_known))
      return refuse("mcp.deny_system_schemas");
  }
  // Table reads the schema rules cannot see (no table access event): refused while a rule
  // is in effect.
  if (deny_system_schemas || allowed->restrict) {
    if (mcp_guard::hides_table_reads(cmd, readings))
      return refuse(allowed->restrict ? "mcp.allowed_schemas" : "mcp.deny_system_schemas");
  }
  const char *why = mcp_guard::time_limit_violation(cmd, query, len, time_floor, readings);
  if (why != nullptr) return refuse(why);
  if (top_level_event && state->nesting == 1 && state->watch_ticket == 0)
    // The outermost statement's deadline governs, and only the outermost statement
    // registers: an EXECUTE is followed by a top-level START for the prepared statement;
    // registering that one would overwrite (orphan) the outer's ticket, which then fires
    // at its deadline and re-kills every 5 s forever, killing whatever that session runs
    // next. The matching STATUS_ENDs decrement nesting, and only the outermost one
    // removes the ticket (or the next top-level start, when an end never comes).
    state->watch_ticket =
        statement_watchdog.add(data->connection_id, state->account, time_floor);
  // The admitted statement is an EXECUTE: the next top-level start inside it is the
  // prepared statement it runs.
  if (std::strcmp(cmd, "execute") == 0) state->execute_pending = true;
  return false;
}

// Table access events: writes under read_only (for example from a stored function or a
// trigger), and the schema rules. They carry the exact database and table.
mysql_event_tracking_table_access_subclass_t
    Event_tracking_table_access_implementation::filtered_sub_events = 0;

bool Event_tracking_table_access_implementation::callback(
    const mysql_event_tracking_table_access_data *data) {
  MYSQL_THD thd = current_thd_or_null();
  bool failed = false;
  SessionState *state = classify(thd, &failed);
  if (failed)
    return deny("mcp_guard", table_access_denied, data->connection_id,
                "table access refused: session state unavailable");
  if (state == nullptr) return false;
  const std::string_view db(data->table_database.str ? data->table_database.str : "",
                            data->table_database.str ? data->table_database.length : 0);
  const std::string_view table(data->table_name.str ? data->table_name.str : "",
                               data->table_name.str ? data->table_name.length : 0);
  const bool write = data->event_subclass != EVENT_TRACKING_TABLE_ACCESS_READ;
  // Built only for a refusal: table events are frequent.
  const auto refuse = [&](const char *option) {
    const std::string what =
        std::string(write ? "write " : "read ") + std::string(db) + "." + std::string(table);
    return deny(option, table_access_denied, data->connection_id, what, state);
  };
  if (!opt_enabled) return refuse("mcp.enabled");
  const auto allowed = current_allowed_schemas();
  mcp_guard::TablePolicy policy;
  policy.read_only = opt_read_only;
  policy.deny_system_schemas = opt_deny_system_schemas;
  policy.restrict_schemas = allowed->restrict;
  policy.allowed_schemas = &allowed->names;
  policy.case_insensitive_names = case_insensitive_names;
  const char *why = mcp_guard::table_violation(policy, db, table, write);
  if (why != nullptr) return refuse(why);
  return false;
}

}  // namespace Event_tracking_implementation

// ----- Component lifecycle ------------------------------------------------------------

namespace {

mysql_service_status_t mcp_guard_deinit_paused(bool watchdog_quiet);

// Keeps this library mapped until the process exits, whatever the server unloads: for a
// watchdog thread that has to be left behind inside a kill (StatementWatchdog::abandon).
// The server's dlclose then neither unmaps the code that thread returns into nor runs
// the static destructors under it; a later INSTALL COMPONENT gets the same mapping (and
// so the library file as it was when it was first loaded, until the server restarts).
bool pin_library() {
  static bool pinned = false;
  if (pinned) return true;
  static const char anchor = 0;  // an address inside this library
  Dl_info info;
  if (dladdr(&anchor, &info) == 0 || info.dli_fname == nullptr) return false;
  pinned = dlopen(info.dli_fname, RTLD_NOW | RTLD_NODELETE) != nullptr;
  return pinned;
}

// The watchdog is paused first, which waits a bounded time for a kill in flight: on 8.4
// deinit runs under the component registry's write lock, which a kill session needs,
// so the kill may be waiting for this very uninstall and waiting for it without a bound
// would hang the server; see StatementWatchdog::pause().
// A kill that has not returned by then does not fail the deinit. A deinit that fails
// leaves the guard installed in name only: the server takes a component off its event
// channels before it calls deinit and does not put it back when the unload fails (see
// StatementWatchdog::abandon()), so MCP sessions would run unchecked under variables
// that say the guard is on. The same call is the server's shutdown (mysql_dynamic_
// loader_imp::deinit), where a failure is final and the process then exits with the
// watchdog thread alive. Nothing here tells the two apart, and both get the same: the
// library is pinned and the worker abandoned, so the uninstall goes through and the
// thread ends by itself when its kill returns, having sent nothing.
// If the library cannot be pinned the deinit does fail (the thread must not be left in
// code the server is about to unmap); ~StatementWatchdog then covers the process exit.
// A deinit that fails for another reason before the watchdog is stopped leaves it
// running, so it is resumed.
mysql_service_status_t mcp_guard_deinit() {
  const bool quiet = statement_watchdog.pause();
  if (!quiet) {
    if (!pin_library()) return 1;
    if (log_bi != nullptr)
      LogEvent()
          .type(LOG_TYPE_ERROR)
          .prio(WARNING_LEVEL)
          .errcode(kErLogPrintfMsg)
          .subsys("mcp_guard")
          .component("component: mcp_guard")
          .message("mcp_guard: watchdog: a kill session did not return in time at uninstall "
                   "or shutdown; its thread is left to finish (it sends no KILL) and "
                   "component_mcp_guard.so stays mapped until the server exits");
  }
  const mysql_service_status_t r = mcp_guard_deinit_paused(quiet);
  if (r != 0 && quiet) statement_watchdog.resume();
  return r;
}

mysql_service_status_t mcp_guard_deinit_paused(bool watchdog_quiet) {
  // Variables first: if one cannot be unregistered the library stays loaded (its update
  // callback is still referenced), so keep everything else, including the session marker
  // the event callbacks enforce with, in place and fail.
  if (unregister_sysvars()) return 1;
  if (unregister_call_table()) return 1;  // its callbacks are in this library
  call_log.resize(0);
  bool failed = false;
  if (status_registered) {
    if (mysql_service_status_variable_registration->unregister_variable(status_vars))
      failed = true;
    else
      status_registered = false;
  }
  if (session_slot != nullptr) {
    if (mysql_service_mysql_thd_store->unregister_slot(session_slot))
      failed = true;
    else {
      session_slot = nullptr;
      if (watchdog_quiet)
        statement_watchdog.stop();
      else
        statement_watchdog.abandon();
    }
  }
  if (unregister_privileges()) failed = true;
  if (max_execution_time_name != nullptr) {
    mysql_service_mysql_string_factory->destroy(max_execution_time_name);
    max_execution_time_name = nullptr;
  }
  return failed ? 1 : 0;
}

mysql_service_status_t mcp_guard_init() {
  log_bi = mysql_service_log_builtins;
  log_bs = mysql_service_log_builtins_string;
  static const char kName[] = "max_execution_time";
  if (mysql_service_mysql_string_converter->convert_from_buffer(
          &max_execution_time_name, kName, sizeof(kName) - 1, "latin1"))
    max_execution_time_name = nullptr;
  if (register_privileges() ||
      mysql_service_mysql_thd_store->register_slot("component_mcp_guard", free_session_slot,
                                                   &session_slot) ||
      register_sysvars() ||
      mysql_service_status_variable_registration->register_variable(status_vars)) {
    mcp_guard_deinit();
    return 1;
  }
  status_registered = true;
  call_log.resize(opt_tool_calls_history_size);
  if (register_call_table()) {
    mcp_guard_deinit();
    return 1;
  }
  read_lower_case_table_names();
  if (!read_running_server_version_id()) {
    mcp_guard_deinit();
    return 1;
  }
  if (!statement_watchdog.start()) {
    // The watchdog thread could not be created: fail the component's init cleanly rather
    // than let std::thread's exception escape into mysqld.
    mcp_guard_deinit();
    return 1;
  }
  return 0;
}

}  // namespace

#ifndef MCP_GUARD_READS_SESSION_VARIABLES
IMPLEMENTS_SERVICE_EVENT_TRACKING_COMMAND(mcp_guard);
#endif
IMPLEMENTS_SERVICE_EVENT_TRACKING_CONNECTION(mcp_guard);
IMPLEMENTS_SERVICE_EVENT_TRACKING_GLOBAL_VARIABLE(mcp_guard);
IMPLEMENTS_SERVICE_EVENT_TRACKING_QUERY(mcp_guard);
IMPLEMENTS_SERVICE_EVENT_TRACKING_TABLE_ACCESS(mcp_guard);

BEGIN_COMPONENT_PROVIDES(mcp_guard)
#ifndef MCP_GUARD_READS_SESSION_VARIABLES
PROVIDES_SERVICE_EVENT_TRACKING_COMMAND(mcp_guard),
#endif
    PROVIDES_SERVICE_EVENT_TRACKING_CONNECTION(mcp_guard),
    PROVIDES_SERVICE_EVENT_TRACKING_GLOBAL_VARIABLE(mcp_guard),
    PROVIDES_SERVICE_EVENT_TRACKING_QUERY(mcp_guard),
    PROVIDES_SERVICE_EVENT_TRACKING_TABLE_ACCESS(mcp_guard), END_COMPONENT_PROVIDES();

BEGIN_COMPONENT_REQUIRES(mcp_guard)
REQUIRES_SERVICE(dynamic_privilege_register), REQUIRES_SERVICE(global_grants_check),
    REQUIRES_SERVICE(reference_caching_channel),
    REQUIRES_SERVICE(mysql_current_thread_reader), REQUIRES_SERVICE(mysql_command_factory),
    REQUIRES_SERVICE(mysql_command_options), REQUIRES_SERVICE(mysql_command_query),
    REQUIRES_SERVICE(mysql_command_query_result), REQUIRES_SERVICE(mysql_command_field_info),
    REQUIRES_SERVICE(mysql_command_error_info), REQUIRES_SERVICE(mysql_command_thread),
    REQUIRES_SERVICE(mysql_thd_security_context), REQUIRES_SERVICE(mysql_thd_attributes),
    REQUIRES_SERVICE(mysql_thd_store),
    REQUIRES_SERVICE(component_sys_variable_register),
    REQUIRES_SERVICE(component_sys_variable_unregister),
    REQUIRES_SERVICE(status_variable_registration), REQUIRES_SERVICE(mysql_runtime_error),
    REQUIRES_SERVICE(mysql_system_variable_update_integer),
#ifdef MCP_GUARD_READS_SESSION_VARIABLES
    REQUIRES_SERVICE(mysql_system_variable_reader),
#endif
    REQUIRES_SERVICE(mysql_string_factory), REQUIRES_SERVICE(mysql_string_converter),
    REQUIRES_SERVICE(log_builtins), REQUIRES_SERVICE(log_builtins_string),
    REQUIRES_SERVICE(mysql_security_context_options), REQUIRES_SERVICE(mysql_audit_api_message),
    REQUIRES_SERVICE(mysql_audit_api_connection),
    REQUIRES_SERVICE(pfs_plugin_table_v1), REQUIRES_SERVICE(pfs_plugin_column_string_v2),
    REQUIRES_SERVICE(pfs_plugin_column_bigint_v1),
    REQUIRES_SERVICE(pfs_plugin_column_timestamp_v2),
    END_COMPONENT_REQUIRES();

BEGIN_COMPONENT_METADATA(mcp_guard)
METADATA("mysql.author", "askdba"), METADATA("mysql.license", "GPL"),
    METADATA("mcp_guard.phase", "2"), END_COMPONENT_METADATA();

DECLARE_COMPONENT(mcp_guard, "file://component_mcp_guard")
mcp_guard_init, mcp_guard_deinit END_DECLARE_COMPONENT();

DECLARE_LIBRARY_COMPONENTS &COMPONENT_REF(mcp_guard) END_DECLARE_LIBRARY_COMPONENTS
