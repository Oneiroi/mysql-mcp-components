/*
   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License, version 2.0,
   as published by the Free Software Foundation.

   This program is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
   GNU General Public License, version 2.0, for more details.
*/

// Policy decisions of component_mcp_guard, kept free of server headers so they can be
// unit-tested on their own (src/mcp/guard/test_mcp_guard_policy.cc).
//
// Statements are classified by the server's sql_command name (event_tracking_query),
// which is exact. The statement text is scanned as well, for every admitted command
// (any of them can evaluate an expression), for three things: file-reading expressions
// and SELECT ... INTO OUTFILE/DUMPFILE and locking reads; SET GLOBAL/PERSIST (still
// sql_command "set_option"); and CALL, which is allowed only into the mysql_mcp tool
// pack.
// The text is tokenized the way the server reads it: string literals and comments are
// skipped, but the body of an executable comment (/*! ... */) is code.

#ifndef MCP_GUARD_POLICY_H
#define MCP_GUARD_POLICY_H

#include <cctype>
#include <cstddef>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

namespace mcp_guard {

struct Token {
  enum Kind { kWord, kQuotedIdent, kPunct };
  Kind kind;
  std::string text;  // words upper-cased; quoted identifiers as written, unquoted
};

inline bool is_word_char(char c) {
  return std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '$' ||
         c == '@' || (static_cast<unsigned char>(c) >= 0x80);
}

// Tokenizes SQL text: words, `quoted identifiers` and single punctuation characters.
// String literals ('...', "...") and comments (-- , #, /* */, optimizer hints /*+ */) are
// skipped. The body of an executable comment (/*!NNNNN ... */) is tokenized as code.
// backslash_escapes: whether \ escapes the next character in a quoted string, which
// depends on the session's sql_mode (NO_BACKSLASH_ESCAPES) and which the scanner cannot
// see; callers scan both ways (see read_only_violation). ansi_quotes selects "..." as
// quoted identifiers instead of strings for callers that also scan that SQL mode.
inline std::vector<Token> tokenize(const char *s, size_t n, bool backslash_escapes = true,
                                   bool ansi_quotes = false) {
  std::vector<Token> out;
  size_t i = 0;
  bool in_exec_comment = false;
  while (i < n) {
    const char c = s[i];
    if (std::isspace(static_cast<unsigned char>(c))) {
      ++i;
      continue;
    }
    if (in_exec_comment && c == '*' && i + 1 < n && s[i + 1] == '/') {
      in_exec_comment = false;
      i += 2;
      continue;
    }
    if (c == '/' && i + 1 < n && s[i + 1] == '*') {
      // /*! ... */ (MySQL) and /*M! ... */ (MariaDB) are executable comments.
      const bool exec = i + 2 < n && (s[i + 2] == '!' || (s[i + 2] == 'M' && i + 3 < n && s[i + 3] == '!'));
      if (exec && !in_exec_comment) {
        in_exec_comment = true;
        i += s[i + 2] == '!' ? 3 : 4;
        while (i < n && std::isdigit(static_cast<unsigned char>(s[i]))) ++i;
        continue;
      }
      size_t end = i + 2;
      while (end + 1 < n && !(s[end] == '*' && s[end + 1] == '/')) ++end;
      i = end + 1 < n ? end + 2 : n;
      continue;
    }
    if (c == '#' || (c == '-' && i + 1 < n && s[i + 1] == '-' &&
                     (i + 2 == n || std::isspace(static_cast<unsigned char>(s[i + 2]))))) {
      while (i < n && s[i] != '\n') ++i;
      continue;
    }
    if (c == '\'' || (c == '"' && !ansi_quotes)) {
      const char q = c;
      ++i;
      while (i < n) {
        if (backslash_escapes && s[i] == '\\' && i + 1 < n) {
          i += 2;
        } else if (s[i] == q && i + 1 < n && s[i + 1] == q) {
          i += 2;
        } else if (s[i] == q) {
          ++i;
          break;
        } else {
          ++i;
        }
      }
      continue;
    }
    if (c == '`' || (c == '"' && ansi_quotes)) {
      const char q = c;
      std::string ident;
      ++i;
      while (i < n) {
        if (s[i] == q && i + 1 < n && s[i + 1] == q) {
          ident.push_back(q);
          i += 2;
        } else if (s[i] == q) {
          ++i;
          break;
        } else {
          ident.push_back(s[i++]);
        }
      }
      out.push_back({Token::kQuotedIdent, ident});
      continue;
    }
    if (is_word_char(c)) {
      std::string w;
      while (i < n && is_word_char(s[i])) {
        w.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(s[i]))));
        ++i;
      }
      out.push_back({Token::kWord, w});
      continue;
    }
    out.push_back({Token::kPunct, std::string(1, c)});
    ++i;
  }
  return out;
}

inline bool word_is(const std::vector<Token> &t, size_t i, std::string_view w) {
  return i < t.size() && t[i].kind == Token::kWord && t[i].text == w;
}

inline bool ieq(std::string_view a, std::string_view b) {
  if (a.size() != b.size()) return false;
  for (size_t i = 0; i < a.size(); ++i)
    if (std::tolower(static_cast<unsigned char>(a[i])) !=
        std::tolower(static_cast<unsigned char>(b[i])))
      return false;
  return true;
}

// An expression that reads a server file, or a SELECT that writes a file or takes row locks.
inline bool reads_file_writes_or_locks(const std::vector<Token> &t) {
  for (size_t i = 0; i < t.size(); ++i) {
    // LOAD_FILE is a native function: a backquoted or ANSI-quoted name followed by '('
    // resolves to it too (confirmed on 8.4). A quoted name NOT followed by '(' is a column
    // or table name and reads no file, so the negative control stays allowed.
    if ((t[i].kind == Token::kWord || t[i].kind == Token::kQuotedIdent) &&
        ieq(t[i].text, "LOAD_FILE") && i + 1 < t.size() && t[i + 1].kind == Token::kPunct &&
        t[i + 1].text == "(")
      return true;
    if (word_is(t, i, "INTO") && (word_is(t, i + 1, "OUTFILE") || word_is(t, i + 1, "DUMPFILE")))
      return true;
    if (word_is(t, i, "FOR") && (word_is(t, i + 1, "UPDATE") || word_is(t, i + 1, "SHARE")))
      return true;
    if (word_is(t, i, "LOCK") && word_is(t, i + 1, "IN") && word_is(t, i + 2, "SHARE") &&
        word_is(t, i + 3, "MODE"))
      return true;
  }
  return false;
}

// A SET that changes global or persisted settings (session SET and user variables are fine).
inline bool set_is_global(const std::vector<Token> &t) {
  for (const Token &tok : t) {
    if (tok.kind != Token::kWord) continue;
    if (tok.text == "GLOBAL" || tok.text == "PERSIST" || tok.text == "PERSIST_ONLY" ||
        tok.text == "@@GLOBAL" || tok.text == "@@PERSIST" || tok.text == "@@PERSIST_ONLY")
      return true;
  }
  return false;
}

// CALL mysql_mcp.<routine>(...): a schema-qualified call into the tool pack.
inline bool call_into_tool_pack(const std::vector<Token> &t) {
  return word_is(t, 0, "CALL") && t.size() >= 4 &&
         (t[1].kind == Token::kWord || t[1].kind == Token::kQuotedIdent) &&
         ieq(t[1].text, "mysql_mcp") && t[2].kind == Token::kPunct && t[2].text == "." &&
         (t[3].kind == Token::kWord || t[3].kind == Token::kQuotedIdent);
}

// Statements an MCP session may run under mcp.read_only, by sql_command name. Anything
// not listed (including commands a future server adds) is denied. PREPARE and EXECUTE
// are allowed because the executed statement raises its own event with its own command.
inline bool read_only_command(std::string_view cmd) {
  if (cmd.substr(0, 5) == "show_") return true;
  static constexpr std::string_view kAllowed[] = {
      "select",       "set_option",         "do",
      "change_db",    "call",               "prepare",
      "execute",      "deallocate_prepare", "empty_query",
      "help",         "begin",              "commit",
      "rollback",     "savepoint",          "release_savepoint",
      "rollback_to_savepoint", "signal",    "resignal",
      "get_diagnostics", "check",           "checksum",
      "kill",         "unlock_tables",      "explain_other",
      "ha_open",      "ha_read",            "ha_close",
  };
  for (std::string_view a : kAllowed)
    if (cmd == a) return true;
  return false;
}

// A subquery: every subquery is parenthesized, "(" followed by SELECT, TABLE, VALUES or WITH.
inline bool has_subquery(const std::vector<Token> &t) {
  for (size_t i = 0; i + 1 < t.size(); ++i)
    if (t[i].kind == Token::kPunct && t[i].text == "(" &&
        (word_is(t, i + 1, "SELECT") || word_is(t, i + 1, "TABLE") ||
         word_is(t, i + 1, "VALUES") || word_is(t, i + 1, "WITH")))
      return true;
  return false;
}

// Statements that read tables without the table access events the schema rules
// (mcp.allowed_schemas, mcp.deny_system_schemas) are enforced on: the server raises them
// only for SELECT, data changes, ANALYZE and HANDLER READ. So a subquery in SET, DO, a CALL
// argument or SHOW ... WHERE reads any table unseen, as do CHECK TABLE and CHECKSUM TABLE.
// Under the schema rules such statements are refused (scanned in both quoting modes).
inline bool hides_table_reads(std::string_view cmd, const char *query, size_t len) {
  if (cmd == "check" || cmd == "checksum") return true;
  if (cmd != "set_option" && cmd != "do" && cmd != "call" && cmd.substr(0, 5) != "show_")
    return false;
  for (bool escapes : {true, false})
    if (has_subquery(tokenize(query, len, escapes))) return true;
  return false;
}

// Returns the option that denies the statement under mcp.read_only, or nullptr.
// Where a quoted string ends depends on sql_mode (NO_BACKSLASH_ESCAPES, ANSI_QUOTES), which
// a session may change. The text is therefore scanned both with and without backslash
// escapes, and both with and without ANSI_QUOTES ("..." a string or an identifier): a
// statement is denied if any reading finds a violation, and a CALL is allowed only if all
// readings agree it targets mysql_mcp.
// The file-read scan runs for EVERY command read_only_command admits, not a list of them:
// any allowed statement can evaluate an expression (KILL's thread id, a HANDLER READ's
// WHERE, a CALL argument, a SET or DO expression), and a list drifts. The scan is cheap.
inline const char *read_only_violation(std::string_view cmd, const char *query, size_t len) {
  if (!read_only_command(cmd)) return "mcp.read_only";
  for (bool escapes : {true, false})
    for (bool ansi : {false, true}) {
      const std::vector<Token> t = tokenize(query, len, escapes, ansi);
      if (reads_file_writes_or_locks(t)) return "mcp.read_only";
      if (cmd == "set_option" && set_is_global(t)) return "mcp.read_only";
      if (cmd == "call" && !call_into_tool_pack(t)) return "mcp.read_only";
    }
  return nullptr;
}

// ----- mcp.max_execution_time_ms ------------------------------------------------------

inline bool all_digits(std::string_view s) {
  if (s.empty() || s.size() > 18) return false;
  for (char c : s)
    if (!std::isdigit(static_cast<unsigned char>(c))) return false;
  return true;
}

// An explicit limit is acceptable when it is a positive literal no larger than the floor.
inline bool within_floor(std::string_view value, unsigned long long floor) {
  if (!all_digits(value)) return false;
  const unsigned long long v = std::stoull(std::string(value));
  return v > 0 && v <= floor;
}

// A SET of the session's max_execution_time that would lift the floor: to 0, above it, or
// to anything but a literal (DEFAULT, an expression, a variable).
inline bool set_raises_time_limit(const std::vector<Token> &t, unsigned long long floor) {
  for (size_t i = 0; i < t.size(); ++i) {
    if (t[i].kind != Token::kWord) continue;
    if (t[i].text != "MAX_EXECUTION_TIME" && t[i].text != "@@MAX_EXECUTION_TIME") continue;
    size_t j = i + 1;
    if (j < t.size() && t[j].kind == Token::kPunct && t[j].text == ":") ++j;
    if (!(j < t.size() && t[j].kind == Token::kPunct && t[j].text == "=")) continue;  // not assigned
    ++j;
    const bool literal = j < t.size() && t[j].kind == Token::kWord &&
                         (j + 1 == t.size() || (t[j + 1].kind == Token::kPunct &&
                                                (t[j + 1].text == "," || t[j + 1].text == ";")));
    if (!literal || !within_floor(t[j].text, floor)) return true;
  }
  return false;
}

// An optimizer hint (/*+ ... */) that sets the statement's time limit, either
// MAX_EXECUTION_TIME(n) or SET_VAR(max_execution_time = n), to 0, above the floor, or to
// something that is not a literal. Searched in the raw text, so a hint-like string literal
// is also refused; that only errs on the safe side.
inline bool hint_raises_time_limit(const char *s, size_t n, unsigned long long floor) {
  std::string upper(s, n);
  for (char &c : upper) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
  size_t pos = 0;
  while ((pos = upper.find("/*+", pos)) != std::string::npos) {
    const size_t end = upper.find("*/", pos + 3);
    const std::string body = upper.substr(pos + 3, end == std::string::npos ? std::string::npos
                                                                             : end - pos - 3);
    size_t k = 0;
    while ((k = body.find("MAX_EXECUTION_TIME", k)) != std::string::npos) {
      size_t v = k + std::strlen("MAX_EXECUTION_TIME");
      while (v < body.size() && std::isspace(static_cast<unsigned char>(body[v]))) ++v;
      if (v < body.size() && (body[v] == '(' || body[v] == '=')) ++v;
      while (v < body.size() && std::isspace(static_cast<unsigned char>(body[v]))) ++v;
      size_t e = v;
      while (e < body.size() && std::isdigit(static_cast<unsigned char>(body[e]))) ++e;
      if (!within_floor(std::string_view(body).substr(v, e - v), floor)) return true;
      // The whole operand must be the number: MySQL reads 1G or 1K as a scaled value.
      size_t after = e;
      while (after < body.size() && std::isspace(static_cast<unsigned char>(body[after]))) ++after;
      if (after >= body.size() || (body[after] != ')' && body[after] != ',')) return true;
      k = e;
    }
    if (end == std::string::npos) break;
    pos = end + 2;
  }
  return false;
}

// Returns "mcp.max_execution_time_ms" when the statement would lift the floor, or nullptr.
// floor == 0 disables the check. Text is read in both quoting modes, as for read_only.
inline const char *time_limit_violation(std::string_view cmd, const char *query, size_t len,
                                        unsigned long long floor) {
  if (floor == 0) return nullptr;
  if (hint_raises_time_limit(query, len, floor)) return "mcp.max_execution_time_ms";
  if (cmd == "set_option") {
    for (bool escapes : {true, false})
      if (set_raises_time_limit(tokenize(query, len, escapes), floor))
        return "mcp.max_execution_time_ms";
  }
  return nullptr;
}

// ----- Error log -----------------------------------------------------------------------

// One reading of redact_for_log(): backslash_escapes as in tokenize().
inline std::string redact_literals(const char *s, size_t n, size_t max_len,
                                   bool backslash_escapes) {
  std::string out;
  size_t i = 0;
  while (i < n && out.size() < max_len) {
    const char c = s[i];
    if (c == '\'' || c == '"') {
      out.push_back(c);
      out.push_back('?');
      out.push_back(c);
      ++i;
      while (i < n) {
        if (backslash_escapes && s[i] == '\\' && i + 1 < n) {
          i += 2;
        } else if (s[i] == c && i + 1 < n && s[i + 1] == c) {
          i += 2;
        } else if (s[i] == c) {
          ++i;
          break;
        } else {
          ++i;
        }
      }
      continue;
    }
    out.push_back(c == '\n' || c == '\r' || c == '\t' ? ' ' : c);
    ++i;
  }
  if (i < n) out += "...";
  return out;
}

// The statement text for the error log: string literals replaced by '?' (they can hold
// secrets), line breaks and tabs by spaces, at most max_len bytes. Quoted identifiers stay.
// Where a literal ends depends on sql_mode (NO_BACKSLASH_ESCAPES), so both readings are
// made; if they differ, only the text before the first quote is kept.
inline std::string redact_for_log(const char *s, size_t n, size_t max_len = 256) {
  std::string with = redact_literals(s, n, max_len, true);
  if (with == redact_literals(s, n, max_len, false)) return with;
  size_t q = 0;
  while (q < n && q < max_len && s[q] != '\'' && s[q] != '"') ++q;
  std::string out = redact_literals(s, q, max_len, true);
  return out + "'?'...";
}

// ----- Tool call labels -------------------------------------------------------------------

// mysql-mcp-server starts each statement of a tool call with
//   /* mcp:tool=<name> req=<id> */ ...
// (values [A-Za-z0-9_.-], at most 64 bytes). Returns false when the text has no label.
inline bool parse_call_label(const char *s, size_t n, std::string *tool, std::string *req) {
  static constexpr std::string_view kStart = "/* mcp:tool=";
  if (n < kStart.size() || std::string_view(s, kStart.size()) != kStart) return false;
  const auto value_at = [&](size_t pos, std::string *out) -> size_t {
    size_t e = pos;
    while (e < n && e - pos < 64 &&
           (std::isalnum(static_cast<unsigned char>(s[e])) || s[e] == '_' || s[e] == '-' ||
            s[e] == '.'))
      ++e;
    out->assign(s + pos, e - pos);
    return e;
  };
  size_t i = value_at(kStart.size(), tool);
  if (tool->empty() || i + 5 > n || std::string_view(s + i, 5) != " req=") return false;
  i = value_at(i + 5, req);
  if (req->empty() || i + 3 > n || std::string_view(s + i, 3) != " */") return false;
  return true;
}

// Parses mcp.allowed_schemas: comma-separated schema names, spaces trimmed, empty
// entries dropped. An empty list means every schema.
inline std::vector<std::string> parse_schema_list(std::string_view v) {
  std::vector<std::string> out;
  size_t start = 0;
  while (start <= v.size()) {
    size_t comma = v.find(',', start);
    if (comma == std::string_view::npos) comma = v.size();
    std::string_view item = v.substr(start, comma - start);
    while (!item.empty() && std::isspace(static_cast<unsigned char>(item.front())))
      item.remove_prefix(1);
    while (!item.empty() && std::isspace(static_cast<unsigned char>(item.back())))
      item.remove_suffix(1);
    if (!item.empty()) out.emplace_back(item);
    start = comma + 1;
  }
  return out;
}

struct TablePolicy {
  bool read_only = true;
  bool deny_system_schemas = true;
  // restrict_schemas: mcp.allowed_schemas is set (not blank). Then only the listed
  // schemas are allowed; a value with no names in it (",") allows none, failing closed.
  bool restrict_schemas = false;
  const std::vector<std::string> *allowed_schemas = nullptr;
  // Compare schema names case-insensitively: lower_case_table_names is 1 or 2, where the
  // server lowercases (or compares in lowercase) the names it reports in table events.
  bool case_insensitive_names = false;
};

// Whether an mcp.allowed_schemas value restricts schemas at all: anything but blank.
inline bool restricts_schemas(std::string_view v) {
  for (char c : v)
    if (!std::isspace(static_cast<unsigned char>(c))) return true;
  return false;
}

inline bool is_system_schema(std::string_view db) {
  return db == "mysql" || db == "sys" || db == "information_schema" ||
         db == "performance_schema";
}

// The Performance Schema tables an MCP session may read while mcp.deny_system_schemas=ON:
// an allow-list of only what the tool pack and mysql-mcp-server actually query, derived
// from the call sites in this repository (sql/mcp/mysql_mcp.sql: list_status reads
// performance_schema.global_status; list_variables' comment names
// performance_schema.global_variables as the Go server's fallback path) plus the guard's
// own telemetry table performance_schema.mcp_tool_calls. Everything else can carry other
// sessions' data: threads.PROCESSLIST_INFO and the events_* history (other sessions' SQL
// text), user_variables_by_thread (their variable values), prepared_statements_instances
// (their statement text), data_locks (their locked row values). A prefix deny-list missed
// all but the events_* family.
inline bool pfs_table_allowed(std::string_view table) {
  static constexpr std::string_view kAllowed[] = {
      "global_status", "global_variables", "mcp_tool_calls",
  };
  for (std::string_view a : kAllowed)
    if (ieq(table, a)) return true;
  return false;
}

inline bool identifier_is(const Token &t, std::string_view name) {
  return (t.kind == Token::kWord || t.kind == Token::kQuotedIdent) && ieq(t.text, name);
}

// Whether the comma at position c separates tables in a FROM list, as opposed to a
// SELECT-list, IN-list or variable-list comma: walk backwards to the clause keyword
// that governs it. A FROM/JOIN/STRAIGHT_JOIN/UPDATE met at the comma's own nesting
// level opens a table list; a clause keyword met first (WHERE, GROUP, ORDER, ...) means
// an expression list instead. Parentheses are tracked: a subquery's own SELECT does not
// end the scan (FROM (SELECT 1) x, t2 is still a table list), and a comma inside
// (SELECT 1, x) is not (its governing keyword is the inner SELECT). Unbalanced
// parentheses can only come from invalid SQL, which the server refuses regardless.
inline bool comma_is_table_list(const std::vector<Token> &t, size_t c) {
  size_t depth = 0;  // the comma's own level; ")" behind it raises it, "(" lowers back
  for (size_t j = c; j-- > 0;) {
    const Token &tk = t[j];
    if (tk.kind == Token::kPunct) {
      if (tk.text == ")") ++depth;
      else if (tk.text == "(" && depth > 0) --depth;
      continue;
    }
    if (tk.kind != Token::kWord || depth > 0) continue;  // inside a subquery: keep walking
    if (word_is(t, j, "FROM") || word_is(t, j, "JOIN") || word_is(t, j, "STRAIGHT_JOIN") ||
        word_is(t, j, "UPDATE"))
      return true;
    if (word_is(t, j, "WHERE") || word_is(t, j, "GROUP") || word_is(t, j, "ORDER") ||
        word_is(t, j, "HAVING") || word_is(t, j, "LIMIT") || word_is(t, j, "SELECT") ||
        word_is(t, j, "UNION") || word_is(t, j, "SET") || word_is(t, j, "VALUES") ||
        word_is(t, j, "WINDOW") || word_is(t, j, "INTO") || word_is(t, j, "FOR") ||
        word_is(t, j, "LOCK"))
      return false;
  }
  return false;
}

// Whether the identifier at position i sits where a table name can: after FROM, JOIN,
// STRAIGHT_JOIN, a FROM-list comma, UPDATE, INTO, TABLE or HANDLER. An alias (SELECT 1 AS
// events_statements_x), a column reference, or a SELECT-list comma (SELECT 1,
// events_statements_x) is not a table position: it reads no table, so it is not denied.
// A statement always starts with a keyword, so position 0 is never a table; the keyword
// positions keep the unqualified-name fail-closed behaviour when the current schema is
// performance_schema or unknown.
inline bool pfs_table_reference_position(const std::vector<Token> &t, size_t i) {
  if (i == 0) return false;
  const Token &prev = t[i - 1];
  if (prev.kind == Token::kPunct) return prev.text == "," && comma_is_table_list(t, i - 1);
  return prev.kind == Token::kWord &&
         (word_is(t, i - 1, "FROM") || word_is(t, i - 1, "JOIN") ||
          word_is(t, i - 1, "STRAIGHT_JOIN") || word_is(t, i - 1, "UPDATE") ||
          word_is(t, i - 1, "INTO") || word_is(t, i - 1, "TABLE") ||
          word_is(t, i - 1, "HANDLER"));
}

inline bool pfs_history_tokens(const std::vector<Token> &t, std::string_view current_schema,
                               bool schema_known) {
  for (size_t i = 0; i < t.size(); ++i) {
    if ((t[i].kind != Token::kWord && t[i].kind != Token::kQuotedIdent) ||
        pfs_table_allowed(t[i].text))
      continue;
    const bool qualified = i > 0 && t[i - 1].kind == Token::kPunct && t[i - 1].text == ".";
    if (qualified) {
      // schema.table: a table reference in any position; denied when the schema is
      // performance_schema and the table is not on the allow-list. The schema name is
      // two tokens back (the dot is between); another schema's table reads nothing of
      // Performance Schema's.
      if (i >= 2 && identifier_is(t[i - 2], "performance_schema")) return true;
      continue;
    }
    // Unqualified: an identifier followed by '.' is a schema qualifier (its table is
    // handled by the qualified branch above), and a system schema name is never a table
    // name here either (such reads raise table access events, which table_violation
    // checks by exact name). Only a table-reference position counts, and only when the
    // current schema is performance_schema or cannot be read (fail closed).
    if (i + 1 < t.size() && t[i + 1].kind == Token::kPunct && t[i + 1].text == ".") continue;
    if (identifier_is(t[i], "performance_schema") || identifier_is(t[i], "mysql") ||
        identifier_is(t[i], "sys") || identifier_is(t[i], "information_schema"))
      continue;
    if (!pfs_table_reference_position(t, i)) continue;
    if (!schema_known || ieq(current_schema, "performance_schema")) return true;
  }
  return false;
}

// Performance Schema engines do not raise the server's table-access events. Catch direct reads
// in statement text too, in all NO_BACKSLASH_ESCAPES / ANSI_QUOTES readings. An unknown current
// schema fails closed for an unqualified history table name.
inline bool reads_pfs_history(const char *query, size_t len, std::string_view current_schema,
                              bool schema_known) {
  for (bool escapes : {true, false})
    for (bool ansi : {false, true})
      if (pfs_history_tokens(tokenize(query, len, escapes, ansi), current_schema, schema_known))
        return true;
  return false;
}

// Returns the option that denies a table access by an MCP session, or nullptr.
// write is true for insert, update and delete accesses.
inline const char *table_violation(const TablePolicy &p, std::string_view db, std::string_view table,
                                   bool write) {
  if (write && p.read_only) return "mcp.read_only";
  // With lower_case_table_names 1 or 2 schema names compare case-insensitively (MYSQL is
  // mysql); with 0 they are distinct schemas.
  const auto is = [&](std::string_view name) { return p.case_insensitive_names ? ieq(db, name) : db == name; };
  if (is("mysql") || is("sys") || is("information_schema") || is("performance_schema")) {
    // With mcp.deny_system_schemas=ON only the Performance Schema tables on the
    // allow-list (pfs_table_allowed) stay available: the rest can carry other sessions'
    // SQL text, variable values or lock data. Status and variable tables the catalog
    // tools read remain available.
    if (p.deny_system_schemas && is("performance_schema") && !pfs_table_allowed(table))
      return "mcp.deny_system_schemas";
    if (p.deny_system_schemas && (is("mysql") || is("sys"))) return "mcp.deny_system_schemas";
    return nullptr;
  }
  if (is("mysql_mcp")) return nullptr;
  if (p.restrict_schemas) {
    if (p.allowed_schemas)
      for (const std::string &s : *p.allowed_schemas)
        if (p.case_insensitive_names ? ieq(db, s) : db == s) return nullptr;
    return "mcp.allowed_schemas";
  }
  return nullptr;
}

}  // namespace mcp_guard

#endif  // MCP_GUARD_POLICY_H
