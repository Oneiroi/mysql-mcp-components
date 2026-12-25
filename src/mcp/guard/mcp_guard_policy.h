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
// skipped, but the body of an executable comment (/*! ... */) is code — except when a
// server_version is supplied and the comment's version marker (5 or 6 digits) exceeds
// it: then the server skips the body, and so does the tokenizer.

#ifndef MCP_GUARD_POLICY_H
#define MCP_GUARD_POLICY_H

#include <cctype>
#include <cstddef>
#include <cstring>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace mcp_guard {

struct Token {
  enum Kind { kWord, kQuotedIdent, kPunct };
  Kind kind;
  std::string text;  // words upper-cased; quoted identifiers as written, unquoted
  // Original unquoted spelling for kWord (populated by tokenize); empty otherwise
  // (kQuotedIdent already keeps original spelling in text). Used ONLY for CTE name
  // matching where server case sensitivity requires original unquoted case; leaves
  // keyword matching on upper-cased text untouched.
  std::string orig = {};
};

inline bool is_word_char(char c) {
  return std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '$' ||
         c == '@' || (static_cast<unsigned char>(c) >= 0x80);
}

// Tokenizes SQL text: words, `quoted identifiers` and single punctuation characters.
// String literals ('...', "...") and comments (-- , #, /* */, optimizer hints /*+ */) are
// skipped. Only MySQL's /*! ... */ is executable on Oracle MySQL; MariaDB's
// /*M! ... */ starts with '/' '*' 'M' (not '!') and is an ordinary non-nesting comment
// that the server skips (sql_lex.cc yyPeekn(2) == '!', verified on 8.4.11/9.7.4/26.10.0).
// The body of an executable /*!NNNNN ... */ comment is tokenized as code, unless
// server_version is supplied (non-zero) and the comment's version marker is strictly
// greater than it: the server then skips the body, and so do we. Marker is 5 digits
// (plus a 6th only when whitespace follows the 6th); body starts after those digits
// (or right after /*! when <5 digits).
// backslash_escapes: whether \ escapes the next character in a quoted string, which
// depends on the session's sql_mode (NO_BACKSLASH_ESCAPES) and which the scanner cannot
// see; callers scan both ways (see read_only_violation). ansi_quotes selects "..." as
// quoted identifiers instead of strings for callers that also scan that SQL mode.
// server_version (e.g. MYSQL_VERSION_ID) enables version-gated skipping of executable
// comments; 0 (the default) never skips a body, so callers that cannot name the server
// version keep every executable body as code.
inline std::vector<Token> tokenize(const char *s, size_t n, bool backslash_escapes = true,
                                   bool ansi_quotes = false, unsigned long server_version = 0) {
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
      // Only /*! ... */ is executable on Oracle MySQL. /*M! ... */ is an ordinary
      // comment (char 2 is 'M', never '!', so sql_lex.cc consume_comment skips it
      // to the first '*/' with no version gating at any server_version). Treating it
      // as code let fake tokens inside it (AS performance_schema / WHERE) forge the
      // ps_alias carve-out and disarm table_start for a following PFS table.
      const bool exec = i + 2 < n && s[i + 2] == '!';
      if (exec) {
        // MySQL version_str rule (sql_lex.cc MY_LEX_LONG_COMMENT, identical across
        // 8.4.11/9.7.4/26.10.0): 5 digits, plus a 6th digit ONLY when ASCII space
        // (space, \t-\r) follows that 6th digit. Whitespace is NOT required after 5
        // digits (warning only if char after 5 digits is non-space). With <5 digits it
        // is not a version comment: body always executes from digits_start (digits
        // included). For a version comment, body starts after marker_len digits.
        // Skipped version comments consume through outer */ (one nested /* ... */ level,
        // matching consume_comment(lip, 1)). Skip scan starting after marker digits
        // reaches the exact same outer */ as the server's (only digit chars lie in
        // between). 7+ digit runs follow the same 5-digit rule (9999999 -> version
        // 99999 skipped on 80411; 1234567 -> version 12345 executes body '67...'), all
        // live-verified on 8.4.11. Over-scanning skipped bodies is NOT fail-closed:
        // leaked tokens can forge ps_alias/CTE state and hide outer PFS reads.
        const size_t digits_start = i + 3;
        size_t p = digits_start;
        while (p < n && s[p] >= '0' && s[p] <= '9') ++p;
        const size_t nd = p - digits_start;
        size_t marker_len = 0;  // 0 = <5 digits: not a version-gated comment
        unsigned long v = 0;
        if (nd >= 5) {
          marker_len = 5;
          if (nd >= 6 && digits_start + 6 < n &&
              (s[digits_start + 6] == ' ' ||
               (s[digits_start + 6] >= '\t' && s[digits_start + 6] <= '\r'))) {
            marker_len = 6;
          }
          for (size_t k = 0; k < marker_len; ++k)
            v = v * 10UL + static_cast<unsigned long>(s[digits_start + k] - '0');
        }
        const size_t body_start = (marker_len != 0) ? digits_start + marker_len : digits_start;
        // Single server in_comment state model (sql_lex.cc MY_LEX_LONG_COMMENT):
        // skip branch (consume_comment + restore_in_comment_state) leaves an already
        // open outer executable comment OPEN (in_exec_comment untouched); non-skip
        // branch tokenizes body from body_start and leaves in_exec_comment=true, so the
        // FIRST unskipped */ closes the whole open executable comment (no depth stack).
        if (server_version != 0 && marker_len != 0 && v > server_version) {
          // Iterative one-level nested comment skip (O(1) stack, O(n) time). Unclosed
          // outer runs to n: server rejects unclosed comments (ABORT_SYM).
          size_t end = body_start;
          bool in_nested = false;
          while (end < n) {
            if (s[end] == '*' && end + 1 < n && s[end + 1] == '/') {
              end += 2;
              if (!in_nested) break;
              in_nested = false;
              continue;
            }
            if (!in_nested && s[end] == '/' && end + 1 < n && s[end + 1] == '*') {
              in_nested = true;
              end += 2;
              continue;
            }
            ++end;
          }
          i = end;
          continue;  // in_exec_comment stays false: skipped body is not code
        }
        in_exec_comment = true;
        i = body_start;
        continue;
      }
      size_t end = i + 2;
      while (end + 1 < n && !(s[end] == '*' && s[end + 1] == '/')) ++end;
      i = end + 1 < n ? end + 2 : n;
      continue;
    }
    // sql_lex.cc:1502-1506: "--" line comment starts when byte after "--" satisfies
    // my_isspace || my_iscntrl — for utf8mb4/utf8 ctype tables (and low bytes of latin1)
    // that byte class is 0x00..0x20 plus 0x7F DEL (ctype tables verified; live 8.4.11:
    // --\x01 and --\x7F skipped to newline, --! (0x21) NOT a comment -> 1064). EOF after
    // "--" sees lexer NUL sentinel (byte 0, control) -> also comment. Charset-agnostic
    // byte rule (matches utf8/utf8mb4 client ctype exactly).
    if (c == '#' || (c == '-' && i + 1 < n && s[i + 1] == '-' &&
                     (i + 2 == n || static_cast<unsigned char>(s[i + 2]) <= 32 ||
                      static_cast<unsigned char>(s[i + 2]) == 127))) {
      // MY_LEX_COMMENT (sql_lex.cc:1914): comment ends at '\n' or NUL; server yyGet
      // consumes the terminating byte on both cases.
      while (i < n && s[i] != '\n' && s[i] != '\0') ++i;
      if (i < n) ++i;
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
      std::string ow;
      while (i < n && is_word_char(s[i])) {
        w.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(s[i]))));
        ow.push_back(s[i]);
        ++i;
      }
      out.push_back({Token::kWord, std::move(w), std::move(ow)});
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
inline bool hides_table_reads(std::string_view cmd, const char *query, size_t len,
                              unsigned long server_version = 0) {
  if (cmd == "check" || cmd == "checksum") return true;
  if (cmd != "set_option" && cmd != "do" && cmd != "call" && cmd.substr(0, 5) != "show_")
    return false;
  for (bool escapes : {true, false})
    if (has_subquery(tokenize(query, len, escapes, false, server_version))) return true;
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
inline const char *read_only_violation(std::string_view cmd, const char *query, size_t len,
                                       unsigned long server_version = 0) {
  if (!read_only_command(cmd)) return "mcp.read_only";
  for (bool escapes : {true, false})
    for (bool ansi : {false, true}) {
      const std::vector<Token> t = tokenize(query, len, escapes, ansi, server_version);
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
                                        unsigned long long floor, unsigned long server_version = 0) {
  if (floor == 0) return nullptr;
  if (hint_raises_time_limit(query, len, floor)) return "mcp.max_execution_time_ms";
  if (cmd == "set_option") {
    for (bool escapes : {true, false})
      if (set_raises_time_limit(tokenize(query, len, escapes, false, server_version), floor))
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

// ----- Statement context: one forward pass (CodeRabbit F2a) --------------------------------
//
// The previous classifier rescanned backwards from every comma to its governing clause
// keyword, so a long constant list cost O(n^2) token visits in the query callback BEFORE
// the watchdog ticket was registered. scan_context() instead computes the per-token
// context in ONE O(n) forward pass:
//   table_start[i] — the identifier begins a table factor, i.e. sits where the grammar
//     puts a table name: after FROM/JOIN/STRAIGHT_JOIN/a table-list comma/UPDATE/INTO/
//     TABLE/HANDLER, or inside a parenthesized table factor (FROM (tbl), FROM ((tbl)),
//     JOIN (tbl), a table-list comma followed by parens, a parenthesized join). It is
//     NOT set for an alias, a column reference, a SELECT-list/IN-list comma, a scalar
//     SELECT (col) paren or a function-call argument (CodeRabbit F2b).
//   cte_visible[i] — the identifier is an unqualified reference to a CTE name in an
//     active scope, so it reads no physical table (CodeRabbit F4).
//
// Frames model the grammar positions. A clause frame (statement level or subquery) runs
// the clause machine: SELECT-list vs FROM table-list vs expression context. A table
// frame is a parenthesized table factor or join: every comma at its level separates
// tables, a `(` there opens another table frame, and JOIN/STRAIGHT_JOIN re-arm the
// table expectation while ON/USING disarms it (a comma after an ON condition is still
// a table-list comma, as the grammar requires). An expression frame is any other
// parenthesized expression: no identifier inside it is a table position. A `(` opens a
// table frame only where the grammar puts a table factor, so scalar and function-call
// parens stay expressions; `(` followed by SELECT/TABLE/VALUES/WITH is a subquery.
//
// CTE scopes (F4) follow MySQL's resolution, verified live on 8.4.11:
//   - WITH pushes a scope. RECURSIVE makes the CTE's own name visible inside its body
//     (recursion); a NON-recursive CTE's self-name in its own body resolves to the
//     PHYSICAL table, so the name joins the scope only after its body closes.
//   - Definitions join the scope in order: a body sees only preceding CTE names, so a
//     later CTE — even one named like a restricted table — does not shadow the physical
//     table in an earlier body.
//   - Scopes belong to their frame: a CTE declared inside a subquery is invisible
//     outside it, and an inner WITH shadows an outer name. Scopes pop with their frame.
//   - A qualified reference (schema.table) never resolves to a CTE; the qualified
//     branch of pfs_history_tokens fails closed on performance_schema qualifiers
//     unless the query block aliases performance_schema (see ps_alias_in_scope).
//
// The alias carve-out (ps_alias_in_scope) is a separate scope chain: one node per
// query block (statement root, subquery, CTE body), with kTable/kExpr frames inheriting
// the enclosing query block's id. A node is flagged when performance_schema appears as
// a table alias in that block, explicit (FROM t AS performance_schema) or implicit
// (FROM t performance_schema). Popped scopes stay in the node vector so the post-pass
// can still read them; a parent node always precedes its children, so one forward pass
// over the vector folds each node with its ancestors' flags — then every token reads
// its query block's folded flag in O(1). This is what lets a column reference
// qualified by an alias named performance_schema stay allowed while an unaliased
// performance_schema.table reference is denied (fail closed).
//
// Cost: one visit per token, O(1) state work per token (stack push/pop amortized), so
// the comma/table context is strictly O(n). CTE membership is computed only for
// candidate table-start identifiers — the only place it is consumed — so long SELECT
// lists stay linear; the scope scan itself is O(#active CTE names) per candidate,
// small in practice.
struct ScanCtx {
  std::vector<uint8_t> table_start;
  std::vector<uint8_t> cte_visible;
  // Token i sits in a query block whose table list (or an enclosing query block's)
  // aliases performance_schema.
  std::vector<uint8_t> ps_alias_in_scope;
};

namespace scan_detail {

struct ScanFrame {
  enum Kind : uint8_t { kClause, kTable, kExpr };
  enum Clause : uint8_t { kClNone, kClSelect, kClTableList, kClExpr };
  enum CteState : uint8_t { kCteNone, kWantName, kNameSeen, kWantBody, kAfterBody };
  Kind kind = kClause;
  Clause clause = kClNone;
  CteState cte = kCteNone;
  bool expect_factor = false;   // an identifier here begins a table factor
  bool cte_recursive = false;   // the open WITH list is RECURSIVE
  bool is_cte_body = false;     // this frame is a CTE body's parentheses
  bool cte_body_added = false;  // body frame: its name already joined the scope
  std::string cte_pending;      // CTE name whose body is open / being added
  size_t scope_mark = 0;        // scopes.size() at frame creation, for pop cleanup
  int scope_id = 0;             // this frame's query-block node in the alias scope chain
  bool after_table_as = false;  // AS in a table-list position: the next identifier is an alias
  bool in_join_cond = false;    // inside an ON join condition within kClTableList
};

// True when token i is the right side of a dot: a dotted word is an identifier
// (db.FROM, t.SELECT), never a clause keyword or a CTE keyword (LC-6).
// A dot immediately after an unquoted run of pure ASCII digits is a decimal point
// in a trailing-dot decimal literal (DECIMAL_NUM like 1. or 123...890.), never the
// server's MY_LEX_IDENT_SEP dot: sql_lex.cc MY_LEX_NUMBER_IDENT routes '.' into
// MY_LEX_INT_OR_REAL which consumes the dot into the number, leaving next_state at
// MY_LEX_START so the next word is a keyword (e.g. FROM/JOIN), not a forced IDENT.
// Pure-digit tokens can never be unquoted identifiers in MySQL. Length-unbounded
// character check (no 18-digit cap like all_digits), O(token length) overall O(n).
inline bool decimal_point_before(const Token &tk) {
  if (tk.kind != Token::kWord || tk.text.empty()) return false;
  for (char c : tk.text)
    if (c < '0' || c > '9') return false;
  return true;
}

inline bool dotted_at(const std::vector<Token> &t, size_t i) {
  return i > 0 && t[i - 1].kind == Token::kPunct && t[i - 1].text == "." &&
         !(i >= 2 && decimal_point_before(t[i - 2]));
}

// SQL keyword match: case-insensitive (MySQL keywords are; the tokenizer upper-cases
// words, but ieq keeps the intent explicit and auditable) and restricted to unquoted
// words — a backquoted `from` is a column name, not a keyword.
inline bool kw_is(const Token &tk, std::string_view w) {
  return tk.kind == Token::kWord && ieq(tk.text, w);
}

// Original identifier spelling for CTE name comparison: backquoted/ANSI-quoted
// identifiers keep original case (and unescaped quotes) in text; unquoted kWord
// keeps its original case in orig (tokenize fills it). Fallback tk.text is for
// manually constructed Token values only.
inline std::string_view ident_spelling(const Token &tk) {
  if (tk.kind == Token::kQuotedIdent) return tk.text;
  return tk.orig.empty() ? std::string_view(tk.text) : std::string_view(tk.orig);
}

// DML write modifiers (LC-4): LOW_PRIORITY / HIGH_PRIORITY / IGNORE / DELAYED may
// sit between the DML keyword and the target table. Unquoted keywords only, so a
// backquoted `ignore` table name is never mistaken for one.
inline bool is_write_mod(const Token &tk) {
  return kw_is(tk, "LOW_PRIORITY") || kw_is(tk, "HIGH_PRIORITY") ||
         kw_is(tk, "IGNORE") || kw_is(tk, "DELAYED");
}

// Keywords that cannot immediately precede an implicit table alias.
inline bool cannot_precede_alias(const Token &tk) {
  if (tk.kind != Token::kWord) return false;
  static constexpr std::string_view kKw[] = {
      "SELECT", "FROM", "JOIN", "INNER", "LEFT", "RIGHT", "FULL", "OUTER",
      "CROSS", "NATURAL", "STRAIGHT_JOIN", "ON", "USING", "WHERE", "AS",
      "AND", "OR", "XOR", "NOT", "IN", "EXISTS", "BETWEEN", "LIKE", "REGEXP",
      "RLIKE", "IS", "ALL", "ANY", "SOME", "CASE", "WHEN", "THEN", "ELSE",
      "BY", "GROUP", "ORDER", "HAVING", "LIMIT", "OFFSET", "UNION", "EXCEPT",
      "INTERSECT", "INTO", "UPDATE", "TABLE", "SET", "VALUES", "INSERT",
      "REPLACE", "TRUNCATE", "DELETE", "DO"};
  for (std::string_view w : kKw)
    if (tk.text == w) return true;
  return false;
}

}  // namespace scan_detail

inline ScanCtx scan_context(const std::vector<Token> &t, bool case_insensitive_cte = false) {
  using namespace scan_detail;
  ScanCtx ctx;
  ctx.table_start.assign(t.size(), 0);
  ctx.cte_visible.assign(t.size(), 0);
  std::vector<ScanFrame> frames;
  frames.reserve(16);
  std::vector<std::vector<std::string>> scopes;
  // Alias scope chain (see ScanCtx::ps_alias_in_scope): one node per query block;
  // popped scopes stay readable for the post-pass, and a parent's id is always less
  // than its child's, so one forward pass folds each node with its ancestors.
  struct ScopeNode {
    int parent = -1;
    bool ps_alias = false;
  };
  std::vector<ScopeNode> scope_nodes;
  scope_nodes.push_back(ScopeNode{});  // statement-level scope (root)
  std::vector<int> tok_scope(t.size(), 0);
  frames.push_back(ScanFrame{});  // statement-level frame (scope_id 0)
  // The previous token ends a table factor, so an identifier here could be an
  // implicit alias (FROM t performance_schema). Keywords that cannot end a factor
  // are excluded (cannot_precede_alias); everything else (an identifier, a closing
  // paren) can.
  const auto factor_end_before = [&t](size_t k) {
    if (k == 0) return false;
    const Token &prev = t[k - 1];
    if (prev.kind == Token::kQuotedIdent) return true;
    if (prev.kind == Token::kPunct) return prev.text == ")";
    return !cannot_precede_alias(prev);
  };
  size_t i = 0;
  while (i < t.size()) {
    const Token &tk = t[i];
    ScanFrame &f = frames.back();
    tok_scope[i] = f.scope_id;
    const bool dotted_i = dotted_at(t, i);
    // R3: read and immediately clear the alias latch — the identifier right after a
    // table-list AS is the alias, whatever kind of token it is.
    const bool was_after_table_as = f.after_table_as;
    f.after_table_as = false;

    // Explicit alias (R3): FROM t AS performance_schema (word or backquoted).
    if (!dotted_i && was_after_table_as && identifier_is(tk, "performance_schema"))
      scope_nodes[f.scope_id].ps_alias = true;

    // --- CTE definition parsing (clause frames only; a dotted word is an identifier) ---
    if (!dotted_i && f.kind == ScanFrame::kClause && f.cte != ScanFrame::kCteNone) {
      if (f.cte == ScanFrame::kWantName) {
        if (kw_is(tk, "RECURSIVE")) {  // flag set at WITH
          ++i;
          continue;
        }
        if (tk.kind == Token::kWord || tk.kind == Token::kQuotedIdent) {
          f.cte_pending = std::string(ident_spelling(tk));  // original case preserved
          f.cte = ScanFrame::kNameSeen;
          ++i;
          continue;
        }
        f.cte = ScanFrame::kCteNone;  // invalid SQL: fall through to normal handling
      } else if (f.cte == ScanFrame::kNameSeen) {
        if (kw_is(tk, "AS")) {
          f.cte = ScanFrame::kWantBody;
          ++i;
          continue;
        }
        // "(" falls through: a column list opens an expression frame and the state
        // stays kNameSeen, so AS is still expected after the list closes.
      } else if (f.cte == ScanFrame::kWantBody) {
        if (tk.kind == Token::kPunct && tk.text == "(") {
          ScanFrame bf;
          bf.kind = ScanFrame::kClause;
          bf.is_cte_body = true;
          bf.cte_pending = f.cte_pending;
          bf.cte_body_added = f.cte_recursive;
          bf.scope_mark = scopes.size();
          const int parent_scope = f.scope_id;
          scope_nodes.push_back(ScopeNode{parent_scope, false});
          bf.scope_id = static_cast<int>(scope_nodes.size()) - 1;  // the body is a query block
          if (f.cte_recursive && !scopes.empty())
            scopes.back().push_back(f.cte_pending);  // recursion: self visible in body
          // Set the parent's state BEFORE the push: push_back may reallocate the
          // frames vector and invalidate the `f` reference (use-after-free on deep
          // nesting — the regression case below pushes past the reserve boundary).
          f.cte = ScanFrame::kAfterBody;
          frames.push_back(bf);
          ++i;
          continue;
        }
        f.cte = ScanFrame::kCteNone;  // invalid SQL: fall through
      } else if (f.cte == ScanFrame::kAfterBody) {
        if (tk.kind == Token::kPunct && tk.text == ",") {  // next definition
          f.cte = ScanFrame::kWantName;
          ++i;
          continue;
        }
        f.cte = ScanFrame::kCteNone;  // definitions ended; the main query follows
      }
    }

    if (tk.kind == Token::kPunct) {
      if (tk.text == "(" || tk.text == "{") {
        ScanFrame nf;
        nf.scope_mark = scopes.size();
        const bool is_subq =
            (i + 1 < t.size() && (kw_is(t[i + 1], "SELECT") || kw_is(t[i + 1], "TABLE") ||
                          kw_is(t[i + 1], "VALUES") || kw_is(t[i + 1], "WITH")));
        if (tk.text == "{") {
          // LC-5: the { OJ ... } outer-join syntax. "{ OJ" opens a table frame and
          // skips OJ (it is not a table name and must not consume the armed factor);
          // a bare "{" opens an expression frame so brace contents can never leak a
          // table-list comma. "}" pops exactly like ")" below.
          if (i + 1 < t.size() && kw_is(t[i + 1], "OJ")) {
            nf.kind = ScanFrame::kTable;
            nf.expect_factor = true;
            nf.scope_id = f.scope_id;
            frames.push_back(nf);
            i += 2;
            continue;
          }
          nf.kind = ScanFrame::kExpr;
          nf.scope_id = f.scope_id;
          frames.push_back(nf);
          ++i;
          continue;
        }
        if (is_subq) {
          nf.kind = ScanFrame::kClause;
          scope_nodes.push_back(ScopeNode{f.scope_id, false});
          nf.scope_id = static_cast<int>(scope_nodes.size()) - 1;
        } else if (f.expect_factor) {
          nf.kind = ScanFrame::kTable;
          nf.expect_factor = true;
          nf.scope_id = f.scope_id;
        } else {
          nf.kind = ScanFrame::kExpr;
          nf.scope_id = f.scope_id;
        }
        frames.push_back(nf);
        ++i;
        continue;
      }
      if (tk.text == ")" || tk.text == "}") {
        if (frames.size() > 1) {  // an unbalanced ")" or "}" is invalid SQL; the server refuses
          ScanFrame pf = std::move(frames.back());
          frames.pop_back();
          scopes.resize(pf.scope_mark);
          if (pf.is_cte_body && !pf.cte_body_added && !pf.cte_pending.empty() &&
              !scopes.empty())
            scopes.back().push_back(pf.cte_pending);
          ScanFrame &p = frames.back();
          if (p.kind == ScanFrame::kTable ||
              (p.kind == ScanFrame::kClause && p.clause == ScanFrame::kClTableList))
            p.expect_factor = false;  // the parenthesized factor is complete
        }
        ++i;
        continue;
      }
      if (tk.text == ",") {
        if (f.kind == ScanFrame::kTable ||
            (f.kind == ScanFrame::kClause && f.clause == ScanFrame::kClTableList)) {
          f.expect_factor = true;  // table-list comma: the next factor is a table
          f.in_join_cond = false;  // comma after ON condition returns to table list
        }
        ++i;
        continue;
      }
      ++i;  // other punctuation: no context change
      continue;
    }

    // --- identifier / word ---
    // LC-7: set operators inside parenthesized query expressions open a query block.
    // The converted frame gets a NEW child scope node (R2): reusing the inherited
    // parent id would let an alias declared in the set-op's right branch (… UNION
    // SELECT … FROM t AS performance_schema) mark the OUTER query block's node and
    // leak the carve-out outward.
    if (!dotted_i && (kw_is(tk, "UNION") || kw_is(tk, "EXCEPT") || kw_is(tk, "INTERSECT")) &&
        (f.kind == ScanFrame::kTable || f.kind == ScanFrame::kExpr)) {
      scope_nodes.push_back(ScopeNode{f.scope_id, false});
      const int sid = static_cast<int>(scope_nodes.size()) - 1;
      f.kind = ScanFrame::kClause;
      f.clause = ScanFrame::kClExpr;
      f.expect_factor = false;
      f.scope_id = sid;
      tok_scope[i] = sid;
    }

    // LC-4: DML modifiers immediately after UPDATE/INSERT/REPLACE/DELETE (or chained)
    // do not consume the armed table factor.
    if (!dotted_i && f.expect_factor && is_write_mod(tk) && i > 0 &&
        t[i - 1].kind == Token::kWord && !dotted_at(t, i - 1) &&
        (kw_is(t[i - 1], "UPDATE") || kw_is(t[i - 1], "INSERT") ||
         kw_is(t[i - 1], "REPLACE") || kw_is(t[i - 1], "DELETE") ||
         is_write_mod(t[i - 1]))) {
      ++i;
      continue;
    }

    // Table-factor start (F2b): an identifier where the grammar puts a table name.
    // INTO and TABLE never consume the armed factor themselves (R1): the keyword
    // branches below set their own clause state and re-arm, and consuming them here
    // would set table_start on the keyword — falsely denying "INSERT INTO
    // global_status" and "TRUNCATE TABLE global_status" under a PFS current schema.
    if (!dotted_i && f.expect_factor && !kw_is(tk, "INTO") && !kw_is(tk, "TABLE") &&
        (f.kind == ScanFrame::kClause || f.kind == ScanFrame::kTable)) {
      ctx.table_start[i] = 1;
      f.expect_factor = false;
    }

    // Implicit alias (R3): performance_schema with no AS after a completed table
    // factor (FROM t performance_schema, FROM (SELECT …) performance_schema). Only
    // in a table position, only when the token did not just consume a table factor
    // and the previous token can end one; a false positive here is benign because
    // the carve-out still requires a non-table-position, non-3-part reference.
    if (!dotted_i && !ctx.table_start[i] && identifier_is(tk, "performance_schema") &&
        (f.kind == ScanFrame::kTable ||
         (f.kind == ScanFrame::kClause && f.clause == ScanFrame::kClTableList)) &&
        factor_end_before(i))
      scope_nodes[f.scope_id].ps_alias = true;

    // CTE visibility (F4): computed only for candidate table-start identifiers — the
    // only place it is consumed — so long SELECT lists stay linear. Only an
    // unqualified reference can resolve to a CTE name.
    if (ctx.table_start[i] && !dotted_i) {
      const std::string_view raw_name = ident_spelling(tk);
      for (const auto &sc : scopes) {
        bool hit = false;
        // MySQL CTE matching (PT_common_table_expr ctor parse_tree_nodes.cc lowercases
        // m_name only when lower_case_table_names != 0; add_table_to_list does the same
        // for tl->table_name; match_table_ref uses byte memcmp after optional fold):
        // lctn=0 -> exact case-sensitive spelling match; lctn=1/2 -> case-insensitive.
        // Default false = narrower exemption (fail closed; under-match only over-denies).
        for (const std::string &nm : sc)
          if (case_insensitive_cte ? ieq(raw_name, nm) : raw_name == nm) {
            hit = true;
            break;
          }
        if (hit) {
          ctx.cte_visible[i] = 1;
          break;
        }
      }
    }

    // LC-2: an index hint's "FOR JOIN" / "FOR ORDER BY" / "FOR GROUP BY" scope in a table
    // list or parenthesized single-table factor (kTable). Consume the scope tokens so
    // JOIN does not arm a table factor (and ORDER/GROUP do not switch a kClause to
    // kClExpr); frame kind and clause are kept, so the index list parens stay kExpr and
    // a comma after the hint (inside a parenthesized table list or outside it) still
    // arms a table reference.
    if (!dotted_i &&
        (f.kind == ScanFrame::kTable ||
         (f.kind == ScanFrame::kClause && f.clause == ScanFrame::kClTableList)) &&
        kw_is(tk, "FOR") && i > 0 && !dotted_at(t, i - 1) &&
        (kw_is(t[i - 1], "INDEX") || kw_is(t[i - 1], "KEY"))) {
      if (i + 2 < t.size() &&
          (kw_is(t[i + 1], "ORDER") || kw_is(t[i + 1], "GROUP")) &&
          kw_is(t[i + 2], "BY")) {
        f.expect_factor = false;
        i += 3;  // consume FOR ORDER BY / FOR GROUP BY: keep table-list frame
        continue;
      }
      if (i + 1 < t.size() && kw_is(t[i + 1], "JOIN")) {
        f.expect_factor = false;
        i += 2;  // consume FOR JOIN: keep table-list frame and expect_factor false
        continue;
      }
    }

    if (!dotted_i && f.kind == ScanFrame::kClause) {
      if (kw_is(tk, "WITH") &&
          (f.clause == ScanFrame::kClNone || i == 0 ||
           (t[i - 1].kind == Token::kPunct &&
            (t[i - 1].text == ";" || t[i - 1].text == "(")) ||
           kw_is(t[i - 1], "EXPLAIN"))) {
        // CTE WITH only starts a query block (grammar: with_clause starts
        // query_expression, or opt_with_clause prefixes UPDATE/DELETE at statement
        // start, or follows '(' of a subquery / '(' is_subq frame, or EXPLAIN).
        // A mid-query WITH (e.g. GROUP BY i WITH ROLLUP) is NOT a CTE list: letting
        // ROLLUP parse as a CTE name let WINDOW 'name AS (...)' clauses enter CTE
        // scope and hide physical PFS tables (WITH ROLLUP bypass). Missing a rare
        // non-standard predecessor only withholds cte_visible (fail closed).
        scopes.push_back({});
        f.cte = ScanFrame::kWantName;
        f.cte_recursive = (i + 1 < t.size() && kw_is(t[i + 1], "RECURSIVE"));
      } else if (kw_is(tk, "INTO")) {
        // SELECT ... INTO @var / INTO OUTFILE: INTO arms the immediate reference
        // candidate (the old classifier treated an identifier right after INTO as a
        // table position), but a comma after it is a variable-list comma, not a
        // table-list comma. INSERT INTO tbl keeps working: the immediate factor is
        // armed, and a following TABLE (LOAD DATA ... INTO TABLE) re-arms the list.
        f.clause = ScanFrame::kClExpr;
        f.expect_factor = true;
      } else if (kw_is(tk, "FROM") || kw_is(tk, "UPDATE") || kw_is(tk, "TABLE") ||
                 kw_is(tk, "JOIN") ||
                 // HANDLER and TRUNCATE are nonreserved keywords (ident_keyword in
                 // sql_yacc.yy): valid column aliases (SELECT 1 AS truncate, 2 or
                 // SELECT 1 truncate), so they arm a table factor only in statement
                 // position (start of text or right after ';'). Their DML targets are
                 // table_ident and never start with '('. INSERT/REPLACE are reserved
                 // and also scalar functions INSERT(...)/REPLACE(...): an immediate '('
                 // (token peek, so spaces/comments skipped) is a function call.
                 ((kw_is(tk, "HANDLER") || kw_is(tk, "TRUNCATE")) &&
                  (i == 0 || (t[i - 1].kind == Token::kPunct && t[i - 1].text == ";"))) ||
                 ((kw_is(tk, "INSERT") || kw_is(tk, "REPLACE")) &&
                  !(i + 1 < t.size() && t[i + 1].kind == Token::kPunct &&
                    t[i + 1].text == "("))) {
        f.clause = ScanFrame::kClTableList;
        f.expect_factor = true;
        f.in_join_cond = false;
      } else if (kw_is(tk, "STRAIGHT_JOIN")) {
        // STRAIGHT_JOIN is both a select option (query_spec_option: SELECT STRAIGHT_JOIN
        // [DISTINCT...] ...) and a join operator (inner_join_type: t1 STRAIGHT_JOIN t2).
        // In kClSelect it is a select option: leave clause and expect_factor untouched
        // so select-list tokens and FROM do not get table_start. Outside kClSelect it
        // joins tables (never valid right after FROM — live-verified 1064): arm factor.
        if (f.clause != ScanFrame::kClSelect) {
          f.clause = ScanFrame::kClTableList;
          f.expect_factor = true;
          f.in_join_cond = false;
        }
      } else if (kw_is(tk, "SELECT")) {
        f.clause = ScanFrame::kClSelect;
        f.expect_factor = false;
      } else if (kw_is(tk, "AS")) {
        // R3: the alias latch is set only in a table-list position with no factor
        // pending (FROM t AS …), never in a SELECT list (SELECT 1 AS performance_schema
        // is a column alias) and never right after a table keyword.
        if ((f.clause == ScanFrame::kClTableList) && !f.expect_factor)
          f.after_table_as = true;
      } else if (kw_is(tk, "ON") || kw_is(tk, "USING")) {
        // A join condition: expression follows, but a comma at this level still
        // separates tables (the grammar's table_reference_list continues after ON).
        if (f.clause == ScanFrame::kClTableList) {
          f.expect_factor = false;
          f.in_join_cond = kw_is(tk, "ON");  // ON condition starts; USING list is not ON expr
        }
      } else if (kw_is(tk, "VALUES")) {
        // VALUES(col) is a scalar function call inside an ON join condition (tracks
        // explicit f.in_join_cond state so word operators like DIV/MOD/BINARY or any
        // other expression tokens cannot fool factor_end_before; also kept for other
        // non-factor contexts via !factor_end_before). Keep kClTableList and
        // expect_factor=false so '(' opens kExpr and a later table-list comma arms
        // real tables. DML row constructors (in_join_cond=false after table factor /
        // INTO kClExpr) keep kClExpr so row-list commas stay expression commas.
        if (f.clause == ScanFrame::kClTableList &&
            (f.in_join_cond || !factor_end_before(i)) &&
            i + 1 < t.size() && t[i + 1].kind == Token::kPunct &&
            t[i + 1].text == "(") {
          f.expect_factor = false;
        } else {
          f.clause = ScanFrame::kClExpr;
          f.expect_factor = false;
        }
      } else if (kw_is(tk, "WHERE") || kw_is(tk, "GROUP") || kw_is(tk, "ORDER") ||
                 kw_is(tk, "HAVING") || kw_is(tk, "LIMIT") || kw_is(tk, "UNION") ||
                 kw_is(tk, "EXCEPT") || kw_is(tk, "INTERSECT") ||
                 kw_is(tk, "SET") || kw_is(tk, "WINDOW") ||
                 kw_is(tk, "FOR") || kw_is(tk, "LOCK")) {
        f.clause = ScanFrame::kClExpr;
        f.expect_factor = false;
      }
      // LEFT/RIGHT/INNER/OUTER/CROSS/NATURAL and every other word: no state change.
    } else if (!dotted_i && f.kind == ScanFrame::kTable) {
      if (kw_is(tk, "ORDER") || kw_is(tk, "LIMIT")) {
        // Trailing query clauses of a parenthesized query_expression (opt_order_clause
        // opt_limit_clause, sql_yacc.yy:9770-9773). Outer '(' opened kTable because the
        // next token was '(' (e.g. ((SELECT 1, 2) ORDER BY 1, 2) q). ORDER and LIMIT are
        // reserved keywords (never unquoted table/alias identifiers — live-verified
        // 1064 on AS order / AS limit) and never occur on plain table join factors.
        // Convert to kClause kClExpr (LC-7 pattern without scope churn: kClExpr never
        // sets after_table_as, implicit alias or expect_factor on parens): commas in
        // ORDER BY a, b or LIMIT 0, 1 stay expression commas, subquery '(' via is_subq
        // still scans inner tables, and parent frame's table-list clause is untouched
        // so after outer ')' pop a table-list comma still arms real outer tables.
        f.kind = ScanFrame::kClause;
        f.clause = ScanFrame::kClExpr;
        f.expect_factor = false;
      } else if (kw_is(tk, "AS")) {
        if (!f.expect_factor) f.after_table_as = true;  // (SELECT …) t AS performance_schema
      } else if (kw_is(tk, "JOIN") || kw_is(tk, "STRAIGHT_JOIN")) {
        f.expect_factor = true;
      } else if (kw_is(tk, "ON") || kw_is(tk, "USING")) {
        f.expect_factor = false;
      }
    }
    ++i;
  }
  // Fold the scope chain (O(S)): a parent id is always less than its child's, so one
  // forward pass ORs each node with its ancestors' flags, then every token reads its
  // query block's folded flag in O(1) (O(n) total).
  std::vector<uint8_t> chain(scope_nodes.size(), 0);
  for (size_t sidx = 0; sidx < scope_nodes.size(); ++sidx)
    chain[sidx] = static_cast<uint8_t>(
        scope_nodes[sidx].ps_alias ||
        (scope_nodes[sidx].parent >= 0 && chain[scope_nodes[sidx].parent]));
  ctx.ps_alias_in_scope.assign(t.size(), 0);
  for (size_t k = 0; k < t.size(); ++k)
    ctx.ps_alias_in_scope[k] = chain[tok_scope[k]];
  return ctx;
}

inline bool pfs_history_tokens(const std::vector<Token> &t, std::string_view current_schema,
                               bool schema_known, bool case_insensitive_cte = false) {
  const ScanCtx ctx = scan_context(t, case_insensitive_cte);
  for (size_t i = 0; i < t.size(); ++i) {
    if ((t[i].kind != Token::kWord && t[i].kind != Token::kQuotedIdent) ||
        pfs_table_allowed(t[i].text))
      continue;
    const bool qualified = i > 0 && t[i - 1].kind == Token::kPunct && t[i - 1].text == ".";
    if (qualified) {
      // schema.table: denied fail-closed when the schema is performance_schema and the
      // table is not on the allow-list, unless the qualifier is provably a table alias
      // named performance_schema in this query block (F3): an alias qualifying a column
      // (SELECT performance_schema.VARIABLE_NAME FROM ... AS performance_schema) reads
      // no Performance Schema table. A real table-position qualifier (table_start), a
      // three-part reference (performance_schema.table.column — never exempted, even
      // with the alias in scope) or no in-scope alias at all all deny.
      if (i >= 2 && identifier_is(t[i - 2], "performance_schema")) {
        const bool three_part = i + 1 < t.size() &&
                                t[i + 1].kind == Token::kPunct && t[i + 1].text == ".";
        if (ctx.table_start[i - 2] || three_part || !ctx.ps_alias_in_scope[i - 2])
          return true;
      }
      continue;
    }
    // Unqualified: an identifier followed by '.' is a schema qualifier (its table is
    // handled by the qualified branch above), and a system schema name is never a table
    // name here either (such reads raise table access events, which table_violation
    // checks by exact name). Only a table-reference position counts, an in-scope CTE
    // name reads no physical table (F4), and the denial applies only when the current
    // schema is performance_schema or cannot be read (fail closed).
    if (i + 1 < t.size() && t[i + 1].kind == Token::kPunct && t[i + 1].text == ".") continue;
    if (identifier_is(t[i], "performance_schema") || identifier_is(t[i], "mysql") ||
        identifier_is(t[i], "sys") || identifier_is(t[i], "information_schema") ||
        scan_detail::kw_is(t[i], "LATERAL") || scan_detail::kw_is(t[i], "JSON_TABLE"))
      continue;  // LATERAL / JSON_TABLE introduce derived data, not a PFS base table (unquoted keywords)
    if (t[i].kind == Token::kWord && !t[i].text.empty() && t[i].text[0] == '@')
      continue;  // user variable (@n, @@...) — not a table, even right after INTO or FROM
    if (!ctx.table_start[i]) continue;
    if (ctx.cte_visible[i]) continue;
    if (!schema_known || ieq(current_schema, "performance_schema")) return true;
  }
  return false;
}

// Parses a running server version string like "8.4.11" or "26.10.0" (optional
// non-digit suffix such as "-debug" or "-commercial" allowed after patch) into the
// MYSQL_VERSION_ID formula major*10000 + minor*100 + patch (verified in generated
// mysql_version.h: 8.4.11->80411, 9.7.4->90704, 26.10.0->261000). Returns 0 on
// malformed input; 0 passed as server_version makes tokenize skip NO versioned
// executable comments (fail-closed over-scan of all /*! bodies). Pure header logic.
inline unsigned long parse_server_version_id(const char *s, size_t n) {
  if (s == nullptr) return 0;
  size_t pos = 0;
  unsigned long parts[3] = {0, 0, 0};
  for (int part = 0; part < 3; ++part) {
    if (part > 0) {
      if (pos >= n || s[pos] != '.') return 0;
      ++pos;
    }
    if (pos >= n || s[pos] < '0' || s[pos] > '9') return 0;
    unsigned long v = 0;
    while (pos < n && s[pos] >= '0' && s[pos] <= '9') {
      v = v * 10UL + static_cast<unsigned long>(s[pos] - '0');
      if (v > 10000UL) return 0;  // component bound keeps arithmetic far from overflow
      ++pos;
    }
    parts[part] = v;
  }
  return parts[0] * 10000UL + parts[1] * 100UL + parts[2];
}

// Performance Schema engines do not raise the server's table-access events. Catch direct reads
// in statement text too, in all NO_BACKSLASH_ESCAPES / ANSI_QUOTES readings. An unknown current
// schema fails closed for an unqualified history table name.
inline bool reads_pfs_history(const char *query, size_t len, std::string_view current_schema,
                              bool schema_known, unsigned long server_version = 0,
                              bool case_insensitive_cte = false) {
  for (bool escapes : {true, false})
    for (bool ansi : {false, true})
      if (pfs_history_tokens(tokenize(query, len, escapes, ansi, server_version), current_schema,
                             schema_known, case_insensitive_cte))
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
