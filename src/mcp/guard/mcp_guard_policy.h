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
// Numbers are read as the server's lexer reads them (see tokenize): a numeric literal
// ends at its last digit, so a keyword written directly after it is its own token.

#ifndef MCP_GUARD_POLICY_H
#define MCP_GUARD_POLICY_H

#include <cctype>
#include <cstddef>
#include <cstdint>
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
  // kWord only: the word is written directly before ".identifier", where the server
  // reads an identifier without looking it up as a keyword (sql_lex.cc MY_LEX_IDENT:
  // c == '.' && ident_map[yyPeek()]). `where.a` is the column a of a table aliased
  // `where`; "where .a" (with a space) is still the keyword. scan_context's kw_is()
  // is false for such a word.
  bool ident_only = false;
};

// The server lexer's identifier characters (sql_lex.cc ident_map): what makes up a word,
// what ends a number and what may follow an identifier's '.'. '@' is not one: it ends a
// word and starts a variable (see tokenize).
inline bool is_ident_char(char c) {
  return std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '$' ||
         (static_cast<unsigned char>(c) >= 0x80);
}

inline bool is_ascii_digit(char c) { return c >= '0' && c <= '9'; }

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
//
// Numeric literals follow sql_lex.cc (MY_LEX_NUMBER_IDENT, MY_LEX_INT_OR_REAL,
// MY_LEX_REAL, MY_LEX_REAL_OR_POINT; identical on 8.4, 9.7 and 26.10) and come out as
// ONE kWord token each, the decimal point included:
//   - 123, 1.5, 1., .5, 1e5, 1E-5, 1.5e3, 0x41 and 0b01 end at their last digit, so in
//     "1e5FROM", "1.5FROM" or ".5FROM" the keyword is a separate token. Reading the whole
//     run as one word hid FROM, INTO OUTFILE and FOR UPDATE from every scan.
//   - A digit-led run that is not a number (1FROM, 1eFROM, 0xZZ, 0x41FROM) is one
//     identifier, as on the server.
//   - Directly after "identifier." the server reads an identifier, never a number
//     (MY_LEX_IDENT_SEP -> MY_LEX_IDENT_START): t.1e5FROM is t . `1e5FROM`. A '.' that
//     does not touch an unquoted identifier (after a space, a comment, a quoted name or
//     a number) starts a decimal when a digit follows.
//   - MY_LEX_REAL with an exponent that has no digit ("1.e", ".5E+", "1.5e-" followed by
//     a non-digit) returns no literal at all: the server drops it and returns only the
//     next character as a single-character token. The tokenizer does the same, so
//     "performance_schema 1.e.threads" is performance_schema . threads and
//     "LOAD_FILE 1.e(" is LOAD_FILE ( here too.
//
// '@' ends a word and starts a variable, as on the server (MY_LEX_USER_END,
// MY_LEX_HOSTNAME, MY_LEX_SYSTEM_VAR), and the variable is ONE kWord token that starts
// with '@':
//   - "@@" and the identifier characters after it: @@GLOBAL, @@MAX_EXECUTION_TIME (a
//     following ".name" is a separator and a word, as before). "@@" alone before a
//     quoted name.
//   - "@" and every following letter, digit, '.', '_' or '$' (the server reads a user
//     variable name with the host-name rule, dots included): @A, @A.B.
//   - "@" alone before a quote or a backquote (@'a', @`a`).
// So SET@@global.x, SET@@max_execution_time and (SELECT@a:=... are SET, the system
// variable, and "(" SELECT: reading '@' as a word character glued them into one word
// and hid SET GLOBAL, the time limit and the subquery.
inline std::vector<Token> tokenize(const char *s, size_t n, bool backslash_escapes = true,
                                   bool ansi_quotes = false, unsigned long server_version = 0) {
  std::vector<Token> out;
  size_t i = 0;
  bool in_exec_comment = false;
  // Offset just past the last unquoted identifier word: a '.' exactly there, followed by
  // an identifier character, is the server's identifier separator.
  size_t ident_end = static_cast<size_t>(-1);
  bool force_ident = false;  // the next word directly follows an identifier separator
  const auto push_word = [&](size_t from, size_t to) {
    std::string w;
    for (size_t k = from; k < to; ++k)
      w.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(s[k]))));
    out.push_back({Token::kWord, std::move(w), std::string(s + from, to - from)});
  };
  // MY_LEX_REAL: the number starts at `from`, `dot` is its decimal point.
  const auto lex_real = [&](size_t from, size_t dot) {
    size_t q = dot + 1;
    while (q < n && is_ascii_digit(s[q])) ++q;
    if (q < n && (s[q] == 'e' || s[q] == 'E')) {
      size_t r = q + 1;
      if (r < n && (s[r] == '-' || s[r] == '+')) ++r;
      if (r < n && is_ascii_digit(s[r])) {
        while (r < n && is_ascii_digit(s[r])) ++r;
        push_word(from, r);
        i = r;
        return;
      }
      // No digit after the exponent: the literal (sign included) is dropped and the
      // character at r is returned as a single-character token (MY_LEX_CHAR), whatever
      // it is. '-' is left to the main loop, which applies the same "-- " comment test
      // MY_LEX_CHAR does and otherwise returns '-'.
      i = r;
      if (r < n && s[r] != '-') {
        out.push_back({Token::kPunct, std::string(1, s[r])});
        i = r + 1;
      }
      return;
    }
    push_word(from, q);
    i = q;
  };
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
      // as code let fake tokens inside it (WHERE / CTE syntax) disarm table_start or
      // forge CTE scope for a following unqualified PFS table.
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
        // leaked tokens can forge CTE scope or disarm table_start and hide outer
        // unqualified PFS reads (qualified names never depend on that state).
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
    if (c == '@') {
      size_t q = i + 1;
      if (q < n && s[q] == '@') {
        ++q;
        while (q < n && is_ident_char(s[q])) ++q;
        push_word(i, q);
        i = q;
        ident_end = i;  // @@global.name: the '.' is a separator
        force_ident = false;
        continue;
      }
      if (!(q < n && (s[q] == '\'' || s[q] == '"' || s[q] == '`')))
        while (q < n && (std::isalnum(static_cast<unsigned char>(s[q])) || s[q] == '.' ||
                         s[q] == '_' || s[q] == '$'))
          ++q;
      push_word(i, q);
      i = q;
      continue;
    }
    if (c == '.') {
      if (i == ident_end && i + 1 < n && is_ident_char(s[i + 1])) {
        // Identifier separator: an identifier follows, and the word before it (the last
        // token: nothing was read since ident_end) is an identifier too, not a keyword.
        if (!out.empty() && out.back().kind == Token::kWord) out.back().ident_only = true;
        out.push_back({Token::kPunct, "."});
        ++i;
        force_ident = true;
        continue;
      }
      if (i + 1 < n && is_ascii_digit(s[i + 1])) {
        lex_real(i, i);  // MY_LEX_REAL_OR_POINT: .5
        continue;
      }
    }
    if (is_ascii_digit(c) && !force_ident) {
      // MY_LEX_NUMBER_IDENT. Anything not recognised as a number below falls through to
      // the word loop and is one identifier.
      if (c == '0' && i + 1 < n && (s[i + 1] == 'x' || s[i + 1] == 'b')) {
        size_t q = i + 2;
        if (s[i + 1] == 'x')
          while (q < n && std::isxdigit(static_cast<unsigned char>(s[q]))) ++q;
        else
          while (q < n && (s[q] == '0' || s[q] == '1')) ++q;
        if (q - i >= 3 && !(q < n && is_ident_char(s[q]))) {  // HEX_NUM / BIN_NUM
          push_word(i, q);
          i = q;
          continue;
        }
      } else {
        size_t q = i;
        while (q < n && is_ascii_digit(s[q])) ++q;
        if (!(q < n && is_ident_char(s[q]))) {
          if (q < n && s[q] == '.') {
            lex_real(i, q);  // 1.5, 1., 1.5e3, or a dropped 1.e
          } else {
            push_word(i, q);  // integer
            i = q;
          }
          continue;
        }
        if (s[q] == 'e' || s[q] == 'E') {
          size_t r = q + 1;
          if (r + 1 < n && (s[r] == '+' || s[r] == '-') && is_ascii_digit(s[r + 1])) ++r;
          if (r < n && is_ascii_digit(s[r])) {  // 1e5, 1e+5: FLOAT_NUM
            while (r < n && is_ascii_digit(s[r])) ++r;
            push_word(i, r);
            i = r;
            continue;
          }
        }
      }
    }
    if (is_ident_char(c)) {
      const size_t from = i;
      while (i < n && is_ident_char(s[i])) ++i;
      push_word(from, i);
      ident_end = i;
      force_ident = false;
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
  // Every quoting mode, as the other scans: with only the two non-ANSI readings, a
  // backslash-escaped quote next to an ANSI-quoted identifier put the subquery inside
  // a string in both (SET @a = '\\'', @"\\" = 1, @v = (SELECT ...), @"x" = 1, @b = 'y').
  for (bool escapes : {true, false})
    for (bool ansi : {false, true})
      if (has_subquery(tokenize(query, len, escapes, ansi, server_version))) return true;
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
// Client charsets in which 0x5C ('\\') can be the trail byte of a multibyte
// character (live-verified on 8.4.11 for all five; gb2312/ujis/euc_kr/latin1/utf8mb4
// cannot). Under these charsets a byte-wise lexer that treats 0x5C as an escape can
// lose a closing quote and hide SQL the server executes (e.g. LOAD_FILE). They are one
// reason charset_text_scan_unsafe refuses non-ASCII text outside utf8, not the only one.
inline bool charset_has_backslash_trail(std::string_view cs) {
  return ieq(cs, "gbk") || ieq(cs, "gb18030") || ieq(cs, "big5") ||
         ieq(cs, "sjis") || ieq(cs, "cp932");
}

inline bool has_non_ascii_bytes(const char *s, size_t n) {
  for (size_t i = 0; i < n; ++i)
    if (static_cast<unsigned char>(s[i]) >= 0x80) return true;
  return false;
}

// The client charsets whose lexing of non-ASCII bytes matches the byte-wise scan: in
// utf8 every byte >= 0x80 belongs to a multibyte character, never whitespace, never a
// quote or backslash, and the tokenizer reads it as a word character too.
inline bool charset_is_utf8(std::string_view cs) {
  return ieq(cs, "utf8mb4") || ieq(cs, "utf8mb3") || ieq(cs, "utf8");
}

// The other client charsets whose lexing of the bytes 0x00-0x7E was compared with
// utf8mb4's and found identical, on 8.4.11 and 26.10.0: for each byte, whether it is an
// identifier character, whitespace, the character after "--" that starts a comment, a
// separator after a keyword, and how it reads inside a string literal. Under these a
// statement made only of such bytes is lexed as the scan reads it.
// Not listed, deliberately: swe7, where @ [ \ ] ^ ` { | } ~ are letters (SELECT 1 FROM t
// ~WHERE, x makes ~WHERE an alias); and any charset this was not measured for, such as
// one a later server adds. ucs2, utf16, utf16le and utf32 cannot be client charsets.
// 0x7F is excluded from the safe bytes because cp1251, cp1257, cp852, cp866, keybcs2,
// latin2, macce and macroman do not treat it as the control character that makes "--"
// a comment, while the scan does.
inline bool charset_ascii_measured(std::string_view cs) {
  static constexpr std::string_view kMeasured[] = {
      "armscii8", "ascii",  "big5",   "binary",  "cp1250", "cp1251", "cp1256",
      "cp1257",   "cp850",  "cp852",  "cp866",   "cp932",  "dec8",   "eucjpms",
      "euckr",    "gb18030", "gb2312", "gbk",    "geostd8", "greek", "hebrew",
      "hp8",      "keybcs2", "koi8r",  "koi8u",  "latin1", "latin2", "latin5",
      "latin7",   "macce",  "macroman", "sjis",  "tis620", "ujis",
  };
  for (std::string_view m : kMeasured)
    if (ieq(cs, m)) return true;
  return false;
}

// The one statement accepted under a client charset that is not measured: it lets the
// session switch to utf8mb4. Letters, digits and spaces only, which every client charset
// reads alike; an optional trailing ';'.
inline bool is_charset_recovery_statement(const char *query, size_t len) {
  std::string_view q(query, len);
  while (!q.empty() && (q.front() == ' ' || q.front() == '\t' || q.front() == '\n' ||
                        q.front() == '\r'))
    q.remove_prefix(1);
  const auto trim_back = [&q] {
    while (!q.empty() && (q.back() == ' ' || q.back() == '\t' || q.back() == '\n' ||
                          q.back() == '\r'))
      q.remove_suffix(1);
  };
  trim_back();
  if (!q.empty() && q.back() == ';') q.remove_suffix(1);
  trim_back();
  return ieq(q, "SET NAMES utf8mb4");
}

// True when a byte-wise SQL text scan cannot be trusted for this session statement.
//   - utf8 (charset_is_utf8): never; the scan reads utf8 as the server does.
//   - A measured charset (charset_ascii_measured): when the statement holds a byte
//     outside 0x00-0x7E. The 0x5C-trail charsets (charset_has_backslash_trail) can lose
//     a closing quote there, and the single-byte charsets give high bytes a class of
//     their own: latin1 reads 0xA0 as whitespace (and as the space that makes "--" a
//     comment), so FROM<A0>name or LOAD_FILE<A0>( are two server tokens where the scan
//     sees one word.
//   - Any other charset: always, except for is_charset_recovery_statement. Even plain
//     ASCII punctuation cannot be assumed to lex as the scan reads it (swe7).
// An empty charset means the caller named none and gets no charset check; the component
// never passes one (it refuses when the session charset cannot be read).
inline bool charset_text_scan_unsafe(std::string_view client_charset, const char *query,
                                     size_t len) {
  if (client_charset.empty() || charset_is_utf8(client_charset)) return false;
  if (!charset_ascii_measured(client_charset)) return !is_charset_recovery_statement(query, len);
  for (size_t i = 0; i < len; ++i)
    if (static_cast<unsigned char>(query[i]) >= 0x7F) return true;
  return false;
}

// True when a statement sent by the client must be refused for its charset alone: MCP
// clients talk utf8mb4, and nothing else. utf8mb3 is accepted with it, because the client
// does not always choose: the sessions a component opens through the command service
// (component_mcp's, the guard's own kill session) are created by the server with
// utf8mb3 (srv_session.cc thd_init_client_charset(my_charset_utf8mb3_general_ci)), and
// the scan reads both alike. This is the rule for client statements (a
// top-level statement that is not the stored text of a prepared statement); the
// measured-charset rule of charset_text_scan_unsafe remains for what the client does not
// choose the charset of: statements inside stored programs, which run under the charset
// the program was created with (the tool pack's routines are latin1 in shipped images).
// Two exceptions:
//   - SET NAMES utf8mb4 (is_charset_recovery_statement), so a session can recover;
//   - a reported charset of "binary": the server reports that, not the client's charset,
//     for statements it rewrites before showing them to audit consumers (PREPARE, and
//     the statements that carry passwords such as CREATE USER or GRANT). The client
//     charset is not visible there. A client that really uses binary gets the
//     measured-charset rule (bytes 0x00-0x7E only).
inline bool client_charset_refused(std::string_view client_charset, const char *query,
                                   size_t len) {
  if (charset_is_utf8(client_charset) || ieq(client_charset, "binary")) return false;
  return !is_charset_recovery_statement(query, len);
}

// A client charset that is neither utf8 nor measured (swe7, or an unknown one): text
// lexed under it cannot be scanned at all, pure ASCII included.
inline bool charset_unmeasured(std::string_view cs) {
  return !charset_is_utf8(cs) && !charset_ascii_measured(cs);
}

// True when the text of a prepared statement being executed cannot be trusted to a
// byte-wise scan. The server lexes a prepared statement once, with the client charset in
// effect at PREPARE; at execution the guard is shown the stored text again (with the
// parameter values written into it) under whatever charset is current THEN. Text prepared
// under gbk and executed after SET NAMES utf8mb4 would pass charset_text_scan_unsafe and
// be read with the wrong string boundaries. The charset at PREPARE is not available at
// execution (a binary-protocol COM_STMT_PREPARE raises no event at all), so the component
// records instead whether the session has had ANY client charset other than utf8 since
// its prepared statements were last discarded, and then refuses prepared text holding
// non-ASCII bytes whatever the current charset: every statement the session can still
// execute was then lexed either under utf8 or as pure ASCII, and both read the same
// byte-wise. "Non-ASCII" here includes 0x7F (see charset_ascii_measured). If the session
// has had a charset that is not even measured (swe7), ALL prepared text is refused:
// under swe7 a pure-ASCII statement is lexed differently too.
inline bool prepared_text_scan_unsafe(bool session_had_non_utf8_charset, const char *query,
                                      size_t len, bool session_had_unmeasured_charset = false) {
  if (session_had_unmeasured_charset) return true;
  if (!session_had_non_utf8_charset) return false;
  for (size_t i = 0; i < len; ++i)
    if (static_cast<unsigned char>(query[i]) >= 0x7F) return true;
  return false;
}

// True when a statement event does not show the session's client charset. The server
// hands audit consumers a PREPARE statement rewritten as "PREPARE <name> FROM ..."
// (sql_rewrite.cc Rewriter_prepare, so that the prepared text stays out of logs), and
// reports the rewritten text's charset, which is always "binary", in place of
// character_set_client. That text can only be the rewritten one: as client text it is a
// syntax error and raises no statement event. Other rewritten statements (the ones that
// carry passwords) are not recognised here and read as a binary client charset, which is
// the fail-closed side.
inline bool event_hides_client_charset(std::string_view cmd, std::string_view reported_charset,
                                       const char *query, size_t len) {
  static constexpr std::string_view kTail = " FROM ...";
  return cmd == "prepare" && ieq(reported_charset, "binary") && len > kTail.size() &&
         std::string_view(query, len).substr(len - kTail.size()) == kTail;
}

inline const char *read_only_violation(std::string_view cmd, const char *query, size_t len,
                                       unsigned long server_version = 0,
                                       std::string_view client_charset = {}) {
  if (!read_only_command(cmd)) return "mcp.read_only";
  if (charset_text_scan_unsafe(client_charset, query, len)) return "mcp.read_only";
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
    // The variable name may be quoted: SET `max_execution_time` = 0,
    // SET @@session.`max_execution_time` = 0 and SET @@`max_execution_time` = 0 all
    // assign the system variable.
    const bool user_var_quoted = t[i].kind == Token::kQuotedIdent && i >= 1 &&
                                 t[i - 1].kind == Token::kWord && t[i - 1].text == "@";
    const bool name = !user_var_quoted &&
                      (t[i].kind == Token::kWord || t[i].kind == Token::kQuotedIdent) &&
                      ieq(t[i].text, "MAX_EXECUTION_TIME");
    if (!name && !(t[i].kind == Token::kWord && t[i].text == "@@MAX_EXECUTION_TIME")) continue;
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
// floor == 0 disables the check. Text is read in every quoting mode, as for read_only
// (under ANSI_QUOTES "max_execution_time" is a quoted variable name).
inline const char *time_limit_violation(std::string_view cmd, const char *query, size_t len,
                                        unsigned long long floor, unsigned long server_version = 0) {
  if (floor == 0) return nullptr;
  if (hint_raises_time_limit(query, len, floor)) return "mcp.max_execution_time_ms";
  if (cmd == "set_option") {
    for (bool escapes : {true, false})
      for (bool ansi : {false, true})
        if (set_raises_time_limit(tokenize(query, len, escapes, ansi, server_version), floor))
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
//   - A qualified reference (schema.table) never resolves to a CTE. The qualified
//     branch of pfs_history_tokens fails closed unconditionally on non-allow-listed
//     performance_schema.X names (X not on pfs_table_allowed), with no position
//     condition and no table-alias exemption. table_start and CTE scope below serve
//     the unqualified branch (and other policy consumers of scan_context).
//
// Cost: one visit per token, O(1) state work per token (stack push/pop amortized), so
// the comma/table context is strictly O(n). CTE membership is computed only for
// candidate table-start identifiers — the only place it is consumed — so long SELECT
// lists stay linear; the scope scan itself is O(#active CTE names) per candidate,
// small in practice.
struct ScanCtx {
  std::vector<uint8_t> table_start;
  std::vector<uint8_t> cte_visible;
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
  bool in_join_cond = false;    // inside an ON join condition within kClTableList
  bool join_seen = false;       // a JOIN followed the frame's last FROM
  bool delete_seen = false;     // the frame's statement has a DELETE keyword
};

// True when token i is the right side of a dot: a dotted word is an identifier
// (db.FROM, t.SELECT), never a clause keyword or a CTE keyword (LC-6).
// A decimal point is never a "." token: tokenize() reads a number the way the server
// does and keeps its point inside the number token ("1.FROM" is the tokens 1. and FROM,
// so FROM stays a keyword). A "." token after an all-digit token is therefore a real
// separator ("1 .x", or t.5.x where 5 is an identifier) and the word after it an
// identifier, as on the server (MY_LEX_IDENT_SEP -> MY_LEX_IDENT_START).
inline bool dotted_at(const std::vector<Token> &t, size_t i) {
  return i > 0 && t[i - 1].kind == Token::kPunct && t[i - 1].text == ".";
}

// SQL keyword match: case-insensitive (MySQL keywords are; the tokenizer upper-cases
// words, but ieq keeps the intent explicit and auditable) and restricted to unquoted
// words — a backquoted `from` is a column name, not a keyword.
inline bool kw_is(const Token &tk, std::string_view w) {
  return tk.kind == Token::kWord && !tk.ident_only && ieq(tk.text, w);
}

// Original identifier spelling for CTE name comparison: backquoted/ANSI-quoted
// identifiers keep original case (and unescaped quotes) in text; unquoted kWord
// keeps its original case in orig (tokenize fills it). Fallback tk.text is for
// manually constructed Token values only.
inline std::string_view ident_spelling(const Token &tk) {
  if (tk.kind == Token::kQuotedIdent) return tk.text;
  return tk.orig.empty() ? std::string_view(tk.text) : std::string_view(tk.orig);
}

// FROM that introduces the database operand of a SHOW statement (sql_yacc.yy opt_db:
// from_or_in ident), not a table reference. The forms, as the grammar of 8.4.11, 9.7.2 and
// 26.10.0 spells them (opt_show_cmd_type is [EXTENDED] [FULL], COLUMNS also lexes FIELDS,
// keys_or_index is INDEX | INDEXES | KEYS):
//   SHOW [EXTENDED] [FULL] TABLES opt_db          SHOW TABLE STATUS opt_db
//   SHOW [FULL] TRIGGERS opt_db                   SHOW OPEN TABLES opt_db
//   SHOW EVENTS opt_db
//   SHOW [EXTENDED] [FULL] COLUMNS from_or_in table_ident opt_db
//   SHOW [EXTENDED] keys_or_index from_or_in table_ident opt_db
// The whole prefix from SHOW up to this FROM must match one of them token for token, so
// the exemption cannot reach a FROM anywhere else (a WHERE subquery's FROM is still a
// table position). In the last two forms the FIRST from_or_in names a table and stays a
// table position; only the second one, right after a one- or two-part table name, is the
// database operand. Anything else (a spelling the grammar refuses included) returns false
// and is scanned as a table reference: fail closed.
inline bool is_show_db_from(const std::vector<Token> &t, size_t stmt_start, size_t from_pos) {
  if (from_pos >= t.size() || stmt_start >= from_pos || !kw_is(t[stmt_start], "SHOW"))
    return false;
  // Keyword k of the prefix (always before from_pos, so in range).
  const auto kw = [&](size_t k, std::string_view w) { return k < from_pos && kw_is(t[k], w); };
  const auto ident = [&](size_t k) {
    return k < from_pos && (t[k].kind == Token::kWord || t[k].kind == Token::kQuotedIdent);
  };
  size_t p = stmt_start + 1;
  if (kw(p, "TABLE") && kw(p + 1, "STATUS")) return from_pos == p + 2;
  if (kw(p, "OPEN") && kw(p + 1, "TABLES")) return from_pos == p + 2;
  if (kw(p, "EVENTS")) return from_pos == p + 1;
  const bool extended = kw(p, "EXTENDED");
  if (extended) ++p;
  const bool full = kw(p, "FULL");
  if (full) ++p;
  if (kw(p, "TABLES")) return from_pos == p + 1;
  if (kw(p, "TRIGGERS")) return !extended && from_pos == p + 1;
  const bool columns = kw(p, "COLUMNS") || kw(p, "FIELDS");
  const bool keys = !full && (kw(p, "INDEX") || kw(p, "INDEXES") || kw(p, "KEYS"));
  if (!columns && !keys) return false;
  size_t q = p + 1;  // the first from_or_in: it introduces the table
  if (!kw(q, "FROM") && !kw(q, "IN")) return false;
  ++q;  // table_ident: ident | ident . ident
  if (!ident(q)) return false;
  ++q;
  if (q < from_pos && t[q].kind == Token::kPunct && t[q].text == ".") {
    if (!ident(q + 1)) return false;
    q += 2;
  }
  return q == from_pos;  // this FROM is the second from_or_in: opt_db
}

// TABLE in SHOW TABLE STATUS (SHOW TABLE_SYM STATUS_SYM): STATUS is a keyword, not a
// table factor, so TABLE here must not arm expect_factor either.
inline bool is_show_table_status_table(const std::vector<Token> &t, size_t stmt_start, size_t pos) {
  return pos == stmt_start + 1 && stmt_start < t.size() && kw_is(t[stmt_start], "SHOW") &&
         pos + 1 < t.size() && kw_is(t[pos + 1], "STATUS");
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
  if (tk.kind != Token::kWord || tk.ident_only) return false;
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
  frames.push_back(ScanFrame{});  // statement-level frame
  // True when the previous token can end a table factor (an identifier, a backquoted
  // name or a closing paren; clause keywords excluded via cannot_precede_alias).
  // Used by the VALUES(...) clause rule to distinguish a join condition's VALUES()
  // function from a parenthesized table factor.
  const auto factor_end_before = [&t](size_t k) {
    if (k == 0) return false;
    const Token &prev = t[k - 1];
    if (prev.kind == Token::kQuotedIdent) return true;
    if (prev.kind == Token::kPunct) return prev.text == ")";
    return !cannot_precede_alias(prev);
  };
  size_t i = 0;
  size_t stmt_start = 0;
  while (i < t.size()) {
    const Token &tk = t[i];
    if (tk.kind == Token::kPunct && tk.text == ";") {
      stmt_start = i + 1;
      frames.front().delete_seen = false;
    }
    ScanFrame &f = frames.back();
    const bool dotted_i = dotted_at(t, i);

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
            frames.push_back(nf);
            i += 2;
            continue;
          }
          nf.kind = ScanFrame::kExpr;
          frames.push_back(nf);
          ++i;
          continue;
        }
        if (is_subq) {
          nf.kind = ScanFrame::kClause;
        } else if (f.expect_factor) {
          nf.kind = ScanFrame::kTable;
          nf.expect_factor = true;
        } else {
          nf.kind = ScanFrame::kExpr;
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
    // LC-7: set operators inside parenthesized query expressions open a query block:
    // convert kTable/kExpr to a kClause frame so table-list commas inside the set-op
    // branches still arm table factors.
    if (!dotted_i && (kw_is(tk, "UNION") || kw_is(tk, "EXCEPT") || kw_is(tk, "INTERSECT")) &&
        (f.kind == ScanFrame::kTable || f.kind == ScanFrame::kExpr)) {
      f.kind = ScanFrame::kClause;
      f.clause = ScanFrame::kClExpr;
      f.expect_factor = false;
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
      } else if (kw_is(tk, "FROM") && is_show_db_from(t, stmt_start, i)) {
        f.clause = ScanFrame::kClExpr;
        f.expect_factor = false;
        f.in_join_cond = false;
      } else if (kw_is(tk, "FROM") || kw_is(tk, "UPDATE") ||
                 (kw_is(tk, "TABLE") && !is_show_table_status_table(t, stmt_start, i)) ||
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
        f.join_seen = kw_is(tk, "JOIN");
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
          f.join_seen = true;
        }
      } else if (kw_is(tk, "SELECT")) {
        f.clause = ScanFrame::kClSelect;
        f.expect_factor = false;
      } else if (kw_is(tk, "DELETE")) {
        f.delete_seen = true;  // no clause change: FROM (or the target list) follows
      } else if (kw_is(tk, "ON") || kw_is(tk, "USING")) {
        // A join condition: expression follows, but a comma at this level still
        // separates tables (the grammar's table_reference_list continues after ON).
        // DELETE FROM tbl[, tbl] USING table_references: this USING introduces table
        // references (a name, a join, or either in parentheses), not a column list. It
        // is the USING of a DELETE that no JOIN precedes since FROM: the target list
        // before it holds only names and commas, while a join's USING (columns) always
        // follows a JOIN in the same frame. Arming the factor makes the next name, or a
        // "(" opening a table frame, a table position.
        if (f.clause == ScanFrame::kClTableList) {
          if (kw_is(tk, "USING") && f.delete_seen && !f.join_seen) {
            f.expect_factor = true;
            f.in_join_cond = false;
          } else {
            f.expect_factor = false;
            f.in_join_cond = kw_is(tk, "ON");  // ON condition starts; USING list is not ON expr
          }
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
        // sets table_start or expect_factor on parens): commas in
        // ORDER BY a, b or LIMIT 0, 1 stay expression commas, subquery '(' via is_subq
        // still scans inner tables, and parent frame's table-list clause is untouched
        // so after outer ')' pop a table-list comma still arms real outer tables.
        f.kind = ScanFrame::kClause;
        f.clause = ScanFrame::kClExpr;
        f.expect_factor = false;
      } else if (kw_is(tk, "JOIN") || kw_is(tk, "STRAIGHT_JOIN")) {
        f.expect_factor = true;
      } else if (kw_is(tk, "ON") || kw_is(tk, "USING")) {
        f.expect_factor = false;
      }
    }
    ++i;
  }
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
      // Qualified reference: performance_schema.X with X not on the allow-list
      // (pfs_table_allowed checked above on t[i]) is denied fail closed unconditionally.
      // Two-part names are never restricted to table positions and never exempted by a
      // table alias named performance_schema; this deliberately also refuses a
      // schema-qualified column spelling performance_schema.col (and 3-part names with
      // a non-allow-listed middle name) rather than tracking positions or aliases.
      if (i >= 2 && identifier_is(t[i - 2], "performance_schema")) return true;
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
        scan_detail::kw_is(t[i], "LATERAL") || scan_detail::kw_is(t[i], "JSON_TABLE") ||
        scan_detail::kw_is(t[i], "DUAL"))
      continue;  // LATERAL / JSON_TABLE introduce derived data, and unquoted DUAL is MySQL's
                 // pseudo-table (from_tables: DUAL_SYM); backquoted `DUAL` is a table name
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

// The sys schema under mcp.deny_system_schemas. sys is views, functions and procedures
// over Performance Schema tables (sys.processlist and sys.session show other sessions'
// statement text; sys.ps_thread_stack() returns it). A view raises no table access event
// of its own and its Performance Schema base tables raise none either, so the "no table
// access in sys" rule of table_violation never sees them: checked live, an account with
// SELECT on sys.* and performance_schema.* read sys.processlist. So sys is refused in the
// statement text, and without recognising positions:
//   - any name qualified with sys ("sys" "." name), whatever it names (a view, a
//     routine; also a column of a table aliased sys, which is over-blocking that fails
//     closed), in every quoting mode;
//   - every statement while sys is the current schema or the current schema cannot be
//     read, except the USE that leaves it (sql_command change_db): an unqualified name
//     can only reach sys through the current schema. SELECT DATABASE(), spelled exactly
//     so, is let through as well: the mysql client of 8.4 sends it before every USE,
//     and could not leave sys otherwise.
inline bool sys_schema_tokens(const std::vector<Token> &t) {
  for (size_t i = 0; i + 2 < t.size(); ++i)
    if (identifier_is(t[i], "sys") && t[i + 1].kind == Token::kPunct && t[i + 1].text == "." &&
        (t[i + 2].kind == Token::kWord || t[i + 2].kind == Token::kQuotedIdent ||
         (t[i + 2].kind == Token::kPunct && t[i + 2].text == "*")))
      return true;
  return false;
}

inline bool uses_sys_schema(std::string_view cmd, const char *query, size_t len,
                            std::string_view current_schema, bool schema_known,
                            unsigned long server_version = 0) {
  if ((!schema_known || ieq(current_schema, "sys")) && cmd != "change_db" &&
      !ieq(std::string_view(query, len), "SELECT DATABASE()"))
    return true;
  for (bool escapes : {true, false})
    for (bool ansi : {false, true})
      if (sys_schema_tokens(tokenize(query, len, escapes, ansi, server_version))) return true;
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
