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
  enum Kind : unsigned char { kWord, kQuotedIdent, kPunct };
  Kind kind;
  std::string_view text;  // words upper-cased; quoted identifiers as written, unquoted
};

// The tokens of one reading of a statement. A statement at the size cap can be a token
// per byte, in each of four readings, so what a token costs is what a scan costs: with a
// std::string in every token that was 40 bytes a token and about 190 MB for one
// statement. Here a token is 12 bytes, a position and a length in one text buffer the
// list owns (the upper-cased words, the unquoted identifiers and the punctuation, in
// order: never more bytes than the statement has). operator[] and iteration hand out
// Token values whose text points into that buffer, valid for as long as the list is
// alive and not assigned to. Positions are 32-bit: a statement is at most
// max_allowed_packet (1 GiB) long.
class Tokens {
 public:
  size_t size() const { return slots_.size(); }
  bool empty() const { return slots_.empty(); }
  Token operator[](size_t i) const {
    const Slot &s = slots_[i];
    return {s.kind, std::string_view(text_.data() + s.pos, s.len)};
  }
  class const_iterator {
   public:
    const_iterator(const Tokens *list, size_t i) : list_(list), i_(i) {}
    Token operator*() const { return (*list_)[i_]; }
    const_iterator &operator++() {
      ++i_;
      return *this;
    }
    bool operator!=(const const_iterator &o) const { return i_ != o.i_; }

   private:
    const Tokens *list_;
    size_t i_;
  };
  const_iterator begin() const { return const_iterator(this, 0); }
  const_iterator end() const { return const_iterator(this, slots_.size()); }

  // For tokenize(): a token is the bytes put() between open() and close().
  void reserve_text(size_t n) { text_.reserve(n); }
  void open() { open_ = text_.size(); }
  void put(char c) { text_.push_back(c); }
  void close(Token::Kind kind) {
    slots_.push_back({static_cast<uint32_t>(open_), static_cast<uint32_t>(text_.size() - open_),
                      kind});
  }

 private:
  struct Slot {
    uint32_t pos, len;
    Token::Kind kind;
  };
  std::vector<Slot> slots_;
  std::string text_;
  size_t open_ = 0;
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
inline Tokens tokenize(const char *s, size_t n, bool backslash_escapes = true,
                       bool ansi_quotes = false, unsigned long server_version = 0) {
  Tokens out;
  out.reserve_text(n);
  size_t i = 0;
  bool in_exec_comment = false;
  // Offset just past the last unquoted identifier word: a '.' exactly there, followed by
  // an identifier character, is the server's identifier separator.
  size_t ident_end = static_cast<size_t>(-1);
  bool force_ident = false;  // the next word directly follows an identifier separator
  const auto push_word = [&](size_t from, size_t to) {
    out.open();
    for (size_t k = from; k < to; ++k)
      out.put(static_cast<char>(std::toupper(static_cast<unsigned char>(s[k]))));
    out.close(Token::kWord);
  };
  const auto push_punct = [&](char c) {
    out.open();
    out.put(c);
    out.close(Token::kPunct);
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
        push_punct(s[r]);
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
      out.open();
      ++i;
      while (i < n) {
        if (s[i] == q && i + 1 < n && s[i + 1] == q) {
          out.put(q);
          i += 2;
        } else if (s[i] == q) {
          ++i;
          break;
        } else {
          out.put(s[i++]);
        }
      }
      out.close(Token::kQuotedIdent);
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
        // Identifier separator: an identifier follows. (The word before it is an
        // identifier to the server even when spelled like a keyword, `where.a`; the
        // checks here match such a word as the keyword, which can only refuse more.)
        push_punct('.');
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
    push_punct(c);
    ++i;
  }
  return out;
}

inline bool word_is(const Tokens &t, size_t i, std::string_view w) {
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
// Every way the server may read one statement text. Where a quoted string ends depends on
// sql_mode, which a session may change: NO_BACKSLASH_ESCAPES decides whether a backslash
// escapes inside a string, ANSI_QUOTES whether "..." is a string or an identifier. Each
// text check runs on every reading and refuses when any of them finds a violation.
// tokenize() consults the first flag only at a backslash and the second only at a double
// quote, so a text without that byte has one reading for both values and is tokenized
// once for them: most statements have a single reading. The readings are made once per
// statement and shared by all checks (each check tokenizing the text four times for
// itself cost twelve passes over a large statement before it started).
//
// What is kept of a reading is not its tokens but what the checks ask of them
// (ReadingFacts): every check's token scan is run on a reading as soon as it is
// tokenized, and the tokens are freed before the next reading is made. So one token list
// is alive at a time, whatever the number of readings, and none while the checks decide.
// Keeping the four lists of a statement at the size cap for the checks was most of the
// memory a scan took.

// The SET assignments of max_execution_time in one reading (see time_limit_sets).
struct TimeLimitSets {
  bool unbounded = false;      // one lifts the limit whatever the floor is
  unsigned long long max = 0;  // the largest literal assigned otherwise
  bool raises(unsigned long long floor) const { return unbounded || max > floor; }
};

// How the identifier performance_schema appears in one reading (see pfs_names).
struct PfsNames {
  bool qualified = false;  // as the qualifier of something not on the allow-list
  bool bare = false;       // with no "." after it
};

struct ReadingFacts {
  bool reads_file_writes_or_locks = false;
  bool sets_global = false;
  bool calls_into_tool_pack = false;
  bool has_subquery = false;
  PfsNames pfs;             // pfs_names
  bool sys_schema = false;  // sys_schema_tokens
  TimeLimitSets time_limit_sets;
};

struct Readings {
  std::vector<ReadingFacts> facts;  // one for each distinct reading
};

// Defined below, after the token scans it runs.
inline Readings read_statement(const char *query, size_t len, unsigned long server_version = 0);

// Statements longer than this are refused while any text check is in effect. The checks
// run in the statement-start callback, before the watchdog knows the statement and where
// KILL QUERY does not reach, and their time and memory grow with the text (up to a token
// per byte): a 64 MB statement, the server's default max_allowed_packet, would hold a
// core for seconds and gigabytes of memory per session.
constexpr size_t kMaxScannedStatementBytes = 1024 * 1024;

inline bool statement_too_long_to_scan(size_t len) { return len > kMaxScannedStatementBytes; }

inline bool reads_file_writes_or_locks(const Tokens &t) {
  for (size_t i = 0; i < t.size(); ++i) {
    // LOAD_FILE is a native function: a backquoted or ANSI-quoted name followed by '('
    // resolves to it too (confirmed on 8.4). A quoted name NOT followed by '(' is a column
    // or table name and reads no file, so the negative control stays allowed.
    const Token tok = t[i];  // read once: this loop is most of a scan's time unoptimised
    if (tok.kind == Token::kPunct) continue;
    if (ieq(tok.text, "LOAD_FILE") && i + 1 < t.size() && t[i + 1].kind == Token::kPunct &&
        t[i + 1].text == "(")
      return true;
    if (tok.kind != Token::kWord) continue;
    if (tok.text == "INTO" && (word_is(t, i + 1, "OUTFILE") || word_is(t, i + 1, "DUMPFILE")))
      return true;
    if (tok.text == "FOR" && (word_is(t, i + 1, "UPDATE") || word_is(t, i + 1, "SHARE")))
      return true;
    if (tok.text == "LOCK" && word_is(t, i + 1, "IN") && word_is(t, i + 2, "SHARE") &&
        word_is(t, i + 3, "MODE"))
      return true;
  }
  return false;
}

// A SET that changes global or persisted settings (session SET and user variables are fine).
inline bool set_is_global(const Tokens &t) {
  for (const Token &tok : t) {
    if (tok.kind != Token::kWord || tok.text.size() < 6) continue;  // "GLOBAL" is the shortest
    if (tok.text == "GLOBAL" || tok.text == "PERSIST" || tok.text == "PERSIST_ONLY" ||
        tok.text == "@@GLOBAL" || tok.text == "@@PERSIST" || tok.text == "@@PERSIST_ONLY")
      return true;
  }
  return false;
}

// CALL mysql_mcp.<routine>(...): a schema-qualified call into the tool pack.
inline bool call_into_tool_pack(const Tokens &t) {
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
inline bool has_subquery(const Tokens &t) {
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
inline bool hides_table_reads(std::string_view cmd, const Readings &readings) {
  if (cmd == "check" || cmd == "checksum") return true;
  if (cmd != "set_option" && cmd != "do" && cmd != "call" && cmd.substr(0, 5) != "show_")
    return false;
  // Every quoting mode, as the other scans: with only the two non-ANSI readings, a
  // backslash-escaped quote next to an ANSI-quoted identifier put the subquery inside
  // a string in both (SET @a = '\\'', @"\\" = 1, @v = (SELECT ...), @"x" = 1, @b = 'y').
  for (const ReadingFacts &f : readings.facts)
    if (f.has_subquery) return true;
  return false;
}

inline bool hides_table_reads(std::string_view cmd, const char *query, size_t len,
                              unsigned long server_version = 0) {
  return hides_table_reads(cmd, read_statement(query, len, server_version));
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
                                       const Readings &readings,
                                       std::string_view client_charset = {}) {
  if (!read_only_command(cmd)) return "mcp.read_only";
  if (charset_text_scan_unsafe(client_charset, query, len)) return "mcp.read_only";
  for (const ReadingFacts &f : readings.facts) {
    if (f.reads_file_writes_or_locks) return "mcp.read_only";
    if (cmd == "set_option" && f.sets_global) return "mcp.read_only";
    if (cmd == "call" && !f.calls_into_tool_pack) return "mcp.read_only";
  }
  return nullptr;
}

inline const char *read_only_violation(std::string_view cmd, const char *query, size_t len,
                                       unsigned long server_version = 0,
                                       std::string_view client_charset = {}) {
  if (!read_only_command(cmd)) return "mcp.read_only";
  if (charset_text_scan_unsafe(client_charset, query, len)) return "mcp.read_only";
  return read_only_violation(cmd, query, len, read_statement(query, len, server_version),
                             client_charset);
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

// The SET assignments of the session's max_execution_time in one reading: whether one of
// them lifts the limit whatever the floor is (to 0, or to anything but a literal: DEFAULT,
// an expression, a variable), and otherwise the largest literal assigned.
//
// The server does not look a system variable up by the bytes of its name but under the
// collation of system names, utf8mb3_general_ci (set_var.cc: the variable hashes are
// collation_unordered_map over system_charset_info). Checked on 8.4.11 and 26.10.0:
//   - SET SESSION max_éxecution_time = 0 and SET_VAR(max_éxecution_time = 0) set
//     max_execution_time, as does any other spelling whose letters that collation weighs
//     like the ASCII ones. The collation is not reimplemented here: every such spelling
//     that is not the ASCII name in some letter case has a byte >= 0x80, so an
//     assignment to ANY name with such a byte counts as one that lifts the limit,
//     whatever it names and whatever is assigned.
//   - The collation pads with spaces, so SET `max_execution_time ` = 0 sets it too (a
//     trailing tab or a leading space does not). Trailing spaces of a quoted name are
//     ignored here as well; a trailing U+00A0, which also works, has bytes >= 0x80.
// What the first rule refuses under a floor beyond system variables: SET of a user
// variable whose unquoted name has such a byte (SET @é = 1; the tokenizer ends an
// unquoted "@" name at the first one, so the rest reads as a name of its own) and an
// "=" comparison of such a column inside a SET expression. SET @`é` = 1, and such bytes
// in values and strings, are not affected.
inline TimeLimitSets time_limit_sets(const Tokens &t) {
  TimeLimitSets sets;
  // Every assignment, "=" or ":=", and the name in front of it.
  for (size_t eq = 1; eq < t.size(); ++eq) {
    if (!(t[eq].kind == Token::kPunct && t[eq].text == "=")) continue;
    size_t i = eq - 1;
    if (t[i].kind == Token::kPunct && t[i].text == ":") {
      if (i == 0) continue;
      --i;
    }
    // The variable name may be quoted: SET `max_execution_time` = 0,
    // SET @@session.`max_execution_time` = 0 and SET @@`max_execution_time` = 0 all
    // assign the system variable.
    const Token tok = t[i];
    if (tok.kind != Token::kWord && tok.kind != Token::kQuotedIdent) continue;
    const bool user_var_quoted = tok.kind == Token::kQuotedIdent && i >= 1 &&
                                 t[i - 1].kind == Token::kWord && t[i - 1].text == "@";
    if (user_var_quoted) continue;
    std::string_view name = tok.text;
    if (tok.kind == Token::kQuotedIdent)
      while (!name.empty() && name.back() == ' ') name.remove_suffix(1);
    const bool foreign = has_non_ascii_bytes(name.data(), name.size());
    if (!foreign && !ieq(name, "MAX_EXECUTION_TIME") &&
        !(tok.kind == Token::kWord && name == "@@MAX_EXECUTION_TIME"))
      continue;
    const size_t j = eq + 1;
    const bool literal = j < t.size() && t[j].kind == Token::kWord &&
                         (j + 1 == t.size() || (t[j + 1].kind == Token::kPunct &&
                                                (t[j + 1].text == "," || t[j + 1].text == ";")));
    if (foreign || !literal || !all_digits(t[j].text)) {
      sets.unbounded = true;
      continue;
    }
    const unsigned long long v = std::stoull(std::string(t[j].text));
    if (v == 0) sets.unbounded = true;
    if (v > sets.max) sets.max = v;
  }
  return sets;
}

// A SET of the session's max_execution_time that would lift the floor: to 0, above it, or
// to anything but a literal.
inline bool set_raises_time_limit(const Tokens &t, unsigned long long floor) {
  return time_limit_sets(t).raises(floor);
}

// An optimizer hint (/*+ ... */) that sets the statement's time limit, either
// MAX_EXECUTION_TIME(n) or SET_VAR(max_execution_time = n), to 0, above the floor, or to
// something that is not a literal. Searched in the raw text, so a hint-like string literal
// is also refused; that only errs on the safe side.
// SET_VAR names its variable under the same collation as SET (see time_limit_sets), so a
// SET_VAR whose variable name has a byte >= 0x80 is refused as well, whatever it names:
// SET_VAR(max_éxecution_time = 5) sets max_execution_time. The name is what stands
// between SET_VAR and its '='; the value after the '=' may hold any bytes.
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
    k = 0;
    while ((k = body.find("SET_VAR", k)) != std::string::npos) {
      k += std::strlen("SET_VAR");
      size_t eq = body.find('=', k);
      if (eq == std::string::npos) eq = body.size();
      if (has_non_ascii_bytes(body.data() + k, eq - k)) return true;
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
                                        unsigned long long floor, const Readings &readings) {
  if (floor == 0) return nullptr;
  if (hint_raises_time_limit(query, len, floor)) return "mcp.max_execution_time_ms";
  if (cmd == "set_option") {
    for (const ReadingFacts &f : readings.facts)
      if (f.time_limit_sets.raises(floor)) return "mcp.max_execution_time_ms";
  }
  return nullptr;
}

inline const char *time_limit_violation(std::string_view cmd, const char *query, size_t len,
                                        unsigned long long floor, unsigned long server_version = 0) {
  if (floor == 0) return nullptr;
  if (cmd != "set_option") return time_limit_violation(cmd, query, len, floor, Readings{});
  return time_limit_violation(cmd, query, len, floor, read_statement(query, len, server_version));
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

// ----- Performance Schema under mcp.deny_system_schemas ---------------------------------
//
// Performance Schema engines raise no table access event, so the rule is enforced on the
// statement text. It does not recognise table positions, aliases or CTE scopes (a scanner
// that did was bypassed through a nested WITH, and cost O(names^2)); it has two parts:
//   - While performance_schema is the current schema, or the current schema cannot be
//     read, every statement is refused except the USE that leaves it (sql_command
//     change_db) and SELECT DATABASE() spelled exactly so (the mysql client of 8.4 sends
//     it before every USE). An unqualified name reaches a Performance Schema table only
//     through the current schema, and the server binds it when the statement is parsed
//     (a prepared statement's names at PREPARE), which is when this check runs.
//   - Elsewhere, the identifier performance_schema is looked for in every reading
//     (pfs_names), and the statement is refused when any reading has it
//       (a) followed by "." and anything but a name on pfs_table_allowed, in every
//           statement: another table, ".*", a routine, a column of a table aliased
//           performance_schema; or
//       (b) with no "." after it, in a SHOW statement (sql_command "show_...", see
//           takes_bare_schema_name). SHOW is where the grammar takes a schema name on
//           its own (sql_yacc.yy opt_db and SHOW CREATE DATABASE): SHOW TABLES / TABLE
//           STATUS / TRIGGERS / EVENTS / OPEN TABLES FROM performance_schema, SHOW
//           COLUMNS / INDEX FROM t FROM performance_schema, SHOW CREATE DATABASE
//           performance_schema.
//     In any other statement a performance_schema without a "." is a table, column or
//     alias of that name and reads nothing from the Performance Schema: with another
//     current schema a table there is reached only by its qualified name, which is (a).
//     It is allowed, because the literal 'performance_schema' becomes exactly that
//     identifier in a reading whose strings end elsewhere than the server's did: the
//     tool pack's search runs ... LIKE 'it\'s' AND TABLE_SCHEMA NOT IN
//     ('information_schema', 'performance_schema', ...), and without backslash escapes
//     the first string ends at the backslash and the list is read as code. Refusing (b)
//     everywhere refused every such search for a pattern with an apostrophe.
//     The other places a statement names a schema without a table do not come here with
//     another current schema in effect: USE is refused from the next statement on (first
//     part), and EXPLAIN ... FOR SCHEMA performance_schema makes it the current schema
//     before the statement's event is raised (sql_parse.cc mysql_execute_command,
//     mysql_opt_change_db; checked live on 8.4.11 and 26.10.0, for the name as an
//     identifier and as a string), so the first part refuses it. CREATE / ALTER / DROP
//     DATABASE read nothing.
//     Text inside string literals is not an identifier and does not count.
// Both parts fail closed. (a) and (b) are decided per reading and never require the
// name to be an identifier in every reading: the text is the client's, and it could
// hide a real identifier from one of them.
// What (a) depends on, now that (b) no longer backs it up outside SHOW: that between
// performance_schema and its "." the tokenizer yields no token where the server's lexer
// yields none (comments, a version-skipped /*!NNNNN */ body, the dropped literal "1.e").
// A caller that passes server_version 0 keeps every executable comment's body as code,
// so for it "performance_schema /*!999999 x */ .threads" is not qualified; the
// component always passes the running server's version (it refuses to load without).
inline PfsNames pfs_names(const Tokens &t) {
  PfsNames names;
  for (size_t i = 0; i < t.size(); ++i) {
    if (!identifier_is(t[i], "performance_schema")) continue;
    if (!(i + 1 < t.size() && t[i + 1].kind == Token::kPunct && t[i + 1].text == ".")) {
      names.bare = true;
      continue;
    }
    const bool allowed = i + 2 < t.size() &&
                         (t[i + 2].kind == Token::kWord || t[i + 2].kind == Token::kQuotedIdent) &&
                         pfs_table_allowed(t[i + 2].text);
    if (!allowed) names.qualified = true;
  }
  return names;
}

// The statements whose grammar takes a schema name without a table after it, as an
// identifier: the SHOW statements (every SHOW has a sql_command that starts with
// "show_", on 8.4 through 26.10; read_only_command goes by the same prefix).
inline bool takes_bare_schema_name(std::string_view cmd) { return cmd.substr(0, 5) == "show_"; }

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

// True while the session may not run ordinary statements because of its current schema:
// the schema is `denied_schema` or unknown, and the statement is neither the USE that
// leaves it nor the client's SELECT DATABASE().
inline bool current_schema_refuses(std::string_view denied_schema, std::string_view cmd,
                                   const char *query, size_t len,
                                   std::string_view current_schema, bool schema_known) {
  return (!schema_known || ieq(current_schema, denied_schema)) && cmd != "change_db" &&
         !ieq(std::string_view(query, len), "SELECT DATABASE()");
}

inline bool reads_pfs_history(std::string_view cmd, const char *query, size_t len,
                              const Readings &readings, std::string_view current_schema,
                              bool schema_known) {
  if (current_schema_refuses("performance_schema", cmd, query, len, current_schema, schema_known))
    return true;
  if (cmd == "change_db") return false;  // USE performance_schema: refused from then on
  const bool bare_counts = takes_bare_schema_name(cmd);
  for (const ReadingFacts &f : readings.facts)
    if (f.pfs.qualified || (bare_counts && f.pfs.bare)) return true;
  return false;
}

inline bool reads_pfs_history(std::string_view cmd, const char *query, size_t len,
                              std::string_view current_schema, bool schema_known,
                              unsigned long server_version = 0) {
  return reads_pfs_history(cmd, query, len, read_statement(query, len, server_version),
                           current_schema, schema_known);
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
inline bool sys_schema_tokens(const Tokens &t) {
  for (size_t i = 0; i + 2 < t.size(); ++i)
    if (identifier_is(t[i], "sys") && t[i + 1].kind == Token::kPunct && t[i + 1].text == "." &&
        (t[i + 2].kind == Token::kWord || t[i + 2].kind == Token::kQuotedIdent ||
         (t[i + 2].kind == Token::kPunct && t[i + 2].text == "*")))
      return true;
  return false;
}

inline Readings read_statement(const char *query, size_t len, unsigned long server_version) {
  const bool has_backslash = len != 0 && std::memchr(query, '\\', len) != nullptr;
  const bool has_dquote = len != 0 && std::memchr(query, '"', len) != nullptr;
  Readings r;
  for (bool escapes : {true, false}) {
    if (!escapes && !has_backslash) continue;
    for (bool ansi : {false, true}) {
      if (ansi && !has_dquote) continue;
      const Tokens t = tokenize(query, len, escapes, ansi, server_version);
      ReadingFacts f;
      f.reads_file_writes_or_locks = reads_file_writes_or_locks(t);
      f.sets_global = set_is_global(t);
      f.calls_into_tool_pack = call_into_tool_pack(t);
      f.has_subquery = has_subquery(t);
      f.pfs = pfs_names(t);
      f.sys_schema = sys_schema_tokens(t);
      f.time_limit_sets = time_limit_sets(t);
      r.facts.push_back(f);
    }
  }
  return r;
}

inline bool uses_sys_schema(std::string_view cmd, const char *query, size_t len,
                            const Readings &readings, std::string_view current_schema,
                            bool schema_known) {
  if (current_schema_refuses("sys", cmd, query, len, current_schema, schema_known)) return true;
  for (const ReadingFacts &f : readings.facts)
    if (f.sys_schema) return true;
  return false;
}

inline bool uses_sys_schema(std::string_view cmd, const char *query, size_t len,
                            std::string_view current_schema, bool schema_known,
                            unsigned long server_version = 0) {
  return uses_sys_schema(cmd, query, len, read_statement(query, len, server_version),
                         current_schema, schema_known);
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
