#include "driftcheck/core/redact.hpp"

#include <algorithm>
#include <array>
#include <string>
#include <string_view>

namespace dc::redact {

namespace {

constexpr bool is_ascii_alnum(char ch) noexcept {
  return (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9');
}

constexpr bool is_token_char(char ch) noexcept {
  return is_ascii_alnum(ch) || ch == '_' || ch == '-' || ch == '.' || ch == '~' || ch == '+' ||
         ch == '/' || ch == '=';
}

constexpr bool is_word_token_char(char ch) noexcept {
  return is_ascii_alnum(ch) || ch == '_' || ch == '-';
}

constexpr char to_upper_ascii(char ch) noexcept {
  return (ch >= 'a' && ch <= 'z') ? static_cast<char>(ch - ('a' - 'A')) : ch;
}

[[nodiscard]] bool starts_with_ci(std::string_view text, std::size_t pos,
                                  std::string_view prefix) noexcept {
  if (pos + prefix.size() > text.size()) {
    return false;
  }
  for (std::size_t i = 0; i < prefix.size(); ++i) {
    if (to_upper_ascii(text[pos + i]) != to_upper_ascii(prefix[i])) {
      return false;
    }
  }
  return true;
}

[[nodiscard]] std::string upper_copy(std::string_view sv) {
  std::string out(sv);
  std::ranges::transform(out, out.begin(), to_upper_ascii);
  return out;
}

[[nodiscard]] bool is_sensitive_key_name(std::string_view key) {
  const std::string upper = upper_copy(key);
  static constexpr std::array<std::string_view, 18> kExactKeys = {
      "PASSWORD",    "PASSWD",     "PWD",           "SECRET",       "TOKEN",
      "API_KEY",     "APIKEY",     "AUTH_TOKEN",    "ACCESS_TOKEN", "REFRESH_TOKEN",
      "PRIVATE_KEY", "SECRET_KEY", "CLIENT_SECRET", "GITHUB_TOKEN", "GH_TOKEN",
      "NPM_TOKEN",   "PYPI_TOKEN", "DATABASE_URL"};
  static constexpr std::array<std::string_view, 7> kSuffixes = {
      "_TOKEN", "_SECRET", "_API_KEY", "_PASSWORD", "_PASSWD", "_PRIVATE_KEY", "_ACCESS_KEY"};
  return std::ranges::any_of(kExactKeys,
                             [&upper](std::string_view candidate) { return upper == candidate; }) ||
         std::ranges::any_of(kSuffixes,
                             [&upper](std::string_view suffix) { return upper.ends_with(suffix); });
}

[[nodiscard]] std::string redact_pem_blocks(std::string_view input) {
  std::string out;
  out.reserve(input.size());
  std::size_t pos = 0;

  while (pos < input.size()) {
    const std::size_t begin = input.find("-----BEGIN ", pos);
    if (begin == std::string_view::npos) {
      out.append(input.substr(pos));
      break;
    }

    const std::size_t header_end = input.find("-----", begin + 11U);
    if (header_end == std::string_view::npos) {
      out.append(input.substr(pos));
      break;
    }

    const std::string_view label = input.substr(begin + 11U, header_end - (begin + 11U));
    if (label.find("PRIVATE KEY") == std::string_view::npos) {
      out.append(input.substr(pos, (header_end + 5U) - pos));
      pos = header_end + 5U;
      continue;
    }

    out.append(input.substr(pos, begin - pos));
    out.append("[REDACTED:PRIVATE_KEY]");

    const std::size_t end_marker = input.find("-----END ", header_end + 5U);
    if (end_marker == std::string_view::npos) {
      break;
    }
    const std::size_t end_close = input.find("-----", end_marker + 9U);
    pos = (end_close == std::string_view::npos) ? input.size() : (end_close + 5U);
  }

  return out;
}

[[nodiscard]] bool match_bearer_token_at(std::string_view input, std::size_t pos,
                                         std::size_t& out_ws, std::size_t& out_end) noexcept {
  const bool boundary_ok = (pos == 0U) || !is_ascii_alnum(input[pos - 1U]);
  if (!boundary_ok || !starts_with_ci(input, pos, "bearer")) {
    return false;
  }

  std::size_t ws = pos + 6U;
  if (ws >= input.size() || (input[ws] != ' ' && input[ws] != '\t')) {
    return false;
  }
  while (ws < input.size() && (input[ws] == ' ' || input[ws] == '\t')) {
    ++ws;
  }

  std::size_t end = ws;
  while (end < input.size() && is_token_char(input[end])) {
    ++end;
  }

  const std::string_view tok = input.substr(ws, end - ws);
  if (tok.size() < 6U || tok == "[REDACTED]" || tok.starts_with("${")) {
    return false;
  }

  out_ws = ws;
  out_end = end;
  return true;
}

[[nodiscard]] std::string redact_bearer_tokens(std::string_view input) {
  std::string out;
  out.reserve(input.size());
  std::size_t pos = 0;

  while (pos < input.size()) {
    std::size_t ws = 0;
    std::size_t end = 0;
    if (match_bearer_token_at(input, pos, ws, end)) {
      out.append(input.substr(pos, ws - pos));
      out.append("[REDACTED]");
      pos = end;
      continue;
    }
    out.push_back(input[pos]);
    ++pos;
  }

  return out;
}

[[nodiscard]] std::string redact_url_userinfo(std::string_view input) {
  std::string out;
  out.reserve(input.size());
  std::size_t pos = 0;

  while (pos < input.size()) {
    const std::size_t scheme_sep = input.find("://", pos);
    if (scheme_sep == std::string_view::npos) {
      out.append(input.substr(pos));
      break;
    }

    const std::size_t auth_start = scheme_sep + 3U;
    out.append(input.substr(pos, auth_start - pos));

    std::size_t scan = auth_start;
    std::size_t at_pos = std::string_view::npos;
    while (scan < input.size()) {
      const char ch = input[scan];
      if (ch == '@') {
        at_pos = scan;
        break;
      }
      if (ch == '/' || ch == '?' || ch == '#' || ch == ' ' || ch == '\t' || ch == '\r' ||
          ch == '\n' || ch == '"' || ch == '\'') {
        break;
      }
      ++scan;
    }

    if (at_pos != std::string_view::npos) {
      const std::string_view userinfo = input.substr(auth_start, at_pos - auth_start);
      const std::size_t colon = userinfo.find(':');
      if (colon != std::string_view::npos && colon + 1U < userinfo.size()) {
        out.append("[REDACTED]@");
        pos = at_pos + 1U;
        continue;
      }
    }

    pos = auth_start;
  }

  return out;
}

struct TokenPattern {
  std::string_view prefix;
  std::size_t min_tail;
  std::string_view replacement;
  bool upper_alnum_only;
};

[[nodiscard]] std::size_t match_token_prefix(std::string_view input, std::size_t pos,
                                             std::string_view& out_replacement) {
  static constexpr std::array<TokenPattern, 13> kPatterns = {{
      {.prefix = "github_pat_",
       .min_tail = 12,
       .replacement = "[REDACTED:GITHUB_TOKEN]",
       .upper_alnum_only = false},
      {.prefix = "ghp_",
       .min_tail = 10,
       .replacement = "[REDACTED:GITHUB_TOKEN]",
       .upper_alnum_only = false},
      {.prefix = "gho_",
       .min_tail = 10,
       .replacement = "[REDACTED:GITHUB_TOKEN]",
       .upper_alnum_only = false},
      {.prefix = "ghu_",
       .min_tail = 10,
       .replacement = "[REDACTED:GITHUB_TOKEN]",
       .upper_alnum_only = false},
      {.prefix = "ghs_",
       .min_tail = 10,
       .replacement = "[REDACTED:GITHUB_TOKEN]",
       .upper_alnum_only = false},
      {.prefix = "ghr_",
       .min_tail = 10,
       .replacement = "[REDACTED:GITHUB_TOKEN]",
       .upper_alnum_only = false},
      {.prefix = "xoxb-",
       .min_tail = 10,
       .replacement = "[REDACTED:SLACK_TOKEN]",
       .upper_alnum_only = false},
      {.prefix = "xoxp-",
       .min_tail = 10,
       .replacement = "[REDACTED:SLACK_TOKEN]",
       .upper_alnum_only = false},
      {.prefix = "xoxa-",
       .min_tail = 10,
       .replacement = "[REDACTED:SLACK_TOKEN]",
       .upper_alnum_only = false},
      {.prefix = "npm_",
       .min_tail = 12,
       .replacement = "[REDACTED:NPM_TOKEN]",
       .upper_alnum_only = false},
      {.prefix = "pypi-",
       .min_tail = 12,
       .replacement = "[REDACTED:PYPI_TOKEN]",
       .upper_alnum_only = false},
      {.prefix = "sk-",
       .min_tail = 16,
       .replacement = "[REDACTED:API_KEY]",
       .upper_alnum_only = false},
      {.prefix = "AKIA",
       .min_tail = 16,
       .replacement = "[REDACTED:AWS_KEY]",
       .upper_alnum_only = true},
  }};

  const bool boundary = (pos == 0U) || !is_ascii_alnum(input[pos - 1U]);
  if (!boundary) {
    return 0U;
  }

  for (const auto& pat : kPatterns) {
    if (!input.substr(pos).starts_with(pat.prefix)) {
      continue;
    }
    std::size_t end = pos + pat.prefix.size();
    while (end < input.size()) {
      const char ch = input[end];
      const bool ok = pat.upper_alnum_only ? ((ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9'))
                                           : (is_word_token_char(ch) || ch == '_');
      if (!ok) {
        break;
      }
      ++end;
    }
    if (end - (pos + pat.prefix.size()) >= pat.min_tail) {
      out_replacement = pat.replacement;
      return end - pos;
    }
  }
  return 0U;
}

[[nodiscard]] std::string redact_known_tokens(std::string_view input) {
  std::string out;
  out.reserve(input.size());
  std::size_t pos = 0;

  while (pos < input.size()) {
    std::string_view replacement;
    const std::size_t match_len = match_token_prefix(input, pos, replacement);
    if (match_len > 0U) {
      out.append(replacement);
      pos += match_len;
      continue;
    }
    out.push_back(input[pos]);
    ++pos;
  }
  return out;
}

[[nodiscard]] constexpr bool is_unquoted_delimiter(char ch) noexcept {
  return ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == ',' || ch == ';' ||
         ch == '}' || ch == ']';
}

[[nodiscard]] std::size_t find_value_end(std::string_view line, std::size_t val_start, bool quoted,
                                         char quote_char) noexcept {
  if (quoted) {
    std::size_t cur = val_start;
    while (cur < line.size()) {
      if (line[cur] == '\\' && cur + 1U < line.size()) {
        cur += 2U;
        continue;
      }
      if (line[cur] == quote_char) {
        return cur;
      }
      ++cur;
    }
    return line.size();
  }

  const std::string_view tail = line.substr(val_start);
  if (tail.starts_with("[REDACTED]") || tail.starts_with("[REDACTED:")) {
    const std::size_t close = line.find(']', val_start);
    if (close != std::string_view::npos &&
        (close + 1U == line.size() || is_unquoted_delimiter(line[close + 1U]))) {
      return close + 1U;
    }
  }

  std::size_t cur = val_start;
  while (cur < line.size()) {
    if (is_unquoted_delimiter(line[cur])) {
      break;
    }
    ++cur;
  }
  return cur;
}

[[nodiscard]] bool try_redact_key_value_at(std::string_view line, std::size_t pos, std::string& out,
                                           std::size_t& out_next_pos) {
  std::size_t key_end = pos;
  while (key_end < line.size() && (is_ascii_alnum(line[key_end]) || line[key_end] == '_')) {
    ++key_end;
  }
  const std::string_view key = line.substr(pos, key_end - pos);
  if (!is_sensitive_key_name(key)) {
    out.append(key);
    out_next_pos = key_end;
    return true;
  }

  std::size_t sep = key_end;
  if (sep < line.size() && (line[sep] == '"' || line[sep] == '\'')) {
    ++sep;
  }
  while (sep < line.size() && (line[sep] == ' ' || line[sep] == '\t')) {
    ++sep;
  }
  if (sep >= line.size() || (line[sep] != '=' && line[sep] != ':')) {
    out.append(key);
    out_next_pos = key_end;
    return true;
  }

  ++sep;
  while (sep < line.size() && (line[sep] == ' ' || line[sep] == '\t')) {
    ++sep;
  }

  const bool quoted = sep < line.size() && (line[sep] == '"' || line[sep] == '\'');
  const char quote_char = quoted ? line[sep] : '\0';
  const std::size_t val_start = quoted ? (sep + 1U) : sep;
  const std::size_t val_end = find_value_end(line, val_start, quoted, quote_char);
  const std::string_view value = line.substr(val_start, val_end - val_start);

  if (value.empty() || value == "[REDACTED]" || value.starts_with("[REDACTED:") ||
      value.starts_with("${") || value.starts_with("$(")) {
    out.append(line.substr(pos, val_end - pos));
    out_next_pos = val_end;
    return true;
  }

  out.append(line.substr(pos, val_start - pos));
  out.append("[REDACTED]");
  out_next_pos = val_end;
  return true;
}

[[nodiscard]] std::string redact_line_key_values(std::string_view line) {
  std::string out;
  out.reserve(line.size());
  std::size_t pos = 0;

  while (pos < line.size()) {
    const bool at_ident_start =
        (is_ascii_alnum(line[pos]) || line[pos] == '_') &&
        (pos == 0U || (!is_ascii_alnum(line[pos - 1U]) && line[pos - 1U] != '_'));
    if (!at_ident_start) {
      out.push_back(line[pos]);
      ++pos;
      continue;
    }

    std::size_t next_pos = pos;
    static_cast<void>(try_redact_key_value_at(line, pos, out, next_pos));
    pos = next_pos;
  }

  return out;
}

} // namespace

std::string redact_text(std::string_view input) {
  std::string step = redact_pem_blocks(input);
  step = redact_url_userinfo(step);
  step = redact_bearer_tokens(step);
  step = redact_known_tokens(step);

  std::string result;
  result.reserve(step.size());
  std::size_t pos = 0;
  while (pos < step.size()) {
    const std::size_t nl = step.find('\n', pos);
    const std::size_t end = (nl == std::string_view::npos) ? step.size() : (nl + 1U);
    result.append(redact_line_key_values(std::string_view(step).substr(pos, end - pos)));
    pos = end;
  }
  return result;
}

bool contains_potential_secret(std::string_view input) {
  return redact_text(input) != input;
}

} // namespace dc::redact
