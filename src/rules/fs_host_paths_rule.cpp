#include "driftcheck/diagnostics/diagnostic.hpp"
#include "driftcheck/discovery/discovery.hpp"
#include "driftcheck/rules/rule.hpp"

#include "rule_common.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <nlohmann/json.hpp>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace dc::rules::detail {

namespace {

struct PathMatch {
  bool is_absolute_host{false};
  std::string matched_text;
  std::string detail;
};

[[nodiscard]] bool is_host_abs_boundary(char ch) noexcept {
  return ch == ' ' || ch == '\t' || ch == '"' || ch == '\'' || ch == '=' || ch == ':' ||
         ch == '(' || ch == ';' || ch == ',' || ch == '<' || ch == '[';
}

[[nodiscard]] bool is_username_char(char ch) noexcept {
  return is_ascii_alnum(ch) || ch == '.' || ch == '_' || ch == '-';
}

[[nodiscard]] bool is_path_token_stop(char ch) noexcept {
  return ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == '"' || ch == '\'' ||
         ch == ')' || ch == ';' || ch == ',' || ch == '>' || ch == ']' || ch == '`';
}

[[nodiscard]] bool preceded_by_url_scheme(std::string_view line, std::size_t pos) noexcept {
  std::size_t scan = pos;
  while (scan > 0U) {
    const char ch = line[scan - 1U];
    if (ch == ' ' || ch == '\t' || ch == '"' || ch == '\'' || ch == '(' || ch == '<' || ch == '=' ||
        ch == ',' || ch == ';') {
      break;
    }
    --scan;
  }
  const std::string_view prefix = line.substr(scan, pos - scan);
  const std::size_t scheme = prefix.find("://");
  if (scheme == std::string_view::npos) {
    return false;
  }
  return to_lower_ascii(prefix.substr(0U, scheme)) != "file";
}

[[nodiscard]] bool has_valid_unix_home_left_boundary(std::string_view line,
                                                     std::size_t found) noexcept {
  if (found == 0U || is_host_abs_boundary(line[found - 1U])) {
    return true;
  }
  return found >= 2U && line[found - 2U] == '-' &&
         (line[found - 1U] == 'I' || line[found - 1U] == 'L') &&
         (found == 2U || is_host_abs_boundary(line[found - 3U]));
}

[[nodiscard]] std::optional<PathMatch> match_unix_home_at(std::string_view line, std::size_t found,
                                                          std::size_t prefix_len) {
  const std::size_t user_start = found + prefix_len;
  if (!has_valid_unix_home_left_boundary(line, found) || user_start >= line.size() ||
      !is_username_char(line[user_start]) || preceded_by_url_scheme(line, found)) {
    return std::nullopt;
  }
  std::size_t user_end = user_start;
  while (user_end < line.size() && is_username_char(line[user_end])) {
    ++user_end;
  }
  if (user_end >= line.size() ||
      (line[user_end] != '/' && line[user_end] != '\\' && !is_path_token_stop(line[user_end]))) {
    return std::nullopt;
  }
  std::size_t full_end = user_end;
  while (full_end < line.size() && !is_path_token_stop(line[full_end])) {
    ++full_end;
  }
  PathMatch match;
  match.is_absolute_host = true;
  match.matched_text = std::string(line.substr(found, full_end - found));
  match.detail = "Hardcoded host home path '" + match.matched_text + "'";
  return match;
}

[[nodiscard]] std::optional<PathMatch> find_unix_home_path(std::string_view line) {
  static constexpr std::array<std::string_view, 2> kUnixUserPrefixes = {"/Users/", "/home/"};
  for (std::string_view prefix : kUnixUserPrefixes) {
    std::size_t pos = 0;
    while (pos < line.size()) {
      const std::size_t found = line.find(prefix, pos);
      if (found == std::string_view::npos) {
        break;
      }
      if (auto match = match_unix_home_at(line, found, prefix.size())) {
        return match;
      }
      pos = found + prefix.size();
    }
  }
  return std::nullopt;
}

[[nodiscard]] bool has_drive_prefix_at(std::string_view line, std::size_t i,
                                       std::size_t& out_after_sep) {
  if (!is_ascii_alpha(line[i]) || line[i + 1U] != ':') {
    return false;
  }
  const char sep = line[i + 2U];
  if (sep != '\\' && sep != '/') {
    return false;
  }
  if (i > 0U) {
    const char prev = line[i - 1U];
    const bool file_url = (i >= 8U && to_lower_ascii(line.substr(i - 8U, 8U)) == "file:///");
    if (!file_url && (is_ascii_alnum(prev) || prev == ':' || prev == '\\' || prev == '/')) {
      return false;
    }
  }
  std::size_t after_sep = i + 3U;
  if (sep == '\\' && after_sep < line.size() && line[after_sep] == '\\') {
    ++after_sep;
  } else if (sep == '/' && after_sep < line.size() && line[after_sep] == '/') {
    return false;
  }
  if (after_sep >= line.size()) {
    return false;
  }
  const char next = line[after_sep];
  if (!is_ascii_alnum(next) && next != '.' && next != '_' && next != '$' && next != '~') {
    return false;
  }
  out_after_sep = after_sep;
  return true;
}

[[nodiscard]] std::optional<PathMatch> find_windows_drive_path(std::string_view line) {
  for (std::size_t i = 0; i + 2U < line.size(); ++i) {
    std::size_t after_sep = 0U;
    if (!has_drive_prefix_at(line, i, after_sep)) {
      continue;
    }
    std::size_t full_end = after_sep;
    while (full_end < line.size() && !is_path_token_stop(line[full_end])) {
      ++full_end;
    }
    PathMatch match;
    match.is_absolute_host = true;
    match.matched_text = std::string(line.substr(i, full_end - i));
    match.detail = "Hardcoded Windows drive path '" + match.matched_text + "'";
    return match;
  }
  return std::nullopt;
}

[[nodiscard]] std::optional<PathMatch> find_host_absolute_path(std::string_view line,
                                                               bool allow_drive_paths) {
  if (auto unix_match = find_unix_home_path(line)) {
    return unix_match;
  }
  if (allow_drive_paths) {
    return find_windows_drive_path(line);
  }
  return std::nullopt;
}

[[nodiscard]] bool is_regex_like_token(std::string_view token) noexcept {
  for (std::size_t i = 0; i < token.size(); ++i) {
    const char ch = token[i];
    if (ch == '[' || ch == ']' || ch == '^' || ch == '*' || ch == '?' || ch == '+') {
      return true;
    }
    if (ch == '$' && i + 1U == token.size()) {
      return true;
    }
  }
  return false;
}

[[nodiscard]] bool is_punctuation_escape_char(char ch) noexcept {
  switch (ch) {
  case '(':
  case ')':
  case '[':
  case ']':
  case '{':
  case '}':
  case '*':
  case '+':
  case '?':
  case '^':
  case '$':
  case '|':
  case '"':
  case '\'':
  case '/':
  case ';':
  case ':':
  case ',':
  case '<':
  case '>':
  case '=':
  case '&':
  case '!':
  case '%':
  case '#':
  case '@':
  case '.':
  case ' ':
  case '\t':
    return true;
  default:
    return false;
  }
}

[[nodiscard]] bool is_c_string_escape_char(char ch) noexcept {
  switch (ch) {
  case 'n':
  case 'r':
  case 't':
  case '0':
  case 'a':
  case 'b':
  case 'f':
  case 'v':
  case 'x':
  case 'u':
  case 'U':
    return true;
  default:
    return false;
  }
}

[[nodiscard]] bool is_regex_class_shorthand(std::string_view right_seg) noexcept {
  return right_seg == "d" || right_seg == "D" || right_seg == "w" || right_seg == "W" ||
         right_seg == "s" || right_seg == "S" || right_seg == "b" || right_seg == "B" ||
         right_seg == "p" || right_seg == "P";
}

[[nodiscard]] bool is_valid_left_segment(std::string_view seg) noexcept {
  if (seg == "." || seg == "..") {
    return true;
  }
  if (seg.size() < 2U) {
    return false;
  }
  return std::ranges::all_of(seg, [](char ch) {
    return is_ascii_alnum(ch) || ch == '_' || ch == '-' || ch == '.' || ch == '$' || ch == '{' ||
           ch == '}' || ch == '(' || ch == ')';
  });
}

[[nodiscard]] bool is_valid_right_segment(std::string_view seg) noexcept {
  if (seg == "..") {
    return true;
  }
  if (seg.size() < 2U) {
    return false;
  }
  if (!is_ascii_alnum(seg.front()) && seg.front() != '_') {
    return false;
  }
  if (is_regex_class_shorthand(seg)) {
    return false;
  }
  return std::ranges::all_of(seg, [](char ch) {
    return is_ascii_alnum(ch) || ch == '_' || ch == '-' || ch == '.' || ch == '$' || ch == '{' ||
           ch == '}';
  });
}

[[nodiscard]] bool is_backslash_path_at(std::string_view token, std::size_t& idx,
                                        bool in_double_quotes,
                                        bool unescaped_json_string) noexcept {
  if (idx + 1U >= token.size()) {
    return false;
  }
  std::size_t sep_end = idx + 1U;
  bool doubled = false;
  if (!unescaped_json_string && token[sep_end] == '\\') {
    doubled = true;
    ++sep_end;
    if (sep_end >= token.size()) {
      return false;
    }
  }
  const char next = token[sep_end];
  if (is_punctuation_escape_char(next) || next == '\\') {
    idx = sep_end - 1U;
    return false;
  }
  if (!unescaped_json_string && in_double_quotes && !doubled && is_c_string_escape_char(next)) {
    idx = sep_end - 1U;
    return false;
  }

  std::size_t left_start = idx;
  while (left_start > 0U && token[left_start - 1U] != '\\' && token[left_start - 1U] != '/') {
    --left_start;
  }
  const std::string_view left_seg = token.substr(left_start, idx - left_start);

  std::size_t right_end = sep_end;
  while (right_end < token.size() && token[right_end] != '\\' && token[right_end] != '/') {
    ++right_end;
  }
  const std::string_view right_seg = token.substr(sep_end, right_end - sep_end);

  const bool ambiguous_c_escape =
      !doubled && (next == 'n' || next == 'r' || next == 't' || next == '0');
  const bool has_path_shape = (left_seg == "." || left_seg == "..") ||
                              (right_end < token.size() && token[right_end] == '\\') ||
                              (right_seg.find('.') != std::string_view::npos);
  if (ambiguous_c_escape && !has_path_shape) {
    idx = sep_end - 1U;
    return false;
  }
  if (is_valid_left_segment(left_seg) && is_valid_right_segment(right_seg)) {
    return true;
  }
  idx = sep_end - 1U;
  return false;
}

[[nodiscard]] bool token_has_backslash_path(std::string_view token, bool in_double_quotes,
                                            bool unescaped_json_string) noexcept {
  if (token.empty() || token.find("://") != std::string_view::npos || is_regex_like_token(token)) {
    return false;
  }
  for (std::size_t i = 0; i < token.size(); ++i) {
    if (token[i] == '\\' &&
        is_backslash_path_at(token, i, in_double_quotes, unescaped_json_string)) {
      return true;
    }
  }
  return false;
}

[[nodiscard]] bool is_token_delimiter(char ch) noexcept {
  return ch == ' ' || ch == '\t' || ch == '(' || ch == ')' || ch == ',' || ch == ';' || ch == '=';
}

[[nodiscard]] bool next_path_token(std::string_view trimmed, std::size_t& pos,
                                   std::string_view& out_token,
                                   bool& out_in_double_quotes) noexcept {
  while (pos < trimmed.size() && is_token_delimiter(trimmed[pos])) {
    ++pos;
  }
  if (pos >= trimmed.size()) {
    return false;
  }

  char quote = '\0';
  out_in_double_quotes = false;
  if (trimmed[pos] == '"' || trimmed[pos] == '\'' || trimmed[pos] == '`') {
    quote = trimmed[pos];
    out_in_double_quotes = (quote == '"');
    ++pos;
  }

  const std::size_t tok_start = pos;
  while (pos < trimmed.size()) {
    const char ch = trimmed[pos];
    if (quote != '\0') {
      if (ch == quote) {
        break;
      }
    } else if (is_token_delimiter(ch) || ch == '"' || ch == '\'' || ch == '`') {
      break;
    }
    ++pos;
  }
  out_token = trimmed.substr(tok_start, pos - tok_start);
  if (quote != '\0' && pos < trimmed.size() && trimmed[pos] == quote) {
    ++pos;
  }
  return true;
}

[[nodiscard]] std::optional<PathMatch> find_relative_backslash_path(std::string_view line,
                                                                    bool unescaped_json_string) {
  std::string_view trimmed = trim_ascii(line);
  while (!trimmed.empty() && trimmed.back() == '\\') {
    trimmed.remove_suffix(1U);
    trimmed = trim_ascii(trimmed);
  }
  if (trimmed.find('\\') == std::string_view::npos) {
    return std::nullopt;
  }

  std::size_t pos = 0;
  std::string_view token;
  bool in_double_quotes = false;
  while (next_path_token(trimmed, pos, token, in_double_quotes)) {
    if (token_has_backslash_path(token, in_double_quotes, unescaped_json_string)) {
      PathMatch match;
      match.is_absolute_host = false;
      match.matched_text = std::string(token);
      match.detail = "Unguarded Windows backslash path separator in '" + match.matched_text + "'";
      return match;
    }
  }
  return std::nullopt;
}

[[nodiscard]] std::optional<PathMatch>
inspect_text_for_paths(std::string_view text, OsGuardScope scope, bool unescaped_json_string) {
  const bool allow_windows = (scope != OsGuardScope::WindowsOnly);
  if (auto abs_match = find_host_absolute_path(text, allow_windows)) {
    return abs_match;
  }
  if (allow_windows) {
    return find_relative_backslash_path(text, unescaped_json_string);
  }
  return std::nullopt;
}

[[nodiscard]] Result<diagnostics::Diagnostic>
build_path_diagnostic(std::string_view rule_id, std::string_view rel_path, std::uint32_t line_no,
                      std::string_view line_snippet, const PathMatch& match) {
  diagnostics::StaticDiagnosticSpec spec;
  spec.rule_id = std::string(rule_id);
  spec.severity = diagnostics::Severity::Warning;
  spec.category = diagnostics::Category::Filesystem;
  spec.confidence = match.is_absolute_host ? diagnostics::StaticConfidence::Probable
                                           : diagnostics::StaticConfidence::Potential;
  spec.summary = match.detail + " in cross-platform configuration '" + std::string(rel_path) + "'";
  spec.affected_platforms = {"windows", "linux", "macos"};

  diagnostics::SourceLocation loc;
  loc.file = std::string(rel_path);
  loc.line = line_no;
  loc.column = 1U;
  spec.source_location = std::move(loc);

  diagnostics::EvidenceItem ev;
  ev.kind = match.is_absolute_host ? "hardcoded_host_path" : "unguarded_backslash_separator";
  ev.summary = "Detected non-portable path assumption";
  ev.detail = make_redacted_snippet(line_snippet);
  spec.evidence.push_back(std::move(ev));

  spec.remediation =
      "Use repository-relative forward-slash paths or build-system/CI environment variables "
      "(e.g., ${CMAKE_CURRENT_SOURCE_DIR}, $GITHUB_WORKSPACE, path.join) and guard OS-specific "
      "paths with explicit platform conditionals.";
  spec.reproduction_steps = {"Inspect or run build/CI configuration '" + std::string(rel_path) +
                             "' on another host OS or user account."};

  return make_redacted_static_diagnostic(std::move(spec));
}

[[nodiscard]] bool is_ignored_package_json_key(std::string_view key) {
  const std::string lower = to_lower_ascii(key);
  if (lower == "description" || lower == "homepage" || lower == "repository" || lower == "bugs" ||
      lower == "dependencies" || lower == "devdependencies" || lower == "peerdependencies" ||
      lower == "optionaldependencies" || lower == "keywords") {
    return true;
  }
  return lower.ends_with("regex") || lower.ends_with("pattern") || lower.ends_with("patterns");
}

[[nodiscard]] std::uint32_t find_json_value_line(std::string_view content,
                                                 std::string_view needle) noexcept {
  if (needle.empty()) {
    return 1U;
  }
  const std::size_t found = content.find(needle);
  if (found == std::string_view::npos) {
    return 1U;
  }
  const std::string_view prefix = content.substr(0U, found);
  return static_cast<std::uint32_t>(std::ranges::count(prefix, '\n')) + 1U;
}

void collect_package_json_strings(const nlohmann::json& node, std::string_view current_key,
                                  std::vector<std::string>& out_items) {
  if (node.is_string()) {
    if (!is_ignored_package_json_key(current_key)) {
      out_items.push_back(node.get<std::string>());
    }
    return;
  }
  if (node.is_array()) {
    for (const auto& elem : node) {
      collect_package_json_strings(elem, current_key, out_items);
    }
    return;
  }
  if (node.is_object()) {
    for (const auto& [k, v] : node.items()) {
      if (!is_ignored_package_json_key(k)) {
        collect_package_json_strings(v, k, out_items);
      }
    }
  }
}

[[nodiscard]] Result<void> evaluate_package_json(std::string_view rule_id,
                                                 std::string_view rel_path,
                                                 std::string_view content,
                                                 std::vector<diagnostics::Diagnostic>& out) {
  const auto parsed = nlohmann::json::parse(content, nullptr, false);
  if (parsed.is_discarded() || !parsed.is_object()) {
    return Result<void>::ok();
  }

  for (const PackageScriptEntry& script : extract_package_json_scripts(content)) {
    if (auto match = inspect_text_for_paths(script.command, OsGuardScope::Neutral, true)) {
      auto diag_res =
          build_path_diagnostic(rule_id, rel_path, script.line_number, script.command, *match);
      if (!diag_res) {
        return Result<void>::err(std::move(diag_res).error());
      }
      out.push_back(std::move(diag_res).value());
    }
  }

  static constexpr std::array<std::string_view, 9> kPathKeys = {
      "main", "module", "types", "typings", "browser", "bin", "files", "exports", "directories"};
  for (std::string_view key : kPathKeys) {
    const std::string key_str(key);
    if (!parsed.contains(key_str)) {
      continue;
    }
    std::vector<std::string> values;
    collect_package_json_strings(parsed.at(key_str), key, values);
    for (const std::string& val : values) {
      if (auto match = inspect_text_for_paths(val, OsGuardScope::Neutral, true)) {
        const std::uint32_t line_no = find_json_value_line(content, val);
        auto diag_res = build_path_diagnostic(rule_id, rel_path, line_no, val, *match);
        if (!diag_res) {
          return Result<void>::err(std::move(diag_res).error());
        }
        out.push_back(std::move(diag_res).value());
      }
    }
  }
  return Result<void>::ok();
}

enum class TextManifestKind : std::uint8_t { Generic, CMake, Makefile, Workflow };

[[nodiscard]] std::vector<OsGuardScope>
compute_manifest_scopes(std::string_view content, std::size_t line_count, TextManifestKind kind) {
  if (kind == TextManifestKind::CMake) {
    return compute_cmake_line_scopes(content);
  }
  if (kind == TextManifestKind::Makefile) {
    return compute_makefile_line_scopes(content);
  }
  if (kind == TextManifestKind::Workflow) {
    return parse_github_workflow(content).line_scopes;
  }
  return std::vector<OsGuardScope>(line_count, OsGuardScope::Neutral);
}

[[nodiscard]] bool skip_cmake_bracket_comment(std::string_view line_text,
                                              bool& in_cmake_bracket_comment) noexcept {
  if (in_cmake_bracket_comment) {
    if (line_text.find("]]") != std::string_view::npos) {
      in_cmake_bracket_comment = false;
    }
    return true;
  }
  const std::string_view trimmed = trim_ascii(line_text);
  if (trimmed.starts_with("#[[")) {
    if (trimmed.find("]]") == std::string_view::npos) {
      in_cmake_bracket_comment = true;
    }
    return true;
  }
  return false;
}

[[nodiscard]] Result<void> evaluate_text_manifest(std::string_view rule_id,
                                                  std::string_view rel_path,
                                                  std::string_view content, TextManifestKind kind,
                                                  std::vector<diagnostics::Diagnostic>& out) {
  const std::vector<LineEntry> lines = split_lines(content);
  const std::vector<OsGuardScope> scopes = compute_manifest_scopes(content, lines.size(), kind);

  bool in_cmake_bracket_comment = false;
  for (std::size_t idx = 0; idx < lines.size(); ++idx) {
    const std::string_view line_text = lines[idx].text;
    if (kind == TextManifestKind::CMake &&
        skip_cmake_bracket_comment(line_text, in_cmake_bracket_comment)) {
      continue;
    }

    const std::string_view clean_line = strip_inline_hash_comment(line_text);
    if (trim_ascii(clean_line).empty()) {
      continue;
    }
    const OsGuardScope scope = (idx < scopes.size()) ? scopes[idx] : OsGuardScope::Neutral;
    if (auto match = inspect_text_for_paths(clean_line, scope, false)) {
      auto diag_res =
          build_path_diagnostic(rule_id, rel_path, lines[idx].line_number, clean_line, *match);
      if (!diag_res) {
        return Result<void>::err(std::move(diag_res).error());
      }
      out.push_back(std::move(diag_res).value());
    }
  }
  return Result<void>::ok();
}

class FsHostPathsRule final : public Rule {
public:
  [[nodiscard]] std::string_view id() const noexcept override {
    return "DC-FS-003";
  }

  [[nodiscard]] std::string_view name() const noexcept override {
    return "Hardcoded Host Path Separators and Absolute Paths";
  }

  [[nodiscard]] diagnostics::Category category() const noexcept override {
    return diagnostics::Category::Filesystem;
  }

  [[nodiscard]] Result<std::vector<diagnostics::Diagnostic>>
  evaluate(const RuleContext& context) const override {
    std::vector<diagnostics::Diagnostic> out;

    for (const discovery::ScannedEntry& entry : context.entries) {
      if (entry.kind != discovery::EntryKind::File) {
        continue;
      }

      const bool is_cmake = is_cmake_manifest(entry.name);
      const bool is_make = is_makefile_manifest(entry.name);
      const bool is_pkg_json = (entry.name == "package.json");
      const bool is_pyproject = (entry.name == "pyproject.toml");
      const bool is_workflow = is_github_workflow_path(entry.relative_path);
      if (!is_cmake && !is_make && !is_pkg_json && !is_pyproject && !is_workflow) {
        continue;
      }

      auto content_res = context.read_file_bounded(entry.relative_path, context.max_file_bytes);
      if (!content_res) {
        continue;
      }

      Result<void> step_res = Result<void>::ok();
      if (is_pkg_json) {
        step_res = evaluate_package_json(id(), entry.relative_path, content_res.value(), out);
      } else {
        TextManifestKind kind = TextManifestKind::Generic;
        if (is_cmake) {
          kind = TextManifestKind::CMake;
        } else if (is_make) {
          kind = TextManifestKind::Makefile;
        } else if (is_workflow) {
          kind = TextManifestKind::Workflow;
        }
        step_res =
            evaluate_text_manifest(id(), entry.relative_path, content_res.value(), kind, out);
      }
      if (!step_res) {
        return Result<std::vector<diagnostics::Diagnostic>>::err(std::move(step_res).error());
      }
    }

    return out;
  }
};

} // namespace

std::unique_ptr<Rule> make_fs_host_paths_rule() {
  return std::make_unique<FsHostPathsRule>();
}

} // namespace dc::rules::detail
