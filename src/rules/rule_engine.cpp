#include "driftcheck/rules/rule_engine.hpp"

#include "driftcheck/core/redact.hpp"
#include "driftcheck/core/utf8.hpp"
#include "driftcheck/diagnostics/diagnostic.hpp"
#include "driftcheck/rules/rule.hpp"

#include "rule_common.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <limits>
#include <memory>
#include <nlohmann/json.hpp>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace dc::rules {

namespace {

[[nodiscard]] bool is_safe_relative_path(std::string_view rel) noexcept {
  if (rel.empty() || rel == "." || rel == ".." || rel.starts_with('/') || rel.starts_with('\\') ||
      rel.find('\0') != std::string_view::npos || rel.find('\\') != std::string_view::npos ||
      rel.starts_with("../")) {
    return false;
  }
  return rel.find("/../") == std::string_view::npos && !rel.ends_with("/..");
}

[[nodiscard]] bool diagnostic_less(const diagnostics::Diagnostic& lhs,
                                   const diagnostics::Diagnostic& rhs) {
  if (lhs.rule_id() != rhs.rule_id()) {
    return lhs.rule_id() < rhs.rule_id();
  }
  const auto& lhs_loc = lhs.source_location();
  const auto& rhs_loc = rhs.source_location();
  if (lhs_loc.has_value() != rhs_loc.has_value()) {
    return lhs_loc.has_value();
  }
  if (lhs_loc.has_value() && rhs_loc.has_value()) {
    if (lhs_loc->file != rhs_loc->file) {
      return lhs_loc->file < rhs_loc->file;
    }
    if (lhs_loc->line != rhs_loc->line) {
      return lhs_loc->line < rhs_loc->line;
    }
    if (lhs_loc->column != rhs_loc->column) {
      return lhs_loc->column < rhs_loc->column;
    }
  }
  return lhs.summary() < rhs.summary();
}

} // namespace

Result<std::string> RuleContext::read_file_bounded(std::string_view relative_path,
                                                   std::size_t limit_bytes) const {
  const std::size_t capped_limit = std::min(limit_bytes, max_file_bytes);

  const auto it = virtual_files.find(std::string(relative_path));
  if (it != virtual_files.end()) {
    const std::size_t count = std::min(it->second.size(), capped_limit);
    return it->second.substr(0U, count);
  }

  if (root_path.empty()) {
    return Error::make(ErrorCode::IoError, "RuleContext has no root_path configured",
                       std::string(relative_path));
  }
  if (!is_safe_relative_path(relative_path)) {
    return Error::make(ErrorCode::PathError, "Unsafe relative path in RuleContext",
                       std::string(relative_path));
  }

  auto rel_res = dc::utf8::path_from_utf8(relative_path);
  if (!rel_res) {
    return Result<std::string>::err(std::move(rel_res).error());
  }

  const std::filesystem::path full_path =
      dc::utf8::to_filesystem_access_path(root_path / rel_res.value());
  std::error_code ec;
  const std::filesystem::file_status st = std::filesystem::symlink_status(full_path, ec);
  if (ec || std::filesystem::is_symlink(st) || !std::filesystem::is_regular_file(st)) {
    return Error::make(ErrorCode::IoError, "Target entry is not a readable regular file",
                       std::string(relative_path), static_cast<std::uint32_t>(ec.value()));
  }

  std::ifstream ifs(full_path, std::ios::binary);
  if (!ifs.is_open()) {
    return Error::make(ErrorCode::IoError, "Unable to open file for passive rule evaluation",
                       std::string(relative_path));
  }

  std::string content;
  content.resize(capped_limit);
  ifs.read(content.data(), static_cast<std::streamsize>(capped_limit));
  const std::streamsize read_count = ifs.gcount();
  content.resize(read_count > 0 ? static_cast<std::size_t>(read_count) : 0U);
  return content;
}

namespace detail {

bool is_ascii_alpha(char ch) noexcept {
  return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z');
}

bool is_ascii_digit(char ch) noexcept {
  return ch >= '0' && ch <= '9';
}

bool is_ascii_alnum(char ch) noexcept {
  return is_ascii_alpha(ch) || is_ascii_digit(ch);
}

char to_lower_ascii_char(char ch) noexcept {
  if (ch >= 'A' && ch <= 'Z') {
    return static_cast<char>(ch + ('a' - 'A'));
  }
  return ch;
}

char to_upper_ascii_char(char ch) noexcept {
  if (ch >= 'a' && ch <= 'z') {
    return static_cast<char>(ch - ('a' - 'A'));
  }
  return ch;
}

std::string to_lower_ascii(std::string_view input) {
  std::string out(input);
  std::ranges::transform(out, out.begin(), to_lower_ascii_char);
  return out;
}

std::string to_upper_ascii(std::string_view input) {
  std::string out(input);
  std::ranges::transform(out, out.begin(), to_upper_ascii_char);
  return out;
}

std::string_view trim_ascii(std::string_view input) noexcept {
  while (!input.empty() && (input.front() == ' ' || input.front() == '\t' ||
                            input.front() == '\r' || input.front() == '\n')) {
    input.remove_prefix(1U);
  }
  while (!input.empty() && (input.back() == ' ' || input.back() == '\t' || input.back() == '\r' ||
                            input.back() == '\n')) {
    input.remove_suffix(1U);
  }
  return input;
}

bool contains_ci(std::string_view haystack, std::string_view needle) {
  if (needle.empty()) {
    return true;
  }
  const std::string lower_hay = to_lower_ascii(haystack);
  const std::string lower_needle = to_lower_ascii(needle);
  return lower_hay.find(lower_needle) != std::string::npos;
}

bool is_word_boundary_char(char ch) noexcept {
  return !is_ascii_alnum(ch) && ch != '_';
}

std::vector<LineEntry> split_lines(std::string_view content) {
  std::vector<LineEntry> lines;
  std::size_t pos = 0;
  std::uint32_t line_no = 1U;
  while (pos < content.size()) {
    const std::size_t lf = content.find('\n', pos);
    const std::size_t line_end = (lf == std::string_view::npos) ? content.size() : lf;
    bool crlf = false;
    std::size_t text_end = line_end;
    if (text_end > pos && content[text_end - 1U] == '\r') {
      crlf = true;
      --text_end;
    }
    LineEntry entry;
    entry.line_number = line_no;
    entry.text = content.substr(pos, text_end - pos);
    entry.has_crlf = crlf;
    lines.push_back(entry);

    if (lf == std::string_view::npos) {
      break;
    }
    pos = lf + 1U;
    ++line_no;
  }
  return lines;
}

std::string_view strip_inline_hash_comment(std::string_view line) noexcept {
  bool in_single = false;
  bool in_double = false;
  bool escaped = false;
  for (std::size_t i = 0; i < line.size(); ++i) {
    const char ch = line[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch == '\\' && in_double) {
      escaped = true;
      continue;
    }
    if (ch == '\'' && !in_double) {
      in_single = !in_single;
      continue;
    }
    if (ch == '"' && !in_single) {
      in_double = !in_double;
      continue;
    }
    if (ch == '#' && !in_single && !in_double) {
      if (i == 0U || line[i - 1U] == ' ' || line[i - 1U] == '\t') {
        return line.substr(0U, i);
      }
    }
  }
  return line;
}

std::string make_redacted_snippet(std::string_view line, std::size_t max_chars) {
  const std::string_view trimmed = trim_ascii(line);
  std::string redacted = dc::redact::redact_text(trimmed);
  if (redacted.size() > max_chars && max_chars > 3U) {
    redacted.resize(max_chars - 3U);
    redacted.append("...");
  }
  return redacted;
}

Result<diagnostics::Diagnostic>
make_redacted_static_diagnostic(diagnostics::StaticDiagnosticSpec spec) {
  spec.summary = dc::redact::redact_text(spec.summary);
  spec.remediation = dc::redact::redact_text(spec.remediation);
  for (std::string& plat : spec.affected_platforms) {
    plat = dc::redact::redact_text(plat);
  }
  if (spec.source_location.has_value()) {
    spec.source_location->file = dc::redact::redact_text(spec.source_location->file);
  }
  for (diagnostics::EvidenceItem& ev : spec.evidence) {
    ev.kind = dc::redact::redact_text(ev.kind);
    ev.summary = dc::redact::redact_text(ev.summary);
    ev.detail = dc::redact::redact_text(ev.detail);
  }
  for (std::string& step : spec.reproduction_steps) {
    step = dc::redact::redact_text(step);
  }
  return diagnostics::Diagnostic::from_static_finding(std::move(spec));
}

bool is_github_workflow_path(std::string_view rel_path) {
  const std::string lower = to_lower_ascii(rel_path);
  return lower.starts_with(".github/workflows/") &&
         (lower.ends_with(".yml") || lower.ends_with(".yaml"));
}

bool is_cmake_manifest(std::string_view filename) noexcept {
  return filename == "CMakeLists.txt";
}

bool is_makefile_manifest(std::string_view filename) noexcept {
  return filename == "Makefile" || filename == "GNUmakefile";
}

namespace {

[[nodiscard]] std::size_t leading_spaces(std::string_view line) noexcept {
  std::size_t count = 0;
  while (count < line.size() && line[count] == ' ') {
    ++count;
  }
  return count;
}

[[nodiscard]] std::string_view unquote_yaml_scalar(std::string_view value) noexcept {
  value = trim_ascii(value);
  if (value.size() >= 2U && ((value.front() == '\'' && value.back() == '\'') ||
                             (value.front() == '"' && value.back() == '"'))) {
    value.remove_prefix(1U);
    value.remove_suffix(1U);
  }
  return trim_ascii(value);
}

[[nodiscard]] OsGuardScope classify_runner_label(std::string_view label) {
  const std::string lower = to_lower_ascii(unquote_yaml_scalar(label));
  if (lower.starts_with("ubuntu-") || lower.starts_with("macos-") || lower == "linux" ||
      lower == "macos") {
    return OsGuardScope::PosixOnly;
  }
  if (lower.starts_with("windows-") || lower == "windows") {
    return OsGuardScope::WindowsOnly;
  }
  return OsGuardScope::Neutral;
}

[[nodiscard]] OsGuardScope classify_runner_array(std::string_view expr) {
  expr.remove_prefix(1U);
  expr.remove_suffix(1U);
  bool seen_posix = false;
  bool seen_windows = false;
  std::size_t pos = 0;

  while (pos <= expr.size()) {
    const std::size_t comma = expr.find(',', pos);
    const std::size_t end = (comma == std::string_view::npos) ? expr.size() : comma;
    const std::string item = to_lower_ascii(unquote_yaml_scalar(expr.substr(pos, end - pos)));
    if (!item.empty() && item != "self-hosted") {
      const OsGuardScope item_scope = classify_runner_label(item);
      if (item_scope == OsGuardScope::PosixOnly) {
        seen_posix = true;
      } else if (item_scope == OsGuardScope::WindowsOnly) {
        seen_windows = true;
      } else {
        return OsGuardScope::Neutral;
      }
    }
    if (comma == std::string_view::npos) {
      break;
    }
    pos = comma + 1U;
  }

  if (seen_posix && !seen_windows) {
    return OsGuardScope::PosixOnly;
  }
  if (seen_windows && !seen_posix) {
    return OsGuardScope::WindowsOnly;
  }
  return OsGuardScope::Neutral;
}

[[nodiscard]] OsGuardScope classify_runner_list(std::string_view expr) {
  expr = trim_ascii(expr);
  if (expr.empty() || expr.find("${{") != std::string_view::npos) {
    return OsGuardScope::Neutral;
  }
  if (expr.front() == '[' && expr.back() == ']') {
    return classify_runner_array(expr);
  }
  return classify_runner_label(expr);
}

[[nodiscard]] OsGuardScope classify_github_if_expr(std::string_view expr) {
  const std::string lower = to_lower_ascii(expr);
  if (lower.find("runner.os != 'windows'") != std::string::npos ||
      lower.find("runner.os != \"windows\"") != std::string::npos) {
    return OsGuardScope::PosixOnly;
  }

  const bool eq_windows = lower.find("runner.os == 'windows'") != std::string::npos ||
                          lower.find("runner.os == \"windows\"") != std::string::npos ||
                          lower.find("startswith(matrix.os, 'windows')") != std::string::npos ||
                          lower.find("matrix.os == 'windows") != std::string::npos ||
                          lower.find("matrix.os == \"windows") != std::string::npos ||
                          lower.find("iswindows") != std::string::npos;
  if (eq_windows) {
    return OsGuardScope::WindowsOnly;
  }

  const bool eq_posix = lower.find("runner.os == 'linux'") != std::string::npos ||
                        lower.find("runner.os == \"linux\"") != std::string::npos ||
                        lower.find("runner.os == 'macos'") != std::string::npos ||
                        lower.find("runner.os == \"macos\"") != std::string::npos ||
                        lower.find("startswith(matrix.os, 'ubuntu')") != std::string::npos ||
                        lower.find("startswith(matrix.os, 'macos')") != std::string::npos ||
                        lower.find("matrix.os == 'ubuntu") != std::string::npos ||
                        lower.find("matrix.os == 'macos") != std::string::npos;
  if (eq_posix) {
    return OsGuardScope::PosixOnly;
  }

  return OsGuardScope::Neutral;
}

[[nodiscard]] WorkflowShellKind classify_workflow_shell(std::string_view raw) {
  const std::string lower = to_lower_ascii(unquote_yaml_scalar(raw));
  if (lower == "bash" || lower == "sh" || lower == "zsh" || lower.starts_with("bash ")) {
    return WorkflowShellKind::Posix;
  }
  if (lower == "cmd") {
    return WorkflowShellKind::WindowsCmd;
  }
  if (lower == "powershell") {
    return WorkflowShellKind::PowerShell;
  }
  if (lower == "pwsh") {
    return WorkflowShellKind::Pwsh;
  }
  return WorkflowShellKind::Default;
}

[[nodiscard]] OsGuardScope combine_scopes(OsGuardScope parent, OsGuardScope child) noexcept {
  return (child != OsGuardScope::Neutral) ? child : parent;
}

[[nodiscard]] bool extract_yaml_kv(std::string_view trimmed, std::string_view& out_key,
                                   std::string_view& out_val) noexcept {
  const std::size_t colon = trimmed.find(':');
  if (colon == std::string_view::npos || colon == 0U) {
    return false;
  }
  const std::string_view candidate_key = trimmed.substr(0U, colon);
  if (candidate_key.find(' ') != std::string_view::npos ||
      candidate_key.find('\t') != std::string_view::npos) {
    return false;
  }
  if (colon + 1U < trimmed.size() && trimmed[colon + 1U] != ' ' && trimmed[colon + 1U] != '\t') {
    return false;
  }
  out_key = candidate_key;
  out_val = (colon + 1U < trimmed.size()) ? trim_ascii(trimmed.substr(colon + 1U)) : "";
  return true;
}

[[nodiscard]] bool is_block_scalar_indicator(std::string_view val) noexcept {
  return val == "|" || val == "|-" || val == "|+" || val == ">" || val == ">-" || val == ">+";
}

class WorkflowParser {
public:
  [[nodiscard]] ParsedWorkflow parse(std::string_view content) {
    const std::vector<LineEntry> lines = split_lines(content);
    result_.line_scopes.assign(lines.size(), OsGuardScope::Neutral);

    for (std::size_t idx = 0; idx < lines.size(); ++idx) {
      process_line(idx, lines[idx]);
    }
    flush_active_run();
    return std::move(result_);
  }

private:
  static constexpr std::size_t kNoIndent = (std::numeric_limits<std::size_t>::max)();

  [[nodiscard]] OsGuardScope effective_job_scope() const noexcept {
    OsGuardScope base = job_runs_on_scope_;
    if (job_uses_matrix_os_ && job_matrix_scope_ != OsGuardScope::Neutral) {
      base = job_matrix_scope_;
    }
    return combine_scopes(base, job_if_scope_);
  }

  [[nodiscard]] WorkflowShellKind effective_shell() const noexcept {
    if (step_shell_ != WorkflowShellKind::Default) {
      return step_shell_;
    }
    if (job_default_shell_ != WorkflowShellKind::Default) {
      return job_default_shell_;
    }
    return workflow_default_shell_;
  }

  void flush_active_run() {
    if (!in_run_block_) {
      return;
    }
    active_run_.scope = combine_scopes(effective_job_scope(), step_if_scope_);
    active_run_.shell = effective_shell();
    if (!active_run_.lines.empty()) {
      result_.run_steps.push_back(std::move(active_run_));
    }
    active_run_ = WorkflowStepRun{};
    in_run_block_ = false;
    run_content_indent_ = kNoIndent;
  }

  void reset_job_state() {
    job_indent_ = kNoIndent;
    steps_indent_ = kNoIndent;
    step_indent_ = kNoIndent;
    matrix_indent_ = kNoIndent;
    defaults_run_indent_ = kNoIndent;
    in_steps_ = false;
    in_matrix_ = false;
    in_job_defaults_run_ = false;
    has_active_step_ = false;
    job_uses_matrix_os_ = false;
    job_runs_on_scope_ = OsGuardScope::Neutral;
    job_if_scope_ = OsGuardScope::Neutral;
    job_matrix_scope_ = OsGuardScope::Neutral;
    job_default_shell_ = WorkflowShellKind::Default;
    step_if_scope_ = OsGuardScope::Neutral;
    step_shell_ = WorkflowShellKind::Default;
  }

  void apply_kv_to_step(std::string_view key, std::string_view val, std::size_t key_indent_col,
                        std::uint32_t line_no) {
    if (key == "if") {
      step_if_scope_ = combine_scopes(step_if_scope_, classify_github_if_expr(val));
      return;
    }
    if (key == "shell") {
      step_shell_ = classify_workflow_shell(val);
      return;
    }
    if (key != "run") {
      return;
    }
    flush_active_run();
    active_run_ = WorkflowStepRun{};
    active_run_.first_line = line_no;
    if (is_block_scalar_indicator(val)) {
      in_run_block_ = true;
      run_key_indent_ = key_indent_col;
      run_content_indent_ = kNoIndent;
    } else if (!val.empty()) {
      active_run_.lines.push_back(
          WorkflowRunLine{.line_number = line_no, .text = std::string(val)});
      active_run_.scope = combine_scopes(effective_job_scope(), step_if_scope_);
      active_run_.shell = effective_shell();
      result_.run_steps.push_back(std::move(active_run_));
      active_run_ = WorkflowStepRun{};
    }
  }

  bool try_consume_run_block(std::size_t idx, const LineEntry& raw_line,
                             std::string_view trimmed_all, std::size_t indent) {
    if (!in_run_block_) {
      return false;
    }
    if (trimmed_all.empty()) {
      result_.line_scopes[idx] = combine_scopes(effective_job_scope(), step_if_scope_);
      return true;
    }
    if (indent > run_key_indent_) {
      if (run_content_indent_ == kNoIndent) {
        run_content_indent_ = indent;
      }
      const std::size_t strip_col = std::min(indent, run_content_indent_);
      active_run_.lines.push_back(
          WorkflowRunLine{.line_number = raw_line.line_number,
                          .text = std::string(raw_line.text.substr(strip_col))});
      result_.line_scopes[idx] = combine_scopes(effective_job_scope(), step_if_scope_);
      return true;
    }
    flush_active_run();
    return false;
  }

  void handle_non_jobs_line(std::string_view trimmed, std::size_t indent) {
    std::string_view key;
    std::string_view val;
    if (!extract_yaml_kv(trimmed, key, val)) {
      return;
    }
    if (key == "jobs" && val.empty()) {
      in_jobs_ = true;
      jobs_indent_ = indent;
      reset_job_state();
    } else if (key == "defaults" && indent == 0U) {
      defaults_run_indent_ = kNoIndent;
      in_workflow_defaults_run_ = false;
    } else if (key == "run" && val.empty() && indent > 0U) {
      defaults_run_indent_ = indent;
      in_workflow_defaults_run_ = true;
    } else if (in_workflow_defaults_run_ && indent > defaults_run_indent_ && key == "shell") {
      workflow_default_shell_ = classify_workflow_shell(val);
    } else if (indent == 0U) {
      in_workflow_defaults_run_ = false;
    }
  }

  bool handle_step_section(std::size_t idx, std::string_view trimmed, std::size_t indent,
                           std::uint32_t line_no) {
    if (!in_steps_) {
      return false;
    }
    if (trimmed == "-" || trimmed.starts_with("- ")) {
      if (!has_active_step_ || indent <= step_indent_) {
        flush_active_run();
        has_active_step_ = true;
        step_indent_ = indent;
        step_if_scope_ = OsGuardScope::Neutral;
        step_shell_ = WorkflowShellKind::Default;
        const std::string_view after_dash =
            trimmed.size() > 1U ? trim_ascii(trimmed.substr(1U)) : "";
        std::string_view key;
        std::string_view val;
        if (!after_dash.empty() && extract_yaml_kv(after_dash, key, val)) {
          apply_kv_to_step(key, val, indent + 2U, line_no);
        }
        result_.line_scopes[idx] = combine_scopes(effective_job_scope(), step_if_scope_);
        return true;
      }
    }
    if (has_active_step_ && indent > step_indent_) {
      std::string_view key;
      std::string_view val;
      if (extract_yaml_kv(trimmed, key, val)) {
        apply_kv_to_step(key, val, indent, line_no);
      }
      result_.line_scopes[idx] = combine_scopes(effective_job_scope(), step_if_scope_);
      return true;
    }
    return false;
  }

  void handle_job_key(std::string_view trimmed, std::size_t indent) {
    std::string_view key;
    std::string_view val;
    if (!extract_yaml_kv(trimmed, key, val)) {
      return;
    }
    if (key == "runs-on") {
      if (contains_ci(val, "matrix.")) {
        job_uses_matrix_os_ = true;
      } else {
        job_runs_on_scope_ = classify_runner_list(val);
      }
    } else if (key == "if") {
      job_if_scope_ = combine_scopes(job_if_scope_, classify_github_if_expr(val));
    } else if (key == "matrix" && val.empty()) {
      in_matrix_ = true;
      matrix_indent_ = indent;
    } else if (in_matrix_ && (key == "os" || key == "runs-on" || key == "runner")) {
      const OsGuardScope m_scope = classify_runner_list(val);
      if (m_scope != OsGuardScope::Neutral) {
        job_matrix_scope_ = m_scope;
      }
    } else if (key == "run" && val.empty()) {
      in_job_defaults_run_ = true;
      defaults_run_indent_ = indent;
    } else if (in_job_defaults_run_ && key == "shell") {
      job_default_shell_ = classify_workflow_shell(val);
    } else if (key == "steps" && val.empty()) {
      in_steps_ = true;
      steps_indent_ = indent;
    }
  }

  void process_line(std::size_t idx, const LineEntry& raw_line) {
    const std::string_view trimmed_all = trim_ascii(raw_line.text);
    const std::size_t indent = leading_spaces(raw_line.text);

    if (try_consume_run_block(idx, raw_line, trimmed_all, indent)) {
      return;
    }
    if (trimmed_all.empty() || trimmed_all.starts_with('#')) {
      if (has_active_step_) {
        result_.line_scopes[idx] = combine_scopes(effective_job_scope(), step_if_scope_);
      } else if (in_jobs_) {
        result_.line_scopes[idx] = effective_job_scope();
      }
      return;
    }

    const std::string_view trimmed = trim_ascii(strip_inline_hash_comment(raw_line.text));
    if (trimmed.empty()) {
      return;
    }
    if (in_jobs_ && indent <= jobs_indent_) {
      flush_active_run();
      in_jobs_ = false;
      reset_job_state();
    }
    if (!in_jobs_) {
      handle_non_jobs_line(trimmed, indent);
      return;
    }

    if (job_indent_ == kNoIndent || indent == job_indent_) {
      std::string_view key;
      std::string_view val;
      if (extract_yaml_kv(trimmed, key, val) && val.empty() && !trimmed.starts_with("- ")) {
        flush_active_run();
        reset_job_state();
        job_indent_ = indent;
        return;
      }
    }

    if (in_steps_ &&
        (indent < steps_indent_ || (indent == steps_indent_ && !trimmed.starts_with('-')))) {
      flush_active_run();
      in_steps_ = false;
      has_active_step_ = false;
      step_if_scope_ = OsGuardScope::Neutral;
      step_shell_ = WorkflowShellKind::Default;
    }
    if (in_matrix_ && indent <= matrix_indent_) {
      in_matrix_ = false;
    }
    if (in_job_defaults_run_ && indent <= defaults_run_indent_) {
      in_job_defaults_run_ = false;
    }
    if (handle_step_section(idx, trimmed, indent, raw_line.line_number)) {
      return;
    }
    handle_job_key(trimmed, indent);
    result_.line_scopes[idx] = effective_job_scope();
  }

  ParsedWorkflow result_;
  std::size_t jobs_indent_{kNoIndent};
  std::size_t job_indent_{kNoIndent};
  std::size_t steps_indent_{kNoIndent};
  std::size_t step_indent_{kNoIndent};
  std::size_t matrix_indent_{kNoIndent};
  std::size_t defaults_run_indent_{kNoIndent};
  WorkflowShellKind workflow_default_shell_{WorkflowShellKind::Default};
  bool in_jobs_{false};
  bool in_steps_{false};
  bool in_matrix_{false};
  bool in_workflow_defaults_run_{false};
  bool in_job_defaults_run_{false};
  bool job_uses_matrix_os_{false};
  OsGuardScope job_runs_on_scope_{OsGuardScope::Neutral};
  OsGuardScope job_if_scope_{OsGuardScope::Neutral};
  OsGuardScope job_matrix_scope_{OsGuardScope::Neutral};
  WorkflowShellKind job_default_shell_{WorkflowShellKind::Default};
  bool has_active_step_{false};
  OsGuardScope step_if_scope_{OsGuardScope::Neutral};
  WorkflowShellKind step_shell_{WorkflowShellKind::Default};
  bool in_run_block_{false};
  std::size_t run_key_indent_{0};
  std::size_t run_content_indent_{kNoIndent};
  WorkflowStepRun active_run_;
};

} // namespace

ParsedWorkflow parse_github_workflow(std::string_view content) {
  WorkflowParser parser;
  return parser.parse(content);
}

namespace {

[[nodiscard]] bool has_cmake_token(std::string_view upper, std::string_view tok) noexcept {
  std::size_t pos = 0;
  while (pos < upper.size()) {
    const std::size_t found = upper.find(tok, pos);
    if (found == std::string_view::npos) {
      return false;
    }
    const bool left_ok = (found == 0U) || is_word_boundary_char(upper[found - 1U]);
    const std::size_t right_idx = found + tok.size();
    const bool right_ok = (right_idx >= upper.size()) || is_word_boundary_char(upper[right_idx]);
    if (left_ok && right_ok) {
      return true;
    }
    pos = right_idx;
  }
  return false;
}

[[nodiscard]] OsGuardScope classify_cmake_if_condition(std::string_view cond) {
  const std::string upper = to_upper_ascii(trim_ascii(cond));
  if (upper.empty()) {
    return OsGuardScope::Neutral;
  }
  if (upper.find("NOT WIN32") != std::string::npos) {
    return OsGuardScope::PosixOnly;
  }
  if (upper.find("NOT MSVC") != std::string::npos) {
    return OsGuardScope::Neutral;
  }

  const bool win_token = has_cmake_token(upper, "WIN32") || has_cmake_token(upper, "MSVC") ||
                         has_cmake_token(upper, "CMAKE_HOST_WIN32") ||
                         has_cmake_token(upper, "MINGW") || has_cmake_token(upper, "CYGWIN");
  if (win_token) {
    return (upper.find(" OR ") == std::string::npos) ? OsGuardScope::WindowsOnly
                                                     : OsGuardScope::Neutral;
  }

  const bool posix_token = has_cmake_token(upper, "UNIX") || has_cmake_token(upper, "APPLE") ||
                           has_cmake_token(upper, "LINUX") ||
                           has_cmake_token(upper, "CMAKE_HOST_UNIX") ||
                           has_cmake_token(upper, "CMAKE_HOST_APPLE");
  if (posix_token) {
    return OsGuardScope::PosixOnly;
  }
  return OsGuardScope::Neutral;
}

[[nodiscard]] std::string_view extract_cmake_if_arg(std::string_view clean) noexcept {
  const std::size_t open = clean.find('(');
  const std::size_t close = clean.rfind(')');
  if (open == std::string_view::npos || close == std::string_view::npos || close <= open) {
    return {};
  }
  return clean.substr(open + 1U, close - open - 1U);
}

struct CmakeFrame {
  OsGuardScope scope{OsGuardScope::Neutral};
  bool flip_else_to_posix{false};
};

[[nodiscard]] OsGuardScope active_cmake_scope(const std::vector<CmakeFrame>& stack) noexcept {
  OsGuardScope active = OsGuardScope::Neutral;
  for (const CmakeFrame& frame : stack) {
    if (frame.scope != OsGuardScope::Neutral) {
      active = frame.scope;
    }
  }
  return active;
}

void update_cmake_scope_stack(std::string_view clean, std::string_view lower,
                              std::vector<CmakeFrame>& stack) {
  if (lower.starts_with("if(") || lower.starts_with("if (")) {
    const std::string_view cond = extract_cmake_if_arg(clean);
    const OsGuardScope cond_scope = classify_cmake_if_condition(cond);
    const bool is_pure_win32 = to_upper_ascii(trim_ascii(cond)) == "WIN32";
    stack.push_back(CmakeFrame{.scope = cond_scope, .flip_else_to_posix = is_pure_win32});
    return;
  }
  if (lower.starts_with("elseif(") || lower.starts_with("elseif (")) {
    if (!stack.empty()) {
      stack.back().scope = classify_cmake_if_condition(extract_cmake_if_arg(clean));
      stack.back().flip_else_to_posix = false;
    }
    return;
  }
  if (lower.starts_with("else(") || lower.starts_with("else (") || lower == "else") {
    if (!stack.empty()) {
      stack.back().scope =
          stack.back().flip_else_to_posix ? OsGuardScope::PosixOnly : OsGuardScope::Neutral;
    }
    return;
  }
  if (lower.starts_with("endif(") || lower.starts_with("endif (") || lower == "endif") {
    if (!stack.empty()) {
      stack.pop_back();
    }
  }
}

void update_makefile_scope_stack(std::string_view lower, std::vector<CmakeFrame>& stack) {
  if (lower.starts_with("ifeq ") || lower.starts_with("ifeq(")) {
    const bool win_nt = lower.find("windows_nt") != std::string::npos;
    stack.push_back(CmakeFrame{.scope = win_nt ? OsGuardScope::WindowsOnly : OsGuardScope::Neutral,
                               .flip_else_to_posix = win_nt});
    return;
  }
  if (lower.starts_with("ifneq ") || lower.starts_with("ifneq(")) {
    const bool win_nt = lower.find("windows_nt") != std::string::npos;
    stack.push_back(CmakeFrame{.scope = win_nt ? OsGuardScope::PosixOnly : OsGuardScope::Neutral,
                               .flip_else_to_posix = false});
    return;
  }
  if (lower == "else" || lower.starts_with("else ")) {
    if (!stack.empty()) {
      stack.back().scope =
          stack.back().flip_else_to_posix ? OsGuardScope::PosixOnly : OsGuardScope::Neutral;
    }
    return;
  }
  if (lower == "endif" || lower.starts_with("endif ")) {
    if (!stack.empty()) {
      stack.pop_back();
    }
  }
}

} // namespace

std::vector<OsGuardScope> compute_cmake_line_scopes(std::string_view content) {
  const std::vector<LineEntry> lines = split_lines(content);
  std::vector<OsGuardScope> scopes(lines.size(), OsGuardScope::Neutral);
  std::vector<CmakeFrame> stack;

  for (std::size_t i = 0; i < lines.size(); ++i) {
    const std::string_view clean = trim_ascii(strip_inline_hash_comment(lines[i].text));
    const std::string lower = to_lower_ascii(clean);
    update_cmake_scope_stack(clean, lower, stack);
    scopes[i] = active_cmake_scope(stack);
  }
  return scopes;
}

std::vector<OsGuardScope> compute_makefile_line_scopes(std::string_view content) {
  const std::vector<LineEntry> lines = split_lines(content);
  std::vector<OsGuardScope> scopes(lines.size(), OsGuardScope::Neutral);
  std::vector<CmakeFrame> stack;

  for (std::size_t i = 0; i < lines.size(); ++i) {
    const std::string_view trimmed = trim_ascii(strip_inline_hash_comment(lines[i].text));
    const std::string lower = to_lower_ascii(trimmed);
    update_makefile_scope_stack(lower, stack);
    scopes[i] = active_cmake_scope(stack);
  }
  return scopes;
}

namespace {

[[nodiscard]] std::uint32_t find_json_key_line(std::string_view content, std::string_view key,
                                               std::size_t search_from = 0U) noexcept {
  const std::string quoted = "\"" + std::string(key) + "\"";
  std::size_t pos = search_from;
  while (pos < content.size()) {
    const std::size_t found = content.find(quoted, pos);
    if (found == std::string_view::npos) {
      break;
    }
    std::size_t after = found + quoted.size();
    while (after < content.size() && (content[after] == ' ' || content[after] == '\t' ||
                                      content[after] == '\r' || content[after] == '\n')) {
      ++after;
    }
    if (after < content.size() && content[after] == ':') {
      const std::string_view prefix = content.substr(0U, found);
      const auto nl_count = static_cast<std::uint32_t>(std::ranges::count(prefix, '\n'));
      return nl_count + 1U;
    }
    pos = found + quoted.size();
  }
  return 1U;
}

} // namespace

std::vector<PackageScriptEntry> extract_package_json_scripts(std::string_view content) {
  std::vector<PackageScriptEntry> out;
  const auto parsed = nlohmann::json::parse(content, nullptr, false);
  if (parsed.is_discarded() || !parsed.is_object() || !parsed.contains("scripts")) {
    return out;
  }

  const auto& scripts = parsed.at("scripts");
  if (!scripts.is_object()) {
    return out;
  }

  const std::size_t scripts_key_pos = content.find("\"scripts\"");
  const std::size_t search_start =
      (scripts_key_pos == std::string_view::npos) ? 0U : scripts_key_pos;

  for (const auto& [name, value] : scripts.items()) {
    if (!value.is_string()) {
      continue;
    }
    PackageScriptEntry entry;
    entry.name = name;
    entry.command = value.get<std::string>();
    entry.line_number = find_json_key_line(content, name, search_start);
    out.push_back(std::move(entry));
  }

  return out;
}

} // namespace detail

RuleEngine RuleEngine::with_default_rules() {
  RuleEngine engine;
  engine.register_rule(detail::make_fs_case_collision_rule());
  engine.register_rule(detail::make_fs_invalid_name_rule());
  engine.register_rule(detail::make_fs_host_paths_rule());
  engine.register_rule(detail::make_fs_symlink_rule());
  engine.register_rule(detail::make_proc_shell_assumptions_rule());
  engine.register_rule(detail::make_rt_script_encoding_rule());
  return engine;
}

void RuleEngine::register_rule(std::unique_ptr<Rule> rule) {
  if (rule) {
    rules_.push_back(std::move(rule));
  }
}

const std::vector<std::unique_ptr<Rule>>& RuleEngine::rules() const noexcept {
  return rules_;
}

Result<std::vector<diagnostics::Diagnostic>>
RuleEngine::evaluate_all(const RuleContext& context) const {
  std::vector<diagnostics::Diagnostic> all_diagnostics;
  for (const std::unique_ptr<Rule>& rule : rules_) {
    auto res = rule->evaluate(context);
    if (!res) {
      return Result<std::vector<diagnostics::Diagnostic>>::err(std::move(res).error());
    }
    std::vector<diagnostics::Diagnostic> batch = std::move(res).value();
    all_diagnostics.insert(all_diagnostics.end(), std::make_move_iterator(batch.begin()),
                           std::make_move_iterator(batch.end()));
  }

  std::ranges::sort(all_diagnostics, diagnostic_less);
  return all_diagnostics;
}

} // namespace dc::rules
