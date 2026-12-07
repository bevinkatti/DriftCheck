#include "driftcheck/diagnostics/diagnostic.hpp"
#include "driftcheck/discovery/discovery.hpp"
#include "driftcheck/rules/rule.hpp"

#include "rule_common.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace dc::rules::detail {

namespace {

enum class ShellAssumptionKind : std::uint8_t { PosixOnly, WindowsOnly };

struct ShellMatch {
  ShellAssumptionKind kind{ShellAssumptionKind::PosixOnly};
  std::string summary;
  std::string snippet;
};

[[nodiscard]] bool is_command_start_boundary(std::string_view line, std::size_t pos) noexcept {
  if (pos == 0U) {
    return true;
  }
  const char prev = line[pos - 1U];
  return prev == ' ' || prev == '\t' || prev == ';' || prev == '&' || prev == '|' || prev == '(' ||
         prev == '"' || prev == '\'' || prev == '`';
}

[[nodiscard]] bool is_strict_command_position(std::string_view line, std::size_t pos) noexcept {
  std::size_t scan = pos;
  while (scan > 0U && (line[scan - 1U] == ' ' || line[scan - 1U] == '\t')) {
    --scan;
  }
  if (scan == 0U) {
    return true;
  }
  const char prev = line[scan - 1U];
  if (prev == ';' || prev == '&' || prev == '|' || prev == '(' || prev == '"' || prev == '\'' ||
      prev == '`' || prev == '\n') {
    return true;
  }
  const std::string lower_prefix = to_lower_ascii(trim_ascii(line.substr(0U, scan)));
  return lower_prefix.ends_with("/c") || lower_prefix == "sudo" || lower_prefix.ends_with(" sudo");
}

[[nodiscard]] bool preceded_by_cmake_e_flag(std::string_view line, std::size_t pos) noexcept {
  std::size_t scan = pos;
  while (scan > 0U && (line[scan - 1U] == ' ' || line[scan - 1U] == '\t')) {
    --scan;
  }
  if (scan < 2U) {
    return false;
  }
  if (line[scan - 2U] == '-' && line[scan - 1U] == 'E') {
    return (scan == 2U) || line[scan - 3U] == ' ' || line[scan - 3U] == '\t';
  }
  return false;
}

[[nodiscard]] std::size_t skip_spaces(std::string_view s, std::size_t pos) noexcept {
  while (pos < s.size() && (s[pos] == ' ' || s[pos] == '\t')) {
    ++pos;
  }
  return pos;
}

[[nodiscard]] bool is_env_ident_start(char ch) noexcept {
  return is_ascii_alpha(ch) || ch == '_';
}

[[nodiscard]] bool is_env_ident_char(char ch) noexcept {
  return is_ascii_alnum(ch) || ch == '_';
}

[[nodiscard]] bool has_env_assignment_after(std::string_view line, std::size_t kw_end) noexcept {
  if (kw_end >= line.size() || (line[kw_end] != ' ' && line[kw_end] != '\t')) {
    return false;
  }
  const std::size_t ident_start = skip_spaces(line, kw_end);
  if (ident_start >= line.size() || !is_env_ident_start(line[ident_start])) {
    return false;
  }
  std::size_t ident_end = ident_start;
  while (ident_end < line.size() && is_env_ident_char(line[ident_end])) {
    ++ident_end;
  }
  return ident_end < line.size() && line[ident_end] == '=';
}

[[nodiscard]] bool is_rm_flag_token(std::string_view line, std::size_t arg) noexcept {
  if (arg + 1U >= line.size() || line[arg] != '-' || line[arg + 1U] == '-') {
    return false;
  }
  bool has_r_or_f = false;
  for (std::size_t i = arg + 1U; i < line.size(); ++i) {
    const char f = line[i];
    if (f == ' ' || f == '\t' || f == '"' || f == '\'' || f == ';') {
      break;
    }
    if (f == 'r' || f == 'R' || f == 'f') {
      has_r_or_f = true;
    } else if (f != 'v' && f != 'i' && f != 'd') {
      return false;
    }
  }
  return has_r_or_f;
}

[[nodiscard]] std::optional<ShellMatch> match_posix_rm(std::string_view line,
                                                       bool prev_had_cmake_e) {
  for (std::size_t pos = 0; pos + 2U < line.size(); ++pos) {
    if (line.substr(pos, 2U) != "rm" || !is_command_start_boundary(line, pos) ||
        (line[pos + 2U] != ' ' && line[pos + 2U] != '\t')) {
      continue;
    }
    const std::size_t arg = skip_spaces(line, pos + 2U);
    if (is_rm_flag_token(line, arg) && !prev_had_cmake_e && !preceded_by_cmake_e_flag(line, pos)) {
      ShellMatch match;
      match.kind = ShellAssumptionKind::PosixOnly;
      match.summary = "POSIX-only 'rm' shell invocation";
      match.snippet = std::string(line);
      return match;
    }
  }
  return std::nullopt;
}

[[nodiscard]] std::optional<ShellMatch> match_posix_chmod(std::string_view line) {
  for (std::size_t pos = 0; pos + 5U < line.size(); ++pos) {
    if (line.substr(pos, 5U) != "chmod" || !is_command_start_boundary(line, pos) ||
        (line[pos + 5U] != ' ' && line[pos + 5U] != '\t')) {
      continue;
    }
    const std::size_t arg = skip_spaces(line, pos + 5U);
    if (arg >= line.size()) {
      continue;
    }
    const char ch = line[arg];
    if (ch == '+' || ch == '-' || is_ascii_digit(ch) || ch == 'u' || ch == 'g' || ch == 'o' ||
        ch == 'a') {
      ShellMatch match;
      match.kind = ShellAssumptionKind::PosixOnly;
      match.summary = "POSIX-only 'chmod' invocation";
      match.snippet = std::string(line);
      return match;
    }
  }
  return std::nullopt;
}

[[nodiscard]] std::optional<ShellMatch> match_posix_export(std::string_view line) {
  for (std::size_t pos = 0; pos + 6U < line.size(); ++pos) {
    if (line.substr(pos, 6U) == "export" && is_strict_command_position(line, pos) &&
        has_env_assignment_after(line, pos + 6U)) {
      ShellMatch match;
      match.kind = ShellAssumptionKind::PosixOnly;
      match.summary = "POSIX-only 'export VAR=' environment assignment";
      match.snippet = std::string(line);
      return match;
    }
  }
  return std::nullopt;
}

[[nodiscard]] std::optional<ShellMatch> match_dot_slash_script(std::string_view line) {
  for (std::size_t pos = 0; pos + 4U < line.size(); ++pos) {
    if (line[pos] != '.' || line[pos + 1U] != '/' || !is_command_start_boundary(line, pos)) {
      continue;
    }
    std::size_t end = pos + 2U;
    while (end < line.size() && (is_ascii_alnum(line[end]) || line[end] == '_' ||
                                 line[end] == '-' || line[end] == '.' || line[end] == '/')) {
      ++end;
    }
    const std::string_view target = line.substr(pos, end - pos);
    if (target.ends_with(".sh") || target.ends_with(".bash")) {
      ShellMatch match;
      match.kind = ShellAssumptionKind::PosixOnly;
      match.summary = "Direct POSIX shell script execution ('" + std::string(target) + "')";
      match.snippet = std::string(line);
      return match;
    }
  }
  return std::nullopt;
}

[[nodiscard]] std::optional<ShellMatch> match_shell_binary_call(std::string_view line) {
  for (std::size_t pos = 0; pos + 2U < line.size(); ++pos) {
    std::size_t shell_len = 0U;
    if (line.substr(pos, 4U) == "bash" && is_strict_command_position(line, pos)) {
      shell_len = 4U;
    } else if (line.substr(pos, 2U) == "sh" && is_strict_command_position(line, pos)) {
      shell_len = 2U;
    } else {
      continue;
    }
    const std::size_t after = pos + shell_len;
    if (after >= line.size() || (line[after] != ' ' && line[after] != '\t')) {
      continue;
    }
    const std::size_t arg = skip_spaces(line, after);
    std::size_t arg_end = arg;
    while (arg_end < line.size() && line[arg_end] != ' ' && line[arg_end] != '\t' &&
           line[arg_end] != '"' && line[arg_end] != '\'' && line[arg_end] != ';') {
      ++arg_end;
    }
    const std::string_view token = line.substr(arg, arg_end - arg);
    if (token == "-c" || token.ends_with(".sh") || token.ends_with(".bash")) {
      ShellMatch match;
      match.kind = ShellAssumptionKind::PosixOnly;
      match.summary =
          "POSIX-only '" + std::string(line.substr(pos, shell_len)) + "' shell invocation";
      match.snippet = std::string(line);
      return match;
    }
  }
  return std::nullopt;
}

[[nodiscard]] std::optional<ShellMatch> match_posix_script_call(std::string_view line) {
  if (auto m = match_dot_slash_script(line)) {
    return m;
  }
  return match_shell_binary_call(line);
}

[[nodiscard]] std::optional<ShellMatch>
detect_posix_shell_assumption(std::string_view line, bool prev_had_cmake_e = false) {
  if (auto m = match_posix_rm(line, prev_had_cmake_e)) {
    return m;
  }
  if (auto m = match_posix_chmod(line)) {
    return m;
  }
  if (auto m = match_posix_export(line)) {
    return m;
  }
  return match_posix_script_call(line);
}

[[nodiscard]] std::optional<ShellMatch> match_win_cmd(std::string_view lower,
                                                      std::string_view raw_line) {
  for (std::size_t pos = 0; pos + 3U < lower.size(); ++pos) {
    std::size_t after_cmd = 0U;
    if (lower.substr(pos, 7U) == "cmd.exe" && is_command_start_boundary(lower, pos)) {
      after_cmd = pos + 7U;
    } else if (lower.substr(pos, 3U) == "cmd" && is_command_start_boundary(lower, pos)) {
      after_cmd = pos + 3U;
    } else {
      continue;
    }
    if (after_cmd >= lower.size() || (lower[after_cmd] != ' ' && lower[after_cmd] != '\t')) {
      continue;
    }
    const std::size_t arg = skip_spaces(lower, after_cmd);
    if (arg + 1U < lower.size() && lower[arg] == '/' && lower[arg + 1U] == 'c' &&
        (arg + 2U == lower.size() || lower[arg + 2U] == ' ' || lower[arg + 2U] == '\t' ||
         lower[arg + 2U] == '"' || lower[arg + 2U] == '\'')) {
      ShellMatch match;
      match.kind = ShellAssumptionKind::WindowsOnly;
      match.summary = "Windows-only 'cmd /c' shell invocation";
      match.snippet = std::string(raw_line);
      return match;
    }
  }
  return std::nullopt;
}

[[nodiscard]] std::optional<ShellMatch> match_win_del_or_rmdir(std::string_view lower,
                                                               std::string_view raw_line) {
  for (std::size_t pos = 0; pos + 3U < lower.size(); ++pos) {
    std::size_t cmd_len = 0U;
    if (lower.substr(pos, 5U) == "rmdir" && is_command_start_boundary(lower, pos)) {
      cmd_len = 5U;
    } else if (lower.substr(pos, 3U) == "del" && is_command_start_boundary(lower, pos)) {
      cmd_len = 3U;
    } else if (lower.substr(pos, 2U) == "rd" && is_command_start_boundary(lower, pos)) {
      cmd_len = 2U;
    } else {
      continue;
    }
    const std::size_t after = pos + cmd_len;
    if (after >= lower.size() || (lower[after] != ' ' && lower[after] != '\t')) {
      continue;
    }
    const std::size_t arg = skip_spaces(lower, after);
    if (arg + 1U < lower.size() && lower[arg] == '/' &&
        (lower[arg + 1U] == 'f' || lower[arg + 1U] == 'q' || lower[arg + 1U] == 's')) {
      ShellMatch match;
      match.kind = ShellAssumptionKind::WindowsOnly;
      match.summary = "Windows-only '" + std::string(lower.substr(pos, cmd_len)) + " /" +
                      std::string(1U, lower[arg + 1U]) + "' shell invocation";
      match.snippet = std::string(raw_line);
      return match;
    }
  }
  return std::nullopt;
}

[[nodiscard]] std::optional<ShellMatch> match_win_set(std::string_view lower,
                                                      std::string_view raw_line) {
  for (std::size_t pos = 0; pos + 3U < lower.size(); ++pos) {
    if (lower.substr(pos, 3U) == "set" && is_strict_command_position(lower, pos) &&
        has_env_assignment_after(lower, pos + 3U)) {
      ShellMatch match;
      match.kind = ShellAssumptionKind::WindowsOnly;
      match.summary = "Windows-only 'set VAR=' environment assignment";
      match.snippet = std::string(raw_line);
      return match;
    }
  }
  return std::nullopt;
}

[[nodiscard]] std::optional<ShellMatch> detect_windows_shell_assumption(std::string_view line) {
  const std::string lower = to_lower_ascii(line);
  if (auto m = match_win_cmd(lower, line)) {
    return m;
  }
  if (auto m = match_win_del_or_rmdir(lower, line)) {
    return m;
  }
  return match_win_set(lower, line);
}

[[nodiscard]] Result<diagnostics::Diagnostic> build_proc_diagnostic(std::string_view rule_id,
                                                                    std::string_view rel_path,
                                                                    std::uint32_t line_no,
                                                                    const ShellMatch& match) {
  diagnostics::StaticDiagnosticSpec spec;
  spec.rule_id = std::string(rule_id);
  spec.severity = diagnostics::Severity::Warning;
  spec.category = diagnostics::Category::Process;
  spec.confidence = diagnostics::StaticConfidence::Probable;
  spec.summary =
      match.summary + " in unguarded cross-platform step/script '" + std::string(rel_path) + "'";
  if (match.kind == ShellAssumptionKind::PosixOnly) {
    spec.affected_platforms = {"windows"};
    spec.remediation =
        "Replace POSIX-specific shell syntax with cross-platform Node/Python/CMake (-E) helpers, "
        "or pin the CI step/block explicitly (e.g., 'shell: bash', 'runs-on: ubuntu-24.04', or "
        "if(UNIX)).";
    spec.reproduction_steps = {"Execute the unguarded command inside '" + std::string(rel_path) +
                               "' on a Windows cmd/PowerShell host."};
  } else {
    spec.affected_platforms = {"linux", "macos"};
    spec.remediation =
        "Replace Windows cmd-specific commands with cross-platform scripts or CMake (-E) "
        "commands, or guard the block explicitly with Windows-only conditions ('runs-on: "
        "windows-2022', 'runner.os == \"Windows\"', or if(WIN32)).";
    spec.reproduction_steps = {"Execute the unguarded command inside '" + std::string(rel_path) +
                               "' on a Linux or macOS host."};
  }

  diagnostics::SourceLocation loc;
  loc.file = std::string(rel_path);
  loc.line = line_no;
  loc.column = 1U;
  spec.source_location = std::move(loc);

  diagnostics::EvidenceItem ev;
  ev.kind = (match.kind == ShellAssumptionKind::PosixOnly) ? "posix_shell_assumption"
                                                           : "windows_shell_assumption";
  ev.summary = match.summary;
  ev.detail = make_redacted_snippet(match.snippet);
  spec.evidence.push_back(std::move(ev));

  return make_redacted_static_diagnostic(std::move(spec));
}

struct CmakeCommandBlock {
  std::uint32_t first_line{1};
  OsGuardScope scope{OsGuardScope::Neutral};
  std::vector<WorkflowRunLine> lines;
};

[[nodiscard]] int count_cmake_parens(std::string_view s) noexcept {
  bool in_quotes = false;
  bool escaped = false;
  int delta = 0;
  for (char ch : s) {
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch == '\\' && in_quotes) {
      escaped = true;
      continue;
    }
    if (ch == '"') {
      in_quotes = !in_quotes;
      continue;
    }
    if (!in_quotes) {
      if (ch == '(') {
        ++delta;
      } else if (ch == ')') {
        --delta;
      }
    }
  }
  return delta;
}

[[nodiscard]] bool starts_cmake_command_call(std::string_view lower_trimmed) noexcept {
  return lower_trimmed.starts_with("execute_process(") ||
         lower_trimmed.starts_with("execute_process (") ||
         lower_trimmed.starts_with("add_custom_command(") ||
         lower_trimmed.starts_with("add_custom_command (") ||
         lower_trimmed.starts_with("add_custom_target(") ||
         lower_trimmed.starts_with("add_custom_target (");
}

[[nodiscard]] std::vector<CmakeCommandBlock>
extract_cmake_command_blocks(std::string_view content, const std::vector<OsGuardScope>& scopes) {
  const std::vector<LineEntry> lines = split_lines(content);
  std::vector<CmakeCommandBlock> blocks;

  bool in_block = false;
  int paren_depth = 0;
  CmakeCommandBlock current;

  for (std::size_t i = 0; i < lines.size(); ++i) {
    const std::string_view clean = strip_inline_hash_comment(lines[i].text);
    if (!in_block) {
      const std::string lower = to_lower_ascii(trim_ascii(clean));
      if (!starts_cmake_command_call(lower)) {
        continue;
      }
      current = CmakeCommandBlock{};
      current.first_line = lines[i].line_number;
      current.scope = (i < scopes.size()) ? scopes[i] : OsGuardScope::Neutral;
      current.lines.push_back(
          WorkflowRunLine{.line_number = lines[i].line_number, .text = std::string(clean)});
      paren_depth = count_cmake_parens(clean);
      in_block = (paren_depth > 0);
      if (!in_block) {
        blocks.push_back(std::move(current));
        current = CmakeCommandBlock{};
      }
      continue;
    }

    current.lines.push_back(
        WorkflowRunLine{.line_number = lines[i].line_number, .text = std::string(clean)});
    paren_depth += count_cmake_parens(clean);
    if (paren_depth <= 0) {
      in_block = false;
      blocks.push_back(std::move(current));
      current = CmakeCommandBlock{};
    }
  }

  return blocks;
}

[[nodiscard]] Result<void>
evaluate_line_for_shell_assumptions(std::string_view rule_id, std::string_view rel_path,
                                    std::uint32_t line_no, std::string_view text, bool check_posix,
                                    bool check_windows, bool prev_had_cmake_e,
                                    std::vector<diagnostics::Diagnostic>& out) {
  if (check_posix) {
    if (auto posix_match = detect_posix_shell_assumption(text, prev_had_cmake_e)) {
      auto diag_res = build_proc_diagnostic(rule_id, rel_path, line_no, *posix_match);
      if (!diag_res) {
        return Result<void>::err(std::move(diag_res).error());
      }
      out.push_back(std::move(diag_res).value());
    }
  }
  if (check_windows) {
    if (auto win_match = detect_windows_shell_assumption(text)) {
      auto diag_res = build_proc_diagnostic(rule_id, rel_path, line_no, *win_match);
      if (!diag_res) {
        return Result<void>::err(std::move(diag_res).error());
      }
      out.push_back(std::move(diag_res).value());
    }
  }
  return Result<void>::ok();
}

[[nodiscard]] Result<void> evaluate_pkg_json(std::string_view rule_id, std::string_view rel_path,
                                             std::string_view content,
                                             std::vector<diagnostics::Diagnostic>& out) {
  for (const PackageScriptEntry& script : extract_package_json_scripts(content)) {
    auto res = evaluate_line_for_shell_assumptions(rule_id, rel_path, script.line_number,
                                                   script.command, true, true, false, out);
    if (!res) {
      return res;
    }
  }
  return Result<void>::ok();
}

[[nodiscard]] Result<void> evaluate_cmake_manifest(std::string_view rule_id,
                                                   std::string_view rel_path,
                                                   std::string_view content,
                                                   std::vector<diagnostics::Diagnostic>& out) {
  const std::vector<OsGuardScope> scopes = compute_cmake_line_scopes(content);
  for (const CmakeCommandBlock& block : extract_cmake_command_blocks(content, scopes)) {
    bool seen_command_kw = false;
    bool prev_ended_with_cmake_e = false;
    for (const WorkflowRunLine& line : block.lines) {
      if (line.text.find("COMMAND") != std::string::npos) {
        seen_command_kw = true;
      }
      if (!seen_command_kw) {
        continue;
      }
      const bool check_posix = (block.scope != OsGuardScope::PosixOnly);
      const bool check_windows = (block.scope != OsGuardScope::WindowsOnly);
      auto res = evaluate_line_for_shell_assumptions(rule_id, rel_path, line.line_number, line.text,
                                                     check_posix, check_windows,
                                                     prev_ended_with_cmake_e, out);
      if (!res) {
        return res;
      }
      const std::string_view trimmed_cmake = trim_ascii(line.text);
      prev_ended_with_cmake_e = (trimmed_cmake == "-E" || trimmed_cmake.ends_with(" -E"));
    }
  }
  return Result<void>::ok();
}

[[nodiscard]] Result<void> evaluate_workflow_manifest(std::string_view rule_id,
                                                      std::string_view rel_path,
                                                      std::string_view content,
                                                      std::vector<diagnostics::Diagnostic>& out) {
  const ParsedWorkflow workflow = parse_github_workflow(content);
  for (const WorkflowStepRun& step : workflow.run_steps) {
    if (step.scope == OsGuardScope::WindowsOnly) {
      continue;
    }
    if (step.shell == WorkflowShellKind::WindowsCmd ||
        step.shell == WorkflowShellKind::PowerShell) {
      ShellMatch shell_match;
      shell_match.kind = ShellAssumptionKind::WindowsOnly;
      shell_match.summary = (step.shell == WorkflowShellKind::WindowsCmd)
                                ? "Windows-only 'shell: cmd' step without Windows OS guard"
                                : "Windows-only 'shell: powershell' step without Windows OS guard";
      shell_match.snippet = step.lines.empty() ? "shell: cmd" : step.lines.front().text;
      auto diag_res = build_proc_diagnostic(rule_id, rel_path, step.first_line, shell_match);
      if (!diag_res) {
        return Result<void>::err(std::move(diag_res).error());
      }
      out.push_back(std::move(diag_res).value());
      continue;
    }

    const bool check_posix =
        (step.scope != OsGuardScope::PosixOnly) && (step.shell != WorkflowShellKind::Posix);
    const bool check_windows = (step.shell != WorkflowShellKind::Posix);
    for (const WorkflowRunLine& line : step.lines) {
      const std::string_view clean_cmd = strip_inline_hash_comment(line.text);
      if (trim_ascii(clean_cmd).empty()) {
        continue;
      }
      auto res = evaluate_line_for_shell_assumptions(rule_id, rel_path, line.line_number, clean_cmd,
                                                     check_posix, check_windows, false, out);
      if (!res) {
        return res;
      }
    }
  }
  return Result<void>::ok();
}

class ProcShellAssumptionsRule final : public Rule {
public:
  [[nodiscard]] std::string_view id() const noexcept override {
    return "DC-PROC-001";
  }

  [[nodiscard]] std::string_view name() const noexcept override {
    return "Unguarded OS-Specific Shell Assumptions";
  }

  [[nodiscard]] diagnostics::Category category() const noexcept override {
    return diagnostics::Category::Process;
  }

  [[nodiscard]] Result<std::vector<diagnostics::Diagnostic>>
  evaluate(const RuleContext& context) const override {
    std::vector<diagnostics::Diagnostic> out;

    for (const discovery::ScannedEntry& entry : context.entries) {
      if (entry.kind != discovery::EntryKind::File) {
        continue;
      }

      const bool is_pkg_json = (entry.name == "package.json");
      const bool is_cmake = is_cmake_manifest(entry.name);
      const bool is_workflow = is_github_workflow_path(entry.relative_path);
      if (!is_pkg_json && !is_cmake && !is_workflow) {
        continue;
      }

      auto content_res = context.read_file_bounded(entry.relative_path, context.max_file_bytes);
      if (!content_res) {
        continue;
      }

      Result<void> step_res = Result<void>::ok();
      if (is_pkg_json) {
        step_res = evaluate_pkg_json(id(), entry.relative_path, content_res.value(), out);
      } else if (is_cmake) {
        step_res = evaluate_cmake_manifest(id(), entry.relative_path, content_res.value(), out);
      } else {
        step_res = evaluate_workflow_manifest(id(), entry.relative_path, content_res.value(), out);
      }
      if (!step_res) {
        return Result<std::vector<diagnostics::Diagnostic>>::err(std::move(step_res).error());
      }
    }

    return out;
  }
};

} // namespace

std::unique_ptr<Rule> make_proc_shell_assumptions_rule() {
  return std::make_unique<ProcShellAssumptionsRule>();
}

} // namespace dc::rules::detail
