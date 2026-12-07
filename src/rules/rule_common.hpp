#ifndef DRIFTCHECK_RULES_RULE_COMMON_HPP
#define DRIFTCHECK_RULES_RULE_COMMON_HPP

#include "driftcheck/core/result.hpp"
#include "driftcheck/diagnostics/diagnostic.hpp"
#include "driftcheck/rules/rule.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace dc::rules::detail {

enum class OsGuardScope : std::uint8_t { Neutral, PosixOnly, WindowsOnly };

enum class WorkflowShellKind : std::uint8_t { Default, Posix, WindowsCmd, PowerShell, Pwsh };

struct LineEntry {
  std::uint32_t line_number{1};
  std::string_view text;
  bool has_crlf{false};
};

struct WorkflowRunLine {
  std::uint32_t line_number{1};
  std::string text;
};

struct WorkflowStepRun {
  OsGuardScope scope{OsGuardScope::Neutral};
  WorkflowShellKind shell{WorkflowShellKind::Default};
  std::uint32_t first_line{1};
  std::vector<WorkflowRunLine> lines;
};

struct ParsedWorkflow {
  std::vector<OsGuardScope> line_scopes;
  std::vector<WorkflowStepRun> run_steps;
};

struct PackageScriptEntry {
  std::string name;
  std::string command;
  std::uint32_t line_number{1};
};

[[nodiscard]] bool is_ascii_alpha(char ch) noexcept;
[[nodiscard]] bool is_ascii_digit(char ch) noexcept;
[[nodiscard]] bool is_ascii_alnum(char ch) noexcept;
[[nodiscard]] char to_lower_ascii_char(char ch) noexcept;
[[nodiscard]] char to_upper_ascii_char(char ch) noexcept;
[[nodiscard]] std::string to_lower_ascii(std::string_view input);
[[nodiscard]] std::string to_upper_ascii(std::string_view input);
[[nodiscard]] std::string_view trim_ascii(std::string_view input) noexcept;
[[nodiscard]] bool contains_ci(std::string_view haystack, std::string_view needle);
[[nodiscard]] bool is_word_boundary_char(char ch) noexcept;

[[nodiscard]] std::vector<LineEntry> split_lines(std::string_view content);
[[nodiscard]] std::string_view strip_inline_hash_comment(std::string_view line) noexcept;
[[nodiscard]] std::string make_redacted_snippet(std::string_view line,
                                                std::size_t max_chars = 160U);

[[nodiscard]] Result<diagnostics::Diagnostic>
make_redacted_static_diagnostic(diagnostics::StaticDiagnosticSpec spec);

[[nodiscard]] bool is_github_workflow_path(std::string_view rel_path);
[[nodiscard]] bool is_cmake_manifest(std::string_view filename) noexcept;
[[nodiscard]] bool is_makefile_manifest(std::string_view filename) noexcept;

[[nodiscard]] ParsedWorkflow parse_github_workflow(std::string_view content);
[[nodiscard]] std::vector<OsGuardScope> compute_cmake_line_scopes(std::string_view content);
[[nodiscard]] std::vector<OsGuardScope> compute_makefile_line_scopes(std::string_view content);
[[nodiscard]] std::vector<PackageScriptEntry>
extract_package_json_scripts(std::string_view content);

// Factory declarations for the 6 Phase 2 portability rules.
[[nodiscard]] std::unique_ptr<Rule> make_fs_case_collision_rule();
[[nodiscard]] std::unique_ptr<Rule> make_fs_invalid_name_rule();
[[nodiscard]] std::unique_ptr<Rule> make_fs_host_paths_rule();
[[nodiscard]] std::unique_ptr<Rule> make_fs_symlink_rule();
[[nodiscard]] std::unique_ptr<Rule> make_proc_shell_assumptions_rule();
[[nodiscard]] std::unique_ptr<Rule> make_rt_script_encoding_rule();

} // namespace dc::rules::detail

#endif // DRIFTCHECK_RULES_RULE_COMMON_HPP
