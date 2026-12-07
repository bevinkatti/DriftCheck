#include "driftcheck/diagnostics/diagnostic.hpp"
#include "driftcheck/discovery/discovery.hpp"
#include "driftcheck/rules/rule.hpp"

#include "rule_common.hpp"

#include <algorithm>
#include <array>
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

[[nodiscard]] bool has_shell_extension(std::string_view rel_path) {
  const std::string lower = to_lower_ascii(rel_path);
  return lower.ends_with(".sh") || lower.ends_with(".bash");
}

[[nodiscard]] bool has_known_binary_extension(std::string_view rel_path) {
  const std::string lower = to_lower_ascii(rel_path);
  static constexpr std::array<std::string_view, 25> kBinaryExts = {
      ".png", ".jpg",   ".jpeg", ".gif", ".ico",  ".bmp", ".webp", ".exe", ".dll",
      ".so",  ".dylib", ".lib",  ".a",   ".o",    ".obj", ".pdb",  ".zip", ".tar",
      ".gz",  ".xz",    ".7z",   ".pdf", ".wasm", ".bin", ".res"};
  return std::ranges::any_of(kBinaryExts,
                             [&lower](std::string_view ext) { return lower.ends_with(ext); });
}

[[nodiscard]] bool is_posix_shell_shebang(std::string_view first_line) {
  const std::string lower = to_lower_ascii(first_line);
  static constexpr std::array<std::string_view, 6> kShellInterpreters = {"bash", "sh",  "dash",
                                                                         "ash",  "zsh", "ksh"};
  return std::ranges::any_of(kShellInterpreters, [&lower](std::string_view interp) {
    const std::string slash_name = "/" + std::string(interp);
    const std::string space_name = " " + std::string(interp);
    return lower.ends_with(slash_name) || lower.ends_with(space_name) ||
           lower.find(slash_name + " ") != std::string::npos ||
           lower.find(space_name + " ") != std::string::npos;
  });
}

[[nodiscard]] std::optional<std::string>
read_script_candidate(const RuleContext& context, std::string_view rel_path, bool shell_ext) {
  if (!shell_ext) {
    if (has_known_binary_extension(rel_path)) {
      return std::nullopt;
    }
    auto prefix_res = context.read_file_bounded(rel_path, 256U);
    if (!prefix_res) {
      return std::nullopt;
    }
    const std::string& prefix = prefix_res.value();
    const bool has_bom_prefix = prefix.size() >= 5U && prefix[0] == '\xEF' && prefix[1] == '\xBB' &&
                                prefix[2] == '\xBF' && prefix[3] == '#' && prefix[4] == '!';
    if (!has_bom_prefix && !prefix.starts_with("#!")) {
      return std::nullopt;
    }
  }

  auto full_res = context.read_file_bounded(rel_path, context.max_file_bytes);
  if (!full_res) {
    return std::nullopt;
  }
  const std::string& content = full_res.value();
  const std::size_t nul_check_len = std::min<std::size_t>(content.size(), 512U);
  if (std::string_view(content).substr(0U, nul_check_len).find('\0') != std::string_view::npos) {
    return std::nullopt;
  }
  return std::move(full_res).value();
}

[[nodiscard]] std::uint32_t find_relevant_crlf_line(const std::vector<LineEntry>& lines,
                                                    bool shell_ext, bool has_shebang) {
  if (lines.empty()) {
    return 0U;
  }
  const bool check_all_lines =
      shell_ext || (has_shebang && is_posix_shell_shebang(lines.front().text));
  if (check_all_lines) {
    for (const LineEntry& line : lines) {
      if (line.has_crlf) {
        return line.line_number;
      }
    }
    return 0U;
  }
  return (has_shebang && lines.front().has_crlf) ? 1U : 0U;
}

[[nodiscard]] std::optional<Result<diagnostics::Diagnostic>>
analyze_script_content(std::string_view rule_id, const std::string& rel_path,
                       const std::string& content, bool shell_ext) {
  const bool has_bom =
      content.size() >= 3U && content[0] == '\xEF' && content[1] == '\xBB' && content[2] == '\xBF';
  const std::string_view after_bom =
      has_bom ? std::string_view(content).substr(3U) : std::string_view(content);
  const bool has_shebang = after_bom.starts_with("#!");

  const std::vector<LineEntry> lines = split_lines(after_bom);
  const std::uint32_t first_crlf_line = find_relevant_crlf_line(lines, shell_ext, has_shebang);
  if (!has_bom && first_crlf_line == 0U) {
    return std::nullopt;
  }

  std::string problem_summary;
  if (has_bom && first_crlf_line > 0U) {
    problem_summary = "a leading UTF-8 BOM (EF BB BF) and CRLF (\\r\\n) line endings";
  } else if (has_bom) {
    problem_summary = "a leading UTF-8 BOM (EF BB BF)";
  } else {
    problem_summary = "raw CRLF (\\r\\n) line endings";
  }

  diagnostics::StaticDiagnosticSpec spec;
  spec.rule_id = std::string(rule_id);
  spec.severity = diagnostics::Severity::Error;
  spec.category = diagnostics::Category::Runtime;
  spec.confidence = diagnostics::StaticConfidence::Probable;
  spec.summary = "Script '" + rel_path + "' contains " + problem_summary +
                 ", causing Linux/macOS execution failures (ENOEXEC / 'No such file or "
                 "directory')";
  spec.affected_platforms = {"linux", "macos"};

  diagnostics::SourceLocation loc;
  loc.file = rel_path;
  loc.line = has_bom ? 1U : first_crlf_line;
  loc.column = 1U;
  spec.source_location = std::move(loc);

  if (has_bom) {
    diagnostics::EvidenceItem bom_ev;
    bom_ev.kind = "utf8_bom";
    bom_ev.summary = "File begins with UTF-8 BOM bytes EF BB BF";
    bom_ev.detail = !lines.empty() ? make_redacted_snippet(lines.front().text) : "EF BB BF";
    spec.evidence.push_back(std::move(bom_ev));
  }
  if (first_crlf_line > 0U) {
    diagnostics::EvidenceItem crlf_ev;
    crlf_ev.kind = "crlf_line_ending";
    crlf_ev.summary =
        "Detected raw \\r\\n (CRLF) line ending at line " + std::to_string(first_crlf_line);
    const auto line_idx = static_cast<std::size_t>(first_crlf_line - 1U);
    crlf_ev.detail =
        (line_idx < lines.size()) ? make_redacted_snippet(lines[line_idx].text) : "\\r\\n";
    spec.evidence.push_back(std::move(crlf_ev));
  }

  spec.remediation = "Save '" + rel_path +
                     "' as UTF-8 without BOM using LF (\\n) line endings, and enforce LF in "
                     ".gitattributes ('*.sh text eol=lf').";
  spec.reproduction_steps = {"Execute './" + rel_path + "' or 'bash " + rel_path +
                             "' on a Linux or macOS host."};

  return make_redacted_static_diagnostic(std::move(spec));
}

class RtScriptEncodingRule final : public Rule {
public:
  [[nodiscard]] std::string_view id() const noexcept override {
    return "DC-RT-001";
  }

  [[nodiscard]] std::string_view name() const noexcept override {
    return "Shell Script CRLF / UTF-8 BOM Execution Hazard";
  }

  [[nodiscard]] diagnostics::Category category() const noexcept override {
    return diagnostics::Category::Runtime;
  }

  [[nodiscard]] Result<std::vector<diagnostics::Diagnostic>>
  evaluate(const RuleContext& context) const override {
    std::vector<diagnostics::Diagnostic> out;

    for (const discovery::ScannedEntry& entry : context.entries) {
      if (entry.kind != discovery::EntryKind::File) {
        continue;
      }

      const bool shell_ext = has_shell_extension(entry.relative_path);
      const std::optional<std::string> content =
          read_script_candidate(context, entry.relative_path, shell_ext);
      if (!content.has_value()) {
        continue;
      }

      auto maybe_diag = analyze_script_content(id(), entry.relative_path, *content, shell_ext);
      if (!maybe_diag.has_value()) {
        continue;
      }
      if (!*maybe_diag) {
        return Result<std::vector<diagnostics::Diagnostic>>::err(std::move(*maybe_diag).error());
      }
      out.push_back(std::move(*maybe_diag).value());
    }

    return out;
  }
};

} // namespace

std::unique_ptr<Rule> make_rt_script_encoding_rule() {
  return std::make_unique<RtScriptEncodingRule>();
}

} // namespace dc::rules::detail
