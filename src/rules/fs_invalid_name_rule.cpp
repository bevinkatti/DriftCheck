#include "driftcheck/diagnostics/diagnostic.hpp"
#include "driftcheck/discovery/discovery.hpp"
#include "driftcheck/rules/rule.hpp"

#include "rule_common.hpp"

#include <algorithm>
#include <array>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace dc::rules::detail {

namespace {

[[nodiscard]] bool is_windows_forbidden_char(char ch) noexcept {
  const auto byte = static_cast<unsigned char>(ch);
  if (byte < 0x20U) {
    return true;
  }
  switch (ch) {
  case '<':
  case '>':
  case ':':
  case '"':
  case '\\':
  case '|':
  case '?':
  case '*':
    return true;
  default:
    return false;
  }
}

[[nodiscard]] bool is_windows_reserved_device_name(std::string_view filename) {
  const std::size_t dot = filename.find('.');
  std::string_view stem = (dot == std::string_view::npos) ? filename : filename.substr(0U, dot);
  while (!stem.empty() && stem.back() == ' ') {
    stem.remove_suffix(1U);
  }
  if (stem.empty() || stem.size() > 4U) {
    return false;
  }

  const std::string upper = to_upper_ascii(stem);
  static constexpr std::array<std::string_view, 22> kReserved = {
      "CON",  "PRN",  "AUX",  "NUL",  "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7",
      "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"};
  return std::ranges::any_of(kReserved,
                             [&upper](std::string_view candidate) { return upper == candidate; });
}

[[nodiscard]] std::string collect_forbidden_char_summary(std::string_view name) {
  std::string bad_chars;
  for (char ch : name) {
    if (!is_windows_forbidden_char(ch) || bad_chars.find(ch) != std::string::npos) {
      continue;
    }
    if (!bad_chars.empty()) {
      bad_chars.push_back(' ');
    }
    if (static_cast<unsigned char>(ch) < 0x20U) {
      bad_chars += "ctrl(0x";
      bad_chars += std::to_string(static_cast<unsigned int>(static_cast<unsigned char>(ch)));
      bad_chars.push_back(')');
    } else {
      bad_chars.push_back('\'');
      bad_chars.push_back(ch);
      bad_chars.push_back('\'');
    }
  }
  return bad_chars;
}

[[nodiscard]] std::vector<std::string> collect_invalid_name_reasons(std::string_view name) {
  std::vector<std::string> reasons;
  const std::string bad_chars = collect_forbidden_char_summary(name);
  if (!bad_chars.empty()) {
    reasons.emplace_back("contains Windows-forbidden character(s): " + bad_chars);
  }
  if (name.back() == ' ') {
    reasons.emplace_back("ends with a trailing space (rejected or normalized by Win32)");
  } else if (name.back() == '.') {
    reasons.emplace_back("ends with a trailing '.' (rejected or stripped by Win32)");
  }
  if (is_windows_reserved_device_name(name)) {
    reasons.emplace_back("uses a Windows reserved DOS device name");
  }
  return reasons;
}

class FsInvalidNameRule final : public Rule {
public:
  [[nodiscard]] std::string_view id() const noexcept override {
    return "DC-FS-002";
  }

  [[nodiscard]] std::string_view name() const noexcept override {
    return "Windows-Invalid Filenames and Reserved Device Names";
  }

  [[nodiscard]] diagnostics::Category category() const noexcept override {
    return diagnostics::Category::Filesystem;
  }

  [[nodiscard]] Result<std::vector<diagnostics::Diagnostic>>
  evaluate(const RuleContext& context) const override {
    std::vector<diagnostics::Diagnostic> out;

    for (const discovery::ScannedEntry& entry : context.entries) {
      if (entry.name.empty() || entry.name == "." || entry.name == "..") {
        continue;
      }

      const std::vector<std::string> reasons = collect_invalid_name_reasons(entry.name);
      if (reasons.empty()) {
        continue;
      }

      std::string detail;
      for (std::size_t i = 0; i < reasons.size(); ++i) {
        if (i > 0U) {
          detail += "; ";
        }
        detail += reasons[i];
      }

      diagnostics::StaticDiagnosticSpec spec;
      spec.rule_id = std::string(id());
      spec.severity = diagnostics::Severity::Error;
      spec.category = category();
      spec.confidence = diagnostics::StaticConfidence::Probable;
      spec.summary = "Entry '" + entry.relative_path + "' is invalid on Windows: " + detail;
      spec.affected_platforms = {"windows"};

      diagnostics::SourceLocation loc;
      loc.file = entry.relative_path;
      loc.line = 0U;
      loc.column = 0U;
      spec.source_location = std::move(loc);

      diagnostics::EvidenceItem ev;
      ev.kind = "invalid_windows_filename";
      ev.summary = "Filename violates Win32 path rules";
      ev.detail = entry.name + " (" + detail + ")";
      spec.evidence.push_back(std::move(ev));

      spec.remediation =
          "Rename the file or directory to avoid Windows-forbidden characters (< > : \" \\ | ? * "
          "and ASCII control bytes), trailing spaces or dots, and reserved DOS device names "
          "(CON, PRN, AUX, NUL, COM1-COM9, LPT1-LPT9).";
      spec.reproduction_steps = {"Attempt 'git checkout' or file creation of '" +
                                 entry.relative_path + "' on a Windows NTFS volume."};

      auto diag_res = make_redacted_static_diagnostic(std::move(spec));
      if (!diag_res) {
        return Result<std::vector<diagnostics::Diagnostic>>::err(std::move(diag_res).error());
      }
      out.push_back(std::move(diag_res).value());
    }

    return out;
  }
};

} // namespace

std::unique_ptr<Rule> make_fs_invalid_name_rule() {
  return std::make_unique<FsInvalidNameRule>();
}

} // namespace dc::rules::detail
