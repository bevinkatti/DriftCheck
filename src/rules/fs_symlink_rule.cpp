#include "driftcheck/core/redact.hpp"
#include "driftcheck/diagnostics/diagnostic.hpp"
#include "driftcheck/discovery/discovery.hpp"
#include "driftcheck/platform/fs_probe.hpp"
#include "driftcheck/rules/rule.hpp"

#include "rule_common.hpp"

#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace dc::rules::detail {

namespace {

class FsSymlinkRule final : public Rule {
public:
  [[nodiscard]] std::string_view id() const noexcept override {
    return "DC-FS-004";
  }

  [[nodiscard]] std::string_view name() const noexcept override {
    return "Repository Symlink Portability Hazard";
  }

  [[nodiscard]] diagnostics::Category category() const noexcept override {
    return diagnostics::Category::Filesystem;
  }

  [[nodiscard]] Result<std::vector<diagnostics::Diagnostic>>
  evaluate(const RuleContext& context) const override {
    std::vector<diagnostics::Diagnostic> out;
    const bool host_unsupported =
        context.target_probe.symlink_capability == platform::SymlinkCapability::Unsupported;

    for (const discovery::ScannedEntry& entry : context.entries) {
      if (entry.kind != discovery::EntryKind::Symlink) {
        continue;
      }

      diagnostics::StaticDiagnosticSpec spec;
      spec.rule_id = std::string(id());
      spec.severity =
          host_unsupported ? diagnostics::Severity::Error : diagnostics::Severity::Warning;
      spec.category = category();
      spec.confidence = diagnostics::StaticConfidence::Probable;
      spec.summary =
          "Symbolic link '" + entry.relative_path +
          "' is a portability risk on Windows hosts lacking Developer Mode, symlink privileges, or "
          "'core.symlinks=true'";
      spec.affected_platforms = {"windows"};

      diagnostics::SourceLocation loc;
      loc.file = entry.relative_path;
      loc.line = 0U;
      loc.column = 0U;
      spec.source_location = std::move(loc);

      diagnostics::EvidenceItem sym_ev;
      sym_ev.kind = "symlink_entry";
      sym_ev.summary = "Recorded repository symbolic link without traversing target";
      sym_ev.detail = entry.symlink_target.empty()
                          ? entry.relative_path
                          : (entry.relative_path + " -> " + entry.symlink_target);
      spec.evidence.push_back(std::move(sym_ev));

      diagnostics::EvidenceItem probe_ev;
      probe_ev.kind = "host_probe_context";
      probe_ev.summary = "Current target directory symlink_capability probe";
      probe_ev.detail =
          std::string(platform::to_string_view(context.target_probe.symlink_capability));
      spec.evidence.push_back(std::move(probe_ev));

      spec.remediation =
          "Replace repository symbolic links with regular files or build-time copies, or document "
          "Windows Developer Mode and 'git config core.symlinks true' for contributors.";
      spec.reproduction_steps = {"Check out the repository on Windows without Developer Mode or "
                                 "SeCreateSymbolicLinkPrivilege and inspect '" +
                                 entry.relative_path + "'."};

      auto diag_res = make_redacted_static_diagnostic(std::move(spec));
      if (!diag_res) {
        return Result<std::vector<diagnostics::Diagnostic>>::err(std::move(diag_res).error());
      }

      diagnostics::Diagnostic diag = std::move(diag_res).value();
      if (host_unsupported) {
        diagnostics::VerifiedEvidence verified;
        verified.summary =
            dc::redact::redact_text("Target directory symlink creation failed on this host "
                                    "(symlink_capability=unsupported)");
        verified.probe_or_command = "dc_probe_symlink_capability";
        verified.detail = "os_error=" + std::to_string(context.target_probe.symlink_probe_os_error);

        auto upgraded = diag.upgrade_to_confirmed(
            std::move(verified), diagnostics::DetectionMethod::CorrelatedReproduction);
        if (!upgraded) {
          return Result<std::vector<diagnostics::Diagnostic>>::err(std::move(upgraded).error());
        }
        diag = std::move(upgraded).value();
      }

      out.push_back(std::move(diag));
    }

    return out;
  }
};

} // namespace

std::unique_ptr<Rule> make_fs_symlink_rule() {
  return std::make_unique<FsSymlinkRule>();
}

} // namespace dc::rules::detail
