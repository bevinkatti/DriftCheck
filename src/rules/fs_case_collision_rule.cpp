#include "driftcheck/diagnostics/diagnostic.hpp"
#include "driftcheck/discovery/discovery.hpp"
#include "driftcheck/platform/fs_probe.hpp"
#include "driftcheck/rules/rule.hpp"

#include "rule_common.hpp"

#include <algorithm>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace dc::rules::detail {

namespace {

class FsCaseCollisionRule final : public Rule {
public:
  [[nodiscard]] std::string_view id() const noexcept override {
    return "DC-FS-001";
  }

  [[nodiscard]] std::string_view name() const noexcept override {
    return "Directory Filename Case Collision";
  }

  [[nodiscard]] diagnostics::Category category() const noexcept override {
    return diagnostics::Category::Filesystem;
  }

  [[nodiscard]] Result<std::vector<diagnostics::Diagnostic>>
  evaluate(const RuleContext& context) const override {
    using BucketKey = std::pair<std::string, std::string>; // (parent_dir, lower_name)
    std::map<BucketKey, std::map<std::string, discovery::ScannedEntry>> buckets;

    for (const discovery::ScannedEntry& entry : context.entries) {
      if (entry.name.empty()) {
        continue;
      }
      BucketKey key{entry.parent_dir, to_lower_ascii(entry.name)};
      buckets[std::move(key)].try_emplace(entry.name, entry);
    }

    std::vector<diagnostics::Diagnostic> out;
    for (const auto& [bucket_key, variants] : buckets) {
      if (variants.size() < 2U) {
        continue;
      }

      const std::string display_dir = bucket_key.first.empty() ? "." : bucket_key.first;
      std::vector<std::string> names;
      std::vector<std::string> rel_paths;
      names.reserve(variants.size());
      rel_paths.reserve(variants.size());
      for (const auto& [raw_name, entry] : variants) {
        names.push_back(raw_name);
        rel_paths.push_back(entry.relative_path);
      }
      std::ranges::sort(names);
      std::ranges::sort(rel_paths);

      std::string joined_names;
      std::string joined_paths;
      for (std::size_t i = 0; i < names.size(); ++i) {
        if (i > 0U) {
          joined_names += ", ";
          joined_paths += ", ";
        }
        joined_names += names[i];
        joined_paths += rel_paths[i];
      }

      diagnostics::StaticDiagnosticSpec spec;
      spec.rule_id = std::string(id());
      spec.severity = diagnostics::Severity::Error;
      spec.category = category();
      spec.confidence = diagnostics::StaticConfidence::Probable;
      spec.summary = "Directory '";
      spec.summary += display_dir;
      spec.summary += "' contains entries differing only by ASCII case: ";
      spec.summary += joined_names;
      spec.affected_platforms = {"windows", "macos"};

      diagnostics::SourceLocation loc;
      loc.file = rel_paths.front();
      loc.line = 0U;
      loc.column = 0U;
      spec.source_location = std::move(loc);

      diagnostics::EvidenceItem collision_ev;
      collision_ev.kind = "case_collision_group";
      collision_ev.summary = "Colliding sibling entries in directory '" + display_dir + "'";
      collision_ev.detail = joined_paths;
      spec.evidence.push_back(std::move(collision_ev));

      diagnostics::EvidenceItem probe_ev;
      probe_ev.kind = "host_probe_context";
      probe_ev.summary = "Current target directory case_sensitivity probe";
      probe_ev.detail =
          std::string(platform::to_string_view(context.target_probe.case_sensitivity));
      spec.evidence.push_back(std::move(probe_ev));

      spec.remediation =
          "Rename or consolidate colliding entries so every entry in the directory has a unique "
          "case-insensitive name (use a two-step 'git mv' via a temporary name on case-insensitive "
          "hosts).";
      std::string repro_step = "Check out or list directory '";
      repro_step += display_dir;
      repro_step += "' on a case-insensitive NTFS (Windows) or APFS (macOS) filesystem.";
      spec.reproduction_steps.push_back(std::move(repro_step));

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

std::unique_ptr<Rule> make_fs_case_collision_rule() {
  return std::make_unique<FsCaseCollisionRule>();
}

} // namespace dc::rules::detail
