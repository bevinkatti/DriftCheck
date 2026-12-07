#ifndef DRIFTCHECK_RULES_RULE_HPP
#define DRIFTCHECK_RULES_RULE_HPP

#include "driftcheck/core/result.hpp"
#include "driftcheck/diagnostics/diagnostic.hpp"
#include "driftcheck/discovery/discovery.hpp"
#include "driftcheck/platform/fs_probe.hpp"
#include "driftcheck/platform/host_info.hpp"

#include <cstddef>
#include <filesystem>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace dc::rules {

/**
 * Passive evaluation context provided to every Phase 2+ portability rule.
 * Supports both real repository roots and pure in-memory virtual files/entries
 * for platform-independent unit testing.
 */
struct RuleContext {
  std::filesystem::path root_path;
  platform::HostInfo host;
  platform::DirectoryProbeResult target_probe;
  discovery::DiscoverySummary discovery;
  std::vector<discovery::ScannedEntry> entries;
  std::unordered_map<std::string, std::string> virtual_files;
  std::size_t max_file_bytes{1048576};

  /**
   * Reads up to `limit_bytes` (capped by `max_file_bytes`) from `virtual_files`
   * if present, or safely from `root_path / relative_path` without following
   * symlinks or allowing traversal outside `root_path`.
   */
  [[nodiscard]] Result<std::string> read_file_bounded(std::string_view relative_path,
                                                      std::size_t limit_bytes) const;
};

/**
 * Abstract interface for passive cross-platform portability diagnostic rules.
 */
class Rule {
public:
  Rule() = default;
  Rule(const Rule&) = delete;
  Rule& operator=(const Rule&) = delete;
  Rule(Rule&&) = delete;
  Rule& operator=(Rule&&) = delete;
  virtual ~Rule() = default;

  [[nodiscard]] virtual std::string_view id() const noexcept = 0;
  [[nodiscard]] virtual std::string_view name() const noexcept = 0;
  [[nodiscard]] virtual diagnostics::Category category() const noexcept = 0;

  [[nodiscard]] virtual Result<std::vector<diagnostics::Diagnostic>>
  evaluate(const RuleContext& context) const = 0;
};

} // namespace dc::rules

#endif // DRIFTCHECK_RULES_RULE_HPP
