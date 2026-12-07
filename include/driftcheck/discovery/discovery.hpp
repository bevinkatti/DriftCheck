#ifndef DRIFTCHECK_DISCOVERY_DISCOVERY_HPP
#define DRIFTCHECK_DISCOVERY_DISCOVERY_HPP

#include "driftcheck/core/result.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace dc::discovery {

struct DiscoveryOptions {
  std::size_t max_entries{200000};
  std::size_t max_depth{64};
  std::size_t max_manifest_bytes{1048576};
  bool use_default_exclusions{true};
  std::vector<std::string> excluded_dirs;
};

enum class EntryKind : std::uint8_t { File, Directory, Symlink };

struct ScannedEntry {
  std::string relative_path;
  std::string parent_dir;
  std::string name;
  EntryKind kind{EntryKind::File};
  std::string symlink_target;

  [[nodiscard]] friend bool operator==(const ScannedEntry& lhs,
                                       const ScannedEntry& rhs) noexcept = default;
};

struct DiscoverySummary {
  std::string target_path;
  std::string repo_root;
  bool git_repo_detected{false};
  std::vector<std::string> languages;
  std::vector<std::string> build_systems;
  std::vector<std::string> manifests;
  std::vector<std::string> test_frameworks;
  std::vector<std::string> ci_configs;
  std::vector<std::string> warnings;
  std::uint64_t files_scanned{0};
  std::uint64_t directories_scanned{0};
  std::uint64_t excluded_directories{0};
  std::uint64_t symlinks_skipped{0};
  std::uint64_t unreadable_entries{0};
};

struct DiscoveryData {
  DiscoverySummary summary;
  std::filesystem::path resolved_root;
  std::vector<ScannedEntry> entries;
};

/**
 * Passively inspects `target_path` without executing any repository scripts,
 * build targets, or binaries. Guards against symlink loops and path traversal
 * outside `target_path`.
 */
[[nodiscard]] Result<DiscoverySummary> discover_repository(const std::filesystem::path& target_path,
                                                           const DiscoveryOptions& options = {});

/**
 * Performs passive repository discovery and also returns the canonicalized
 * resolved root and deterministically ordered scanned relative entries.
 */
[[nodiscard]] Result<DiscoveryData>
discover_repository_detailed(const std::filesystem::path& target_path,
                             const DiscoveryOptions& options = {});

} // namespace dc::discovery

#endif // DRIFTCHECK_DISCOVERY_DISCOVERY_HPP
