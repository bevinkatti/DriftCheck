#ifndef DRIFTCHECK_PLATFORM_FS_PROBE_HPP
#define DRIFTCHECK_PLATFORM_FS_PROBE_HPP

#include "driftcheck/core/result.hpp"

#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>

namespace dc::platform {

enum class CaseSensitivity : std::uint8_t { Unknown, Sensitive, Insensitive };

enum class SymlinkCapability : std::uint8_t { Unknown, Supported, Unsupported };

struct DirectoryProbeResult {
  std::string target_path;
  CaseSensitivity case_sensitivity{CaseSensitivity::Unknown};
  SymlinkCapability symlink_capability{SymlinkCapability::Unknown};
  std::uint32_t case_probe_os_error{0};
  std::uint32_t symlink_probe_os_error{0};
};

[[nodiscard]] std::string_view to_string_view(CaseSensitivity value) noexcept;
[[nodiscard]] std::string_view to_string_view(SymlinkCapability value) noexcept;

/**
 * Probes per-directory case sensitivity and symlink creation capability
 * through the versioned C17 native ABI (`dc_native.h`).
 */
[[nodiscard]] Result<DirectoryProbeResult> probe_directory(const std::filesystem::path& dir_path);

} // namespace dc::platform

#endif // DRIFTCHECK_PLATFORM_FS_PROBE_HPP
