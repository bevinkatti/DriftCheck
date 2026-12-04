#ifndef DRIFTCHECK_CORE_VERSION_HPP
#define DRIFTCHECK_CORE_VERSION_HPP

#include "driftcheck/core/result.hpp"
#include "driftcheck/platform/host_info.hpp"

#include <cstdint>
#include <string>

namespace dc {

struct VersionReport {
  std::string name;
  std::string version;
  std::uint32_t native_abi_version{};
  platform::HostInfo host;
};

[[nodiscard]] std::string_view tool_version() noexcept;
[[nodiscard]] Result<VersionReport> collect_version_report();
[[nodiscard]] std::string format_version_text(const VersionReport& report);
[[nodiscard]] std::string format_version_json(const VersionReport& report);

} // namespace dc

#endif // DRIFTCHECK_CORE_VERSION_HPP
