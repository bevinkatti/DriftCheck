#ifndef DRIFTCHECK_PLATFORM_HOST_INFO_HPP
#define DRIFTCHECK_PLATFORM_HOST_INFO_HPP

#include "driftcheck/core/result.hpp"

#include <cstdint>
#include <string>
#include <string_view>

namespace dc::platform {

enum class OsFamily : std::uint8_t { Unknown, Windows, Linux, MacOS };

enum class CpuArch : std::uint8_t { Unknown, X86_64, Arm64, X86, Arm };

enum class Endianness : std::uint8_t { Unknown, Little, Big };

struct HostInfo {
  std::uint32_t native_abi_version{};
  OsFamily os_family{OsFamily::Unknown};
  std::string os_version;
  CpuArch cpu_arch{CpuArch::Unknown};
  Endianness endianness{Endianness::Unknown};
  std::uint32_t pointer_width_bits{};
  std::uint32_t logical_cpu_count{};
  char path_separator{'/'};
};

[[nodiscard]] std::string_view to_string_view(OsFamily family) noexcept;
[[nodiscard]] std::string_view to_string_view(CpuArch arch) noexcept;
[[nodiscard]] std::string_view to_string_view(Endianness endianness) noexcept;

/**
 * Queries host information through the versioned C17 native ABI (`dc_native.h`).
 */
[[nodiscard]] Result<HostInfo> probe_host_info();

} // namespace dc::platform

#endif // DRIFTCHECK_PLATFORM_HOST_INFO_HPP
