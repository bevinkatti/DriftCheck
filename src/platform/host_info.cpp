#include "driftcheck/platform/host_info.hpp"

#include "dc_native.h"
#include "driftcheck/core/utf8.hpp"

#include <array>
#include <cstddef>
#include <string>

namespace dc::platform {

namespace {

[[nodiscard]] ErrorCode map_native_status(dc_status_t status) noexcept {
  switch (status) {
  case DC_STATUS_INVALID_ARG:
    return ErrorCode::InvalidArgument;
  case DC_STATUS_INVALID_STRUCT_SIZE:
  case DC_STATUS_ABI_MISMATCH:
    return ErrorCode::NativeAbiMismatch;
  case DC_STATUS_PERMISSION_DENIED:
    return ErrorCode::PermissionDenied;
  case DC_STATUS_UNSUPPORTED:
    return ErrorCode::Unsupported;
  case DC_STATUS_INVALID_UTF8:
    return ErrorCode::InvalidUtf8;
  case DC_STATUS_IO_ERROR:
    return ErrorCode::IoError;
  case DC_STATUS_OK:
  case DC_STATUS_BUFFER_TOO_SMALL:
  default:
    return ErrorCode::InternalError;
  }
}

[[nodiscard]] OsFamily map_os_family(std::uint32_t value) noexcept {
  switch (value) {
  case DC_OS_WINDOWS:
    return OsFamily::Windows;
  case DC_OS_LINUX:
    return OsFamily::Linux;
  case DC_OS_MACOS:
    return OsFamily::MacOS;
  default:
    return OsFamily::Unknown;
  }
}

[[nodiscard]] CpuArch map_cpu_arch(std::uint32_t value) noexcept {
  switch (value) {
  case DC_ARCH_X86_64:
    return CpuArch::X86_64;
  case DC_ARCH_ARM64:
    return CpuArch::Arm64;
  case DC_ARCH_X86:
    return CpuArch::X86;
  case DC_ARCH_ARM:
    return CpuArch::Arm;
  default:
    return CpuArch::Unknown;
  }
}

[[nodiscard]] Endianness map_endianness(std::uint32_t value) noexcept {
  switch (value) {
  case DC_ENDIAN_LITTLE:
    return Endianness::Little;
  case DC_ENDIAN_BIG:
    return Endianness::Big;
  default:
    return Endianness::Unknown;
  }
}

[[nodiscard]] Result<std::string> probe_os_version_string() {
  std::array<char, 128> stack_buf{};
  std::size_t required = 0;
  dc_status_t status = dc_probe_host_os_version(stack_buf.data(), stack_buf.size(), &required);
  if (status == DC_STATUS_OK) {
    std::string out(stack_buf.data());
    auto utf8_ok = dc::utf8::validate(out);
    if (!utf8_ok) {
      return Result<std::string>::err(std::move(utf8_ok).error());
    }
    return out;
  }

  if (status == DC_STATUS_BUFFER_TOO_SMALL && required > 1U) {
    std::string dynamic_buf(required, '\0');
    status = dc_probe_host_os_version(dynamic_buf.data(), dynamic_buf.size(), &required);
    if (status == DC_STATUS_OK) {
      if (!dynamic_buf.empty() && dynamic_buf.back() == '\0') {
        dynamic_buf.pop_back();
      }
      auto utf8_ok = dc::utf8::validate(dynamic_buf);
      if (!utf8_ok) {
        return Result<std::string>::err(std::move(utf8_ok).error());
      }
      return dynamic_buf;
    }
  }

  return Error::make(map_native_status(status), dc_status_string(status),
                     "dc_probe_host_os_version", static_cast<std::uint32_t>(status));
}

} // namespace

std::string_view to_string_view(OsFamily family) noexcept {
  switch (family) {
  case OsFamily::Windows:
    return "windows";
  case OsFamily::Linux:
    return "linux";
  case OsFamily::MacOS:
    return "macos";
  case OsFamily::Unknown:
    return "unknown";
  }
  return "unknown";
}

std::string_view to_string_view(CpuArch arch) noexcept {
  switch (arch) {
  case CpuArch::X86_64:
    return "x86_64";
  case CpuArch::Arm64:
    return "arm64";
  case CpuArch::X86:
    return "x86";
  case CpuArch::Arm:
    return "arm";
  case CpuArch::Unknown:
    return "unknown";
  }
  return "unknown";
}

std::string_view to_string_view(Endianness endianness) noexcept {
  switch (endianness) {
  case Endianness::Little:
    return "little";
  case Endianness::Big:
    return "big";
  case Endianness::Unknown:
    return "unknown";
  }
  return "unknown";
}

Result<HostInfo> probe_host_info() {
  const std::uint32_t runtime_abi = dc_native_abi_version();
  if (runtime_abi != DC_NATIVE_ABI_VERSION) {
    return Error::make(ErrorCode::NativeAbiMismatch,
                       "Native library ABI version does not match header", "dc_native_abi_version",
                       runtime_abi);
  }

  dc_host_info_t raw{};
  raw.struct_size = static_cast<std::uint32_t>(sizeof(raw));

  const dc_status_t status = dc_probe_host_info(&raw);
  if (status != DC_STATUS_OK) {
    return Error::make(map_native_status(status), dc_status_string(status), "dc_probe_host_info",
                       static_cast<std::uint32_t>(status));
  }

  auto os_version_res = probe_os_version_string();
  if (!os_version_res) {
    return Result<HostInfo>::err(std::move(os_version_res).error());
  }

  HostInfo info;
  info.native_abi_version = raw.abi_version;
  info.os_family = map_os_family(raw.os_family);
  info.os_version = std::move(os_version_res).value();
  info.cpu_arch = map_cpu_arch(raw.cpu_arch);
  info.endianness = map_endianness(raw.endianness);
  info.pointer_width_bits = raw.pointer_width_bits;
  info.logical_cpu_count = raw.logical_cpu_count;
  info.path_separator = (raw.path_separator == '\\') ? '\\' : '/';
  return info;
}

} // namespace dc::platform
