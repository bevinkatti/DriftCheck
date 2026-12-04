#include "driftcheck/platform/fs_probe.hpp"

#include "dc_native.h"
#include "driftcheck/core/utf8.hpp"

#include <utility>

namespace dc::platform {

namespace {

[[nodiscard]] ErrorCode map_fs_probe_status(dc_status_t status) noexcept {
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

[[nodiscard]] CaseSensitivity map_case_sensitivity(std::uint32_t value) noexcept {
  switch (value) {
  case DC_CASE_SENSITIVE:
    return CaseSensitivity::Sensitive;
  case DC_CASE_INSENSITIVE:
    return CaseSensitivity::Insensitive;
  case DC_CASE_UNKNOWN:
  default:
    return CaseSensitivity::Unknown;
  }
}

[[nodiscard]] SymlinkCapability map_symlink_capability(std::uint32_t value) noexcept {
  switch (value) {
  case DC_SYMLINK_SUPPORTED:
    return SymlinkCapability::Supported;
  case DC_SYMLINK_UNSUPPORTED:
    return SymlinkCapability::Unsupported;
  case DC_SYMLINK_UNKNOWN:
  default:
    return SymlinkCapability::Unknown;
  }
}

} // namespace

std::string_view to_string_view(CaseSensitivity value) noexcept {
  switch (value) {
  case CaseSensitivity::Sensitive:
    return "case_sensitive";
  case CaseSensitivity::Insensitive:
    return "case_insensitive";
  case CaseSensitivity::Unknown:
    return "unknown";
  }
  return "unknown";
}

std::string_view to_string_view(SymlinkCapability value) noexcept {
  switch (value) {
  case SymlinkCapability::Supported:
    return "supported";
  case SymlinkCapability::Unsupported:
    return "unsupported";
  case SymlinkCapability::Unknown:
    return "unknown";
  }
  return "unknown";
}

Result<DirectoryProbeResult> probe_directory(const std::filesystem::path& dir_path) {
  if (dir_path.empty()) {
    return Error::make(ErrorCode::InvalidArgument, "Target directory path cannot be empty");
  }

  const std::uint32_t runtime_abi = dc_native_abi_version();
  if (runtime_abi != DC_NATIVE_ABI_VERSION) {
    return Error::make(ErrorCode::NativeAbiMismatch,
                       "Native library ABI version does not match header", "dc_native_abi_version",
                       runtime_abi);
  }

  auto display_res = dc::utf8::canonical_display_utf8(dir_path);
  if (!display_res) {
    return Result<DirectoryProbeResult>::err(std::move(display_res).error());
  }
  const std::string& utf8_path = display_res.value();

  dc_case_probe_result_t raw_case{};
  raw_case.struct_size = static_cast<std::uint32_t>(sizeof(raw_case));
  const dc_status_t case_status = dc_probe_dir_case_sensitivity(utf8_path.c_str(), &raw_case);
  if (case_status != DC_STATUS_OK) {
    return Error::make(map_fs_probe_status(case_status), dc_status_string(case_status), utf8_path,
                       raw_case.underlying_os_error != 0U
                           ? raw_case.underlying_os_error
                           : static_cast<std::uint32_t>(case_status));
  }

  dc_symlink_probe_result_t raw_symlink{};
  raw_symlink.struct_size = static_cast<std::uint32_t>(sizeof(raw_symlink));
  const dc_status_t symlink_status = dc_probe_symlink_capability(utf8_path.c_str(), &raw_symlink);
  if (symlink_status != DC_STATUS_OK) {
    return Error::make(
        map_fs_probe_status(symlink_status), dc_status_string(symlink_status), utf8_path,
        raw_symlink.underlying_os_error != 0U ? raw_symlink.underlying_os_error
                                              : static_cast<std::uint32_t>(symlink_status));
  }

  DirectoryProbeResult result;
  result.target_path = utf8_path;
  result.case_sensitivity = map_case_sensitivity(raw_case.sensitivity);
  result.symlink_capability = map_symlink_capability(raw_symlink.capability);
  result.case_probe_os_error = raw_case.underlying_os_error;
  result.symlink_probe_os_error = raw_symlink.underlying_os_error;
  return result;
}

} // namespace dc::platform
