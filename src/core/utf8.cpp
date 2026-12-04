#include "driftcheck/core/utf8.hpp"

#include <limits>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#endif

namespace dc::utf8 {

namespace {

constexpr bool is_continuation_byte(unsigned char byte) noexcept {
  return (byte & 0xC0U) == 0x80U;
}

constexpr bool is_valid_3byte_second(unsigned char b0, unsigned char b1) noexcept {
  if (b0 == 0xE0U) {
    return b1 >= 0xA0U && b1 <= 0xBFU;
  }
  if (b0 == 0xEDU) {
    return b1 >= 0x80U && b1 <= 0x9FU;
  }
  return is_continuation_byte(b1);
}

constexpr bool is_valid_4byte_second(unsigned char b0, unsigned char b1) noexcept {
  if (b0 == 0xF0U) {
    return b1 >= 0x90U && b1 <= 0xBFU;
  }
  if (b0 == 0xF4U) {
    return b1 >= 0x80U && b1 <= 0x8FU;
  }
  return is_continuation_byte(b1);
}

[[nodiscard]] Result<std::size_t> validate_multibyte(std::string_view input, std::size_t pos) {
  const auto b0 = static_cast<unsigned char>(input[pos]);
  const std::size_t n = input.size();

  if (b0 >= 0xC2U && b0 <= 0xDFU) {
    if (pos + 1U >= n || !is_continuation_byte(static_cast<unsigned char>(input[pos + 1U]))) {
      return Error::make(ErrorCode::InvalidUtf8,
                         "Invalid 2-byte UTF-8 sequence at offset " + std::to_string(pos));
    }
    return std::size_t{2};
  }

  if (b0 >= 0xE0U && b0 <= 0xEFU) {
    if (pos + 2U >= n) {
      return Error::make(ErrorCode::InvalidUtf8,
                         "Truncated 3-byte UTF-8 sequence at offset " + std::to_string(pos));
    }
    const auto b1 = static_cast<unsigned char>(input[pos + 1U]);
    const auto b2 = static_cast<unsigned char>(input[pos + 2U]);
    if (!is_valid_3byte_second(b0, b1) || !is_continuation_byte(b2)) {
      return Error::make(ErrorCode::InvalidUtf8,
                         "Invalid 3-byte UTF-8 sequence at offset " + std::to_string(pos));
    }
    return std::size_t{3};
  }

  if (b0 >= 0xF0U && b0 <= 0xF4U) {
    if (pos + 3U >= n) {
      return Error::make(ErrorCode::InvalidUtf8,
                         "Truncated 4-byte UTF-8 sequence at offset " + std::to_string(pos));
    }
    const auto b1 = static_cast<unsigned char>(input[pos + 1U]);
    const auto b2 = static_cast<unsigned char>(input[pos + 2U]);
    const auto b3 = static_cast<unsigned char>(input[pos + 3U]);
    if (!is_valid_4byte_second(b0, b1) || !is_continuation_byte(b2) || !is_continuation_byte(b3)) {
      return Error::make(ErrorCode::InvalidUtf8,
                         "Invalid 4-byte UTF-8 sequence at offset " + std::to_string(pos));
    }
    return std::size_t{4};
  }

  return Error::make(ErrorCode::InvalidUtf8,
                     "Invalid UTF-8 leading byte at offset " + std::to_string(pos));
}

#ifdef _WIN32

constexpr bool is_ascii_alpha(wchar_t ch) noexcept {
  return (ch >= L'A' && ch <= L'Z') || (ch >= L'a' && ch <= L'z');
}

constexpr bool is_drive_absolute(std::wstring_view path) noexcept {
  return path.size() >= 3U && is_ascii_alpha(path[0]) && path[1] == L':' && path[2] == L'\\';
}

constexpr bool is_unc_path(std::wstring_view path) noexcept {
  return path.size() >= 2U && path[0] == L'\\' && path[1] == L'\\';
}

[[nodiscard]] Result<std::wstring> get_current_directory_wide() {
  const DWORD required = GetCurrentDirectoryW(0, nullptr);
  if (required == 0U) {
    return Error::make(ErrorCode::IoError, "GetCurrentDirectoryW failed", {},
                       static_cast<std::uint32_t>(GetLastError()));
  }

  std::wstring buf(static_cast<std::size_t>(required), L'\0');
  const DWORD written = GetCurrentDirectoryW(required, buf.data());
  if (written == 0U || written >= required) {
    return Error::make(ErrorCode::IoError, "GetCurrentDirectoryW failed", {},
                       static_cast<std::uint32_t>(GetLastError()));
  }
  buf.resize(static_cast<std::size_t>(written));
  return buf;
}

[[nodiscard]] std::wstring strip_extended_prefix(std::wstring cwd) {
  if (cwd.starts_with(L"\\\\?\\UNC\\")) {
    return L"\\\\" + cwd.substr(8U);
  }
  if (cwd.starts_with(L"\\\\?\\")) {
    return cwd.substr(4U);
  }
  return cwd;
}

[[nodiscard]] Result<std::wstring> resolve_drive_relative(std::wstring_view path) {
  const std::wstring null_terminated(path);
  const DWORD req = GetFullPathNameW(null_terminated.c_str(), 0, nullptr, nullptr);
  if (req == 0U) {
    return Error::make(ErrorCode::PathError, "GetFullPathNameW failed for drive-relative path", {},
                       static_cast<std::uint32_t>(GetLastError()));
  }
  std::wstring resolved(static_cast<std::size_t>(req), L'\0');
  const DWORD got = GetFullPathNameW(null_terminated.c_str(), req, resolved.data(), nullptr);
  if (got == 0U || got >= req) {
    return Error::make(ErrorCode::PathError, "GetFullPathNameW failed for drive-relative path", {},
                       static_cast<std::uint32_t>(GetLastError()));
  }
  resolved.resize(static_cast<std::size_t>(got));
  return resolved;
}

[[nodiscard]] Result<std::wstring> resolve_to_absolute(std::wstring_view normalized) {
  if (normalized.size() >= 2U && is_ascii_alpha(normalized[0]) && normalized[1] == L':') {
    return resolve_drive_relative(normalized);
  }

  auto cwd_res = get_current_directory_wide();
  if (!cwd_res) {
    return Result<std::wstring>::err(std::move(cwd_res).error());
  }
  std::wstring cwd = strip_extended_prefix(std::move(cwd_res).value());

  if (normalized[0] != L'\\') {
    if (!cwd.empty() && cwd.back() != L'\\') {
      cwd.push_back(L'\\');
    }
    return cwd + std::wstring(normalized);
  }

  if (cwd.size() >= 2U && is_ascii_alpha(cwd[0]) && cwd[1] == L':') {
    return cwd.substr(0, 2) + std::wstring(normalized);
  }

  if (cwd.starts_with(L"\\\\")) {
    const std::size_t server_end = cwd.find(L'\\', 2U);
    const std::size_t share_end =
        (server_end == std::wstring::npos) ? std::wstring::npos : cwd.find(L'\\', server_end + 1U);
    const std::wstring unc_root =
        (share_end == std::wstring::npos) ? cwd : cwd.substr(0, share_end);
    return unc_root + std::wstring(normalized);
  }

  return Error::make(ErrorCode::PathError, "Unable to determine root for rooted Win32 path");
}

[[nodiscard]] std::vector<std::wstring_view> normalize_segments(std::wstring_view tail) {
  std::vector<std::wstring_view> segments;
  std::size_t start = 0;
  while (start <= tail.size()) {
    const std::size_t slash = tail.find(L'\\', start);
    const std::size_t end = (slash == std::wstring_view::npos) ? tail.size() : slash;
    const std::wstring_view part = tail.substr(start, end - start);
    if (!part.empty() && part != L".") {
      if (part == L"..") {
        if (!segments.empty()) {
          segments.pop_back();
        }
      } else {
        segments.push_back(part);
      }
    }
    if (slash == std::wstring_view::npos) {
      break;
    }
    start = slash + 1U;
  }
  return segments;
}

[[nodiscard]] Result<std::wstring> format_unc_extended(std::wstring_view unc_path) {
  const std::wstring_view after_slashes = unc_path.substr(2U);
  const std::size_t server_sep = after_slashes.find(L'\\');
  if (server_sep == std::wstring_view::npos || server_sep == 0U) {
    return Error::make(ErrorCode::PathError, "Invalid UNC path missing server or share name");
  }

  const std::wstring_view server = after_slashes.substr(0, server_sep);
  const std::wstring_view after_server = after_slashes.substr(server_sep + 1U);
  const std::size_t share_sep = after_server.find(L'\\');
  const std::wstring_view share =
      (share_sep == std::wstring_view::npos) ? after_server : after_server.substr(0, share_sep);
  if (share.empty()) {
    return Error::make(ErrorCode::PathError, "Invalid UNC path missing share name");
  }

  std::wstring result = L"\\\\?\\UNC\\";
  result.append(server);
  result.push_back(L'\\');
  result.append(share);

  if (share_sep != std::wstring_view::npos) {
    const auto segments = normalize_segments(after_server.substr(share_sep + 1U));
    for (const auto seg : segments) {
      result.push_back(L'\\');
      result.append(seg);
    }
  }
  return result;
}

[[nodiscard]] std::wstring format_drive_extended(std::wstring_view drive_path) {
  std::wstring result = L"\\\\?\\";
  result.push_back(drive_path[0]);
  result.append(L":\\");
  const auto segments = normalize_segments(drive_path.substr(3U));
  for (std::size_t idx = 0; idx < segments.size(); ++idx) {
    if (idx > 0U) {
      result.push_back(L'\\');
    }
    result.append(segments[idx]);
  }
  return result;
}

#endif // _WIN32

} // namespace

Result<void> validate(std::string_view input) {
  std::size_t i = 0;
  const std::size_t n = input.size();

  while (i < n) {
    const auto b0 = static_cast<unsigned char>(input[i]);
    if (b0 <= 0x7FU) {
      ++i;
      continue;
    }

    auto advance = validate_multibyte(input, i);
    if (!advance) {
      return Result<void>::err(std::move(advance).error());
    }
    i += advance.value();
  }

  return Result<void>::ok();
}

Result<std::filesystem::path> path_from_utf8(std::string_view utf8_path) {
  if (utf8_path.find('\0') != std::string_view::npos) {
    return Error::make(ErrorCode::PathError, "Path contains embedded NUL byte");
  }

#ifdef _WIN32
  return utf8_to_wide(utf8_path).map(
      [](std::wstring wide) { return std::filesystem::path(std::move(wide)); });
#else
  auto valid = validate(utf8_path);
  if (!valid) {
    return Result<std::filesystem::path>::err(std::move(valid).error());
  }
  return std::filesystem::path(utf8_path);
#endif
}

Result<std::string> path_to_utf8(const std::filesystem::path& path) {
#ifdef _WIN32
  return wide_to_utf8(path.native());
#else
  const std::string& native = path.native();
  auto valid = validate(native);
  if (!valid) {
    return Result<std::string>::err(std::move(valid).error());
  }
  return native;
#endif
}

std::filesystem::path to_filesystem_access_path(const std::filesystem::path& path) {
#ifdef _WIN32
  auto ext_res = to_extended_length_win32_path(path.native());
  if (ext_res) {
    return {std::move(ext_res).value()};
  }
#endif
  return path;
}

Result<std::string> canonical_display_utf8(const std::filesystem::path& path) {
  const std::filesystem::path access_path = to_filesystem_access_path(path);
  std::error_code ec;
  std::filesystem::path canonical = std::filesystem::weakly_canonical(access_path, ec);
  if (ec || canonical.empty()) {
    canonical = access_path;
  }

  auto utf8_res = path_to_utf8(canonical);
  if (!utf8_res) {
    return utf8_res;
  }

  std::string display = std::move(utf8_res).value();
#ifdef _WIN32
  if (display.starts_with(R"(\\?\UNC\)")) {
    return "\\\\" + display.substr(8U);
  }
  if (display.starts_with(R"(\\?\)")) {
    return display.substr(4U);
  }
#endif
  return display;
}

#ifdef _WIN32

Result<std::wstring> utf8_to_wide(std::string_view utf8) {
  auto valid = validate(utf8);
  if (!valid) {
    return Result<std::wstring>::err(std::move(valid).error());
  }
  if (utf8.empty()) {
    return std::wstring{};
  }
  if (utf8.size() > static_cast<std::size_t>((std::numeric_limits<int>::max)())) {
    return Error::make(ErrorCode::InvalidArgument, "UTF-8 string exceeds Win32 int length limit");
  }

  // NOLINTNEXTLINE(bugprone-suspicious-stringview-data-usage)
  const int needed = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(),
                                         static_cast<int>(utf8.size()), nullptr, 0);
  if (needed <= 0) {
    return Error::make(ErrorCode::InvalidUtf8, "MultiByteToWideChar failed to decode UTF-8", {},
                       static_cast<std::uint32_t>(GetLastError()));
  }

  std::wstring out(static_cast<std::size_t>(needed), L'\0');
  // NOLINTNEXTLINE(bugprone-suspicious-stringview-data-usage)
  const int converted = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(),
                                            static_cast<int>(utf8.size()), out.data(), needed);
  if (converted != needed) {
    return Error::make(ErrorCode::InvalidUtf8, "MultiByteToWideChar produced unexpected length", {},
                       static_cast<std::uint32_t>(GetLastError()));
  }
  return out;
}

Result<std::string> wide_to_utf8(std::wstring_view wide) {
  if (wide.empty()) {
    return std::string{};
  }
  if (wide.size() > static_cast<std::size_t>((std::numeric_limits<int>::max)())) {
    return Error::make(ErrorCode::InvalidArgument, "UTF-16 string exceeds Win32 int length limit");
  }

  // NOLINTNEXTLINE(bugprone-suspicious-stringview-data-usage)
  const int needed =
      WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide.data(), static_cast<int>(wide.size()),
                          nullptr, 0, nullptr, nullptr);
  if (needed <= 0) {
    return Error::make(ErrorCode::InvalidUtf8, "WideCharToMultiByte failed to encode UTF-16", {},
                       static_cast<std::uint32_t>(GetLastError()));
  }

  std::string out(static_cast<std::size_t>(needed), '\0');
  // NOLINTNEXTLINE(bugprone-suspicious-stringview-data-usage)
  const int converted =
      WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide.data(), static_cast<int>(wide.size()),
                          out.data(), needed, nullptr, nullptr);
  if (converted != needed) {
    return Error::make(ErrorCode::InvalidUtf8, "WideCharToMultiByte produced unexpected length", {},
                       static_cast<std::uint32_t>(GetLastError()));
  }
  return out;
}

Result<std::wstring> to_extended_length_win32_path(std::wstring_view wide_path) {
  if (wide_path.empty()) {
    return Error::make(ErrorCode::PathError, "Cannot convert empty path to extended Win32 path");
  }
  if (wide_path.find(L'\0') != std::wstring_view::npos) {
    return Error::make(ErrorCode::PathError, "Path contains embedded NUL character");
  }
  if (wide_path.starts_with(L"\\\\?\\") || wide_path.starts_with(L"\\\\.\\")) {
    return std::wstring(wide_path);
  }

  std::wstring normalized(wide_path);
  for (wchar_t& ch : normalized) {
    if (ch == L'/') {
      ch = L'\\';
    }
  }

  if (!is_unc_path(normalized) && !is_drive_absolute(normalized)) {
    auto abs_res = resolve_to_absolute(normalized);
    if (!abs_res) {
      return Result<std::wstring>::err(std::move(abs_res).error());
    }
    normalized = std::move(abs_res).value();
    if (normalized.starts_with(L"\\\\?\\") || normalized.starts_with(L"\\\\.\\")) {
      return normalized;
    }
  }

  if (is_unc_path(normalized)) {
    return format_unc_extended(normalized);
  }
  if (is_drive_absolute(normalized)) {
    return format_drive_extended(normalized);
  }

  return Error::make(ErrorCode::PathError, "Unable to normalize path into extended Win32 form");
}

#endif // _WIN32

} // namespace dc::utf8
