#ifndef DRIFTCHECK_CORE_UTF8_HPP
#define DRIFTCHECK_CORE_UTF8_HPP

#include "driftcheck/core/result.hpp"

#include <filesystem>
#include <string>
#include <string_view>

namespace dc::utf8 {

/**
 * Validates that `input` contains strictly well-formed UTF-8 byte sequences
 * (rejecting overlong encodings, UTF-16 surrogate code points, truncated
 * sequences, and code points above U+10FFFF).
 */
[[nodiscard]] Result<void> validate(std::string_view input);

/**
 * Converts a UTF-8 string into a std::filesystem::path with strict UTF-8
 * validation (and UTF-8 -> UTF-16 wide conversion on Windows).
 * Rejects embedded NUL bytes.
 */
[[nodiscard]] Result<std::filesystem::path> path_from_utf8(std::string_view utf8_path);

/**
 * Converts a std::filesystem::path into a strictly validated UTF-8 std::string.
 * On Windows, converts directly from the native UTF-16 representation without
 * relying on the legacy ANSI code page.
 */
[[nodiscard]] Result<std::string> path_to_utf8(const std::filesystem::path& path);

/**
 * Returns an OS-appropriate filesystem access path (on Windows, converts to
 * `\\?\` extended-length form when possible; on POSIX returns `path`).
 */
[[nodiscard]] std::filesystem::path to_filesystem_access_path(const std::filesystem::path& path);

/**
 * Resolves `path` to a weakly-canonical UTF-8 display string (stripping any
 * internal Windows `\\?\` or `\\?\UNC\` prefix for clean reporting).
 */
[[nodiscard]] Result<std::string> canonical_display_utf8(const std::filesystem::path& path);

#ifdef _WIN32

/**
 * Converts strict UTF-8 text to Windows UTF-16 (std::wstring) using
 * MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, ...).
 */
[[nodiscard]] Result<std::wstring> utf8_to_wide(std::string_view utf8);

/**
 * Converts Windows UTF-16 (std::wstring_view) to strict UTF-8 using
 * WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, ...).
 * Rejects unpaired UTF-16 surrogates.
 */
[[nodiscard]] Result<std::string> wide_to_utf8(std::wstring_view wide);

/**
 * Normalizes a Windows path and converts it to extended-length form
 * (`\\?\C:\...` or `\\?\UNC\server\share\...`) so Win32 wide APIs bypass the
 * 260-character MAX_PATH limit independently of registry settings.
 */
[[nodiscard]] Result<std::wstring> to_extended_length_win32_path(std::wstring_view wide_path);

#endif // _WIN32

} // namespace dc::utf8

#endif // DRIFTCHECK_CORE_UTF8_HPP
