#include "dc_native.h"
#include "driftcheck/core/utf8.hpp"
#include "driftcheck/platform/fs_probe.hpp"

#include <chrono>
#include <filesystem>
#include <fstream>
#include <gtest/gtest.h>
#include <string>
#include <system_error>
#include <vector>

#ifdef _WIN32
// clang-format off
#include <windows.h>
#include <aclapi.h>
// clang-format on
#else
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace {

class ScopedProbeDir {
public:
  explicit ScopedProbeDir(const std::string& prefix) {
    const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
    const auto sub = dc::utf8::path_from_utf8(prefix + "_" + std::to_string(stamp));
    if (sub) {
      path_ = std::filesystem::temp_directory_path() / sub.value();
      std::filesystem::create_directories(path_);
    }
  }

  ~ScopedProbeDir() {
    std::error_code ec;
    std::filesystem::remove_all(path_, ec);
  }

  ScopedProbeDir(const ScopedProbeDir&) = delete;
  ScopedProbeDir& operator=(const ScopedProbeDir&) = delete;

  [[nodiscard]] const std::filesystem::path& path() const noexcept {
    return path_;
  }

private:
  std::filesystem::path path_;
};

#ifdef _WIN32

class ScopedWin32RestrictedDir {
public:
  explicit ScopedWin32RestrictedDir(const std::filesystem::path& dir) : path_(dir.native()) {
    if (GetNamedSecurityInfoW(path_.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr,
                              nullptr, &old_dacl_, nullptr, &security_desc_) != ERROR_SUCCESS) {
      return;
    }

    BYTE world_sid_buf[SECURITY_MAX_SID_SIZE]{};
    DWORD sid_size = sizeof(world_sid_buf);
    if (!CreateWellKnownSid(WinWorldSid, nullptr, world_sid_buf, &sid_size)) {
      return;
    }

    EXPLICIT_ACCESSW ea{};
    ea.grfAccessPermissions = FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY | FILE_TRAVERSE |
                              READ_CONTROL | WRITE_DAC | DELETE | SYNCHRONIZE;
    ea.grfAccessMode = GRANT_ACCESS;
    ea.grfInheritance = NO_INHERITANCE;
    ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea.Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
    ea.Trustee.ptstrName = reinterpret_cast<LPWSTR>(world_sid_buf);

    PACL new_dacl = nullptr;
    if (SetEntriesInAclW(1U, &ea, nullptr, &new_dacl) == ERROR_SUCCESS) {
      if (SetNamedSecurityInfoW(path_.data(), SE_FILE_OBJECT,
                                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                                nullptr, nullptr, new_dacl, nullptr) == ERROR_SUCCESS) {
        // Confirm the host/sandbox actually enforces the read-only DACL (e.g., low-IL sandboxes
        // or elevated SeRestorePrivilege sessions may ignore or bypass DACL write restrictions).
        const std::wstring check_file = path_ + L"\\.__acl_verify.tmp";
        const HANDLE h = CreateFileW(check_file.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                                     FILE_ATTRIBUTE_TEMPORARY, nullptr);
        if (h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED) {
          restricted_ = true;
        } else {
          if (h != INVALID_HANDLE_VALUE) {
            CloseHandle(h);
            DeleteFileW(check_file.c_str());
          }
          SetNamedSecurityInfoW(path_.data(), SE_FILE_OBJECT,
                                DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION,
                                nullptr, nullptr, old_dacl_, nullptr);
        }
      }
      LocalFree(static_cast<HLOCAL>(new_dacl));
    }
  }

  ~ScopedWin32RestrictedDir() {
    if (restricted_ && old_dacl_ != nullptr) {
      SetNamedSecurityInfoW(path_.data(), SE_FILE_OBJECT,
                            DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION,
                            nullptr, nullptr, old_dacl_, nullptr);
    }
    if (security_desc_ != nullptr) {
      LocalFree(static_cast<HLOCAL>(security_desc_));
    }
  }

  ScopedWin32RestrictedDir(const ScopedWin32RestrictedDir&) = delete;
  ScopedWin32RestrictedDir& operator=(const ScopedWin32RestrictedDir&) = delete;

  [[nodiscard]] bool is_restricted() const noexcept {
    return restricted_;
  }

private:
  std::wstring path_;
  PACL old_dacl_{nullptr};
  PSECURITY_DESCRIPTOR security_desc_{nullptr};
  bool restricted_{false};
};

#else

class ScopedPosixRestrictedDir {
public:
  explicit ScopedPosixRestrictedDir(const std::filesystem::path& dir) : path_(dir.native()) {
    if (geteuid() != 0U && chmod(path_.c_str(), 0555) == 0) {
      restricted_ = true;
    }
  }

  ~ScopedPosixRestrictedDir() {
    if (restricted_) {
      chmod(path_.c_str(), 0755);
    }
  }

  ScopedPosixRestrictedDir(const ScopedPosixRestrictedDir&) = delete;
  ScopedPosixRestrictedDir& operator=(const ScopedPosixRestrictedDir&) = delete;

  [[nodiscard]] bool is_restricted() const noexcept {
    return restricted_;
  }

private:
  std::string path_;
  bool restricted_{false};
};

#endif

TEST(FsProbeAbiTest, ValidatesArgumentsStructSizeAndUtf8) {
  dc_case_probe_result_t case_res{};
  dc_symlink_probe_result_t sym_res{};

  EXPECT_EQ(dc_probe_dir_case_sensitivity(nullptr, &case_res), DC_STATUS_INVALID_ARG);
  EXPECT_EQ(dc_probe_dir_case_sensitivity("", &case_res), DC_STATUS_INVALID_ARG);
  EXPECT_EQ(dc_probe_dir_case_sensitivity(".", nullptr), DC_STATUS_INVALID_ARG);

  EXPECT_EQ(dc_probe_symlink_capability(nullptr, &sym_res), DC_STATUS_INVALID_ARG);
  EXPECT_EQ(dc_probe_symlink_capability("", &sym_res), DC_STATUS_INVALID_ARG);
  EXPECT_EQ(dc_probe_symlink_capability(".", nullptr), DC_STATUS_INVALID_ARG);

  case_res.struct_size = 0U;
  EXPECT_EQ(dc_probe_dir_case_sensitivity(".", &case_res), DC_STATUS_INVALID_STRUCT_SIZE);
  case_res.struct_size = static_cast<uint32_t>(sizeof(case_res) - 1U);
  EXPECT_EQ(dc_probe_dir_case_sensitivity(".", &case_res), DC_STATUS_INVALID_STRUCT_SIZE);

  sym_res.struct_size = 0U;
  EXPECT_EQ(dc_probe_symlink_capability(".", &sym_res), DC_STATUS_INVALID_STRUCT_SIZE);
  sym_res.struct_size = static_cast<uint32_t>(sizeof(sym_res) + 4U);
  EXPECT_EQ(dc_probe_symlink_capability(".", &sym_res), DC_STATUS_INVALID_STRUCT_SIZE);

  case_res.struct_size = static_cast<uint32_t>(sizeof(case_res));
  sym_res.struct_size = static_cast<uint32_t>(sizeof(sym_res));
  EXPECT_EQ(dc_probe_dir_case_sensitivity("\xFF\xFE", &case_res), DC_STATUS_INVALID_UTF8);
  EXPECT_EQ(dc_probe_symlink_capability("\xED\xA0\x80", &sym_res), DC_STATUS_INVALID_UTF8);
}

TEST(FsProbeAbiTest, ProbesWritableDirectoryAndLeavesZeroTempFiles) {
  ScopedProbeDir dir("dc_fs_probe");
  ASSERT_FALSE(dir.path().empty());

  const auto res = dc::platform::probe_directory(dir.path());
  ASSERT_TRUE(res.has_value()) << res.error().format();
  EXPECT_NE(res.value().case_sensitivity, dc::platform::CaseSensitivity::Unknown);
  EXPECT_NE(res.value().symlink_capability, dc::platform::SymlinkCapability::Unknown);

  std::size_t leftover_entries = 0U;
  for (const auto& entry : std::filesystem::directory_iterator(dir.path())) {
    static_cast<void>(entry);
    ++leftover_entries;
  }
  EXPECT_EQ(leftover_entries, 0U);
}

TEST(FsProbeAbiTest, ProbesUnicodeDirectoryWithSpacesAndCleansUp) {
  ScopedProbeDir root("dc_fs_unicode");
  const auto sub_res = dc::utf8::path_from_utf8("caf\xC3\xA9 probe dir \xF0\x9F\x9A\x80");
  ASSERT_TRUE(sub_res.has_value());
  const std::filesystem::path unicode_dir = root.path() / sub_res.value();
  std::filesystem::create_directories(unicode_dir);

  const auto res = dc::platform::probe_directory(unicode_dir);
  ASSERT_TRUE(res.has_value()) << res.error().format();
  EXPECT_NE(res.value().case_sensitivity, dc::platform::CaseSensitivity::Unknown);

  std::size_t leftover_entries = 0U;
  for (const auto& entry : std::filesystem::directory_iterator(unicode_dir)) {
    static_cast<void>(entry);
    ++leftover_entries;
  }
  EXPECT_EQ(leftover_entries, 0U);
}

TEST(FsProbeAbiTest, RejectsMissingDirectoryAndRegularFileCleanly) {
  ScopedProbeDir root("dc_fs_missing");
  const std::filesystem::path missing = root.path() / "does_not_exist";
  const auto missing_utf8 = dc::utf8::path_to_utf8(missing);
  ASSERT_TRUE(missing_utf8.has_value());

  dc_case_probe_result_t case_res{};
  case_res.struct_size = static_cast<uint32_t>(sizeof(case_res));
  EXPECT_EQ(dc_probe_dir_case_sensitivity(missing_utf8.value().c_str(), &case_res),
            DC_STATUS_IO_ERROR);
  EXPECT_EQ(case_res.sensitivity, DC_CASE_UNKNOWN);

  dc_symlink_probe_result_t sym_res{};
  sym_res.struct_size = static_cast<uint32_t>(sizeof(sym_res));
  EXPECT_EQ(dc_probe_symlink_capability(missing_utf8.value().c_str(), &sym_res),
            DC_STATUS_IO_ERROR);
  EXPECT_EQ(sym_res.capability, DC_SYMLINK_UNKNOWN);

  const std::filesystem::path reg_file = root.path() / "regular.txt";
  {
    std::ofstream ofs(reg_file);
    ofs << "hello";
  }
  const auto file_utf8 = dc::utf8::path_to_utf8(reg_file);
  ASSERT_TRUE(file_utf8.has_value());

  case_res.struct_size = static_cast<uint32_t>(sizeof(case_res));
  EXPECT_EQ(dc_probe_dir_case_sensitivity(file_utf8.value().c_str(), &case_res),
            DC_STATUS_IO_ERROR);
  EXPECT_EQ(case_res.sensitivity, DC_CASE_UNKNOWN);
}

TEST(FsProbeAbiTest, FallsBackToUnknownOnNonWritableDirectory) {
  ScopedProbeDir root("dc_fs_readonly");
  const std::filesystem::path locked_dir = root.path() / "locked";
  std::filesystem::create_directories(locked_dir);

#ifdef _WIN32
  ScopedWin32RestrictedDir acl_guard(locked_dir);
  if (!acl_guard.is_restricted()) {
    GTEST_SKIP() << "Unable to apply restrictive DACL in this Windows environment";
  }
#else
  ScopedPosixRestrictedDir chmod_guard(locked_dir);
  if (!chmod_guard.is_restricted()) {
    GTEST_SKIP() << "Running as root or unable to enforce 0555 directory permissions";
  }
#endif

  const auto res = dc::platform::probe_directory(locked_dir);
  ASSERT_TRUE(res.has_value()) << res.error().format();
  EXPECT_EQ(res.value().case_sensitivity, dc::platform::CaseSensitivity::Unknown);
  EXPECT_EQ(res.value().symlink_capability, dc::platform::SymlinkCapability::Unknown);
  EXPECT_NE(res.value().case_probe_os_error, 0U);
}

#ifdef _WIN32

TEST(FsProbeWin32Test, ProbesLongPathDirectoryBeyond260Characters) {
  ScopedProbeDir root("dc_fs_long");
  std::filesystem::path deep = root.path();
  for (int i = 0; i < 14; ++i) {
    deep /= "long_probe_segment_" + std::to_string(i);
  }
  const auto ext_res = dc::utf8::to_extended_length_win32_path(deep.native());
  ASSERT_TRUE(ext_res.has_value()) << ext_res.error().format();
  std::filesystem::create_directories(std::filesystem::path(ext_res.value()));

  const auto utf8_res = dc::utf8::wide_to_utf8(deep.native());
  ASSERT_TRUE(utf8_res.has_value());
  ASSERT_GT(utf8_res.value().size(), 320U);

  dc_case_probe_result_t case_res{};
  case_res.struct_size = static_cast<uint32_t>(sizeof(case_res));
  ASSERT_EQ(dc_probe_dir_case_sensitivity(utf8_res.value().c_str(), &case_res), DC_STATUS_OK);
  EXPECT_NE(case_res.sensitivity, DC_CASE_UNKNOWN);

  dc_symlink_probe_result_t sym_res{};
  sym_res.struct_size = static_cast<uint32_t>(sizeof(sym_res));
  ASSERT_EQ(dc_probe_symlink_capability(utf8_res.value().c_str(), &sym_res), DC_STATUS_OK);
  EXPECT_NE(sym_res.capability, DC_SYMLINK_UNKNOWN);

  std::size_t leftover_entries = 0U;
  for (const auto& entry :
       std::filesystem::directory_iterator(std::filesystem::path(ext_res.value()))) {
    static_cast<void>(entry);
    ++leftover_entries;
  }
  EXPECT_EQ(leftover_entries, 0U);
}

#endif

} // namespace
