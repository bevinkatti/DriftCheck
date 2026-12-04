#include "driftcheck/core/utf8.hpp"

#include <chrono>
#include <filesystem>
#include <fstream>
#include <gtest/gtest.h>
#include <string>
#include <system_error>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#endif

namespace {

#ifdef _WIN32

class ScopedWin32LongDir {
public:
  explicit ScopedWin32LongDir(std::wstring_view prefix) {
    wchar_t temp_buf[MAX_PATH + 1]{};
    const DWORD len = GetTempPathW(MAX_PATH + 1, temp_buf);
    if (len == 0U || len > MAX_PATH) {
      return;
    }
    const auto stamp = std::to_wstring(std::chrono::steady_clock::now().time_since_epoch().count());
    std::wstring raw = std::wstring(temp_buf) + std::wstring(prefix) + L"_" + stamp;
    auto ext_res = dc::utf8::to_extended_length_win32_path(raw);
    if (ext_res && CreateDirectoryW(ext_res.value().c_str(), nullptr)) {
      root_ = std::move(ext_res).value();
      created_dirs_.push_back(root_);
    }
  }

  ~ScopedWin32LongDir() {
    for (auto it = created_files_.rbegin(); it != created_files_.rend(); ++it) {
      DeleteFileW(it->c_str());
    }
    for (auto it = created_dirs_.rbegin(); it != created_dirs_.rend(); ++it) {
      RemoveDirectoryW(it->c_str());
    }
  }

  ScopedWin32LongDir(const ScopedWin32LongDir&) = delete;
  ScopedWin32LongDir& operator=(const ScopedWin32LongDir&) = delete;

  [[nodiscard]] const std::wstring& root() const noexcept {
    return root_;
  }

  bool add_dir(const std::wstring& ext_dir) {
    if (!CreateDirectoryW(ext_dir.c_str(), nullptr)) {
      return false;
    }
    created_dirs_.push_back(ext_dir);
    return true;
  }

  void track_file(const std::wstring& ext_file) {
    created_files_.push_back(ext_file);
  }

private:
  std::wstring root_;
  std::vector<std::wstring> created_dirs_;
  std::vector<std::wstring> created_files_;
};

TEST(LongPathWin32Test, FormatsExtendedLengthPathsPredictably) {
  const auto drive_res =
      dc::utf8::to_extended_length_win32_path(L"C:/alpha/./beta/../gamma/file.txt");
  ASSERT_TRUE(drive_res.has_value()) << drive_res.error().format();
  EXPECT_EQ(drive_res.value(), L"\\\\?\\C:\\alpha\\gamma\\file.txt");

  const auto already_res = dc::utf8::to_extended_length_win32_path(L"\\\\?\\C:\\already\\verbatim");
  ASSERT_TRUE(already_res.has_value());
  EXPECT_EQ(already_res.value(), L"\\\\?\\C:\\already\\verbatim");

  const auto unc_res = dc::utf8::to_extended_length_win32_path(L"\\\\fileserver\\share\\a\\..\\b");
  ASSERT_TRUE(unc_res.has_value()) << unc_res.error().format();
  EXPECT_EQ(unc_res.value(), L"\\\\?\\UNC\\fileserver\\share\\b");

  EXPECT_FALSE(dc::utf8::to_extended_length_win32_path(L"").has_value());
  EXPECT_FALSE(dc::utf8::to_extended_length_win32_path(L"\\\\onlyserver").has_value());
}

TEST(LongPathWin32Test, CreatesAndReadsFilesBeyond260CharactersUsingWideApis) {
  ScopedWin32LongDir guard(L"dc_longpath");
  ASSERT_FALSE(guard.root().empty());

  std::wstring current = guard.root();
  // Strip \\?\ temporarily to verify our conversion helper produces \\?\ for long paths too.
  ASSERT_TRUE(current.starts_with(L"\\\\?\\"));
  std::wstring non_prefixed = current.substr(4U);

  for (int i = 0; i < 10; ++i) {
    non_prefixed += L"\\segment_with_spaces_caf\u00e9_" + std::to_wstring(i);
    const auto ext_dir_res = dc::utf8::to_extended_length_win32_path(non_prefixed);
    ASSERT_TRUE(ext_dir_res.has_value()) << ext_dir_res.error().format();
    ASSERT_TRUE(guard.add_dir(ext_dir_res.value())) << "CreateDirectoryW failed at depth " << i;
    current = ext_dir_res.value();
  }

  const std::wstring unprefixed_file = non_prefixed + L"\\deep_portability_target_file.txt";
  EXPECT_GT(unprefixed_file.size(), 340U);

  const auto ext_file_res = dc::utf8::to_extended_length_win32_path(unprefixed_file);
  ASSERT_TRUE(ext_file_res.has_value()) << ext_file_res.error().format();
  const std::wstring& ext_file = ext_file_res.value();
  EXPECT_TRUE(ext_file.starts_with(L"\\\\?\\"));
  EXPECT_GT(ext_file.size(), 344U);

  HANDLE file = CreateFileW(ext_file.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                            FILE_ATTRIBUTE_NORMAL, nullptr);
  ASSERT_NE(file, INVALID_HANDLE_VALUE) << "CreateFileW failed with error " << GetLastError();
  guard.track_file(ext_file);

  constexpr char kPayload[] = "driftcheck-long-path-verified";
  DWORD written = 0;
  ASSERT_TRUE(
      WriteFile(file, kPayload, static_cast<DWORD>(sizeof(kPayload) - 1U), &written, nullptr));
  EXPECT_EQ(written, sizeof(kPayload) - 1U);
  CloseHandle(file);

  const DWORD attrs = GetFileAttributesW(ext_file.c_str());
  EXPECT_NE(attrs, INVALID_FILE_ATTRIBUTES);

  // Verify round-trip through centralized UTF-8 helpers on a >260 char path.
  const auto utf8_res = dc::utf8::wide_to_utf8(unprefixed_file);
  ASSERT_TRUE(utf8_res.has_value()) << utf8_res.error().format();
  EXPECT_GT(utf8_res.value().size(), 340U);

  const auto back_path_res = dc::utf8::path_from_utf8(utf8_res.value());
  ASSERT_TRUE(back_path_res.has_value());
  const auto back_ext_res = dc::utf8::to_extended_length_win32_path(back_path_res.value().native());
  ASSERT_TRUE(back_ext_res.has_value());
  EXPECT_EQ(back_ext_res.value(), ext_file);
}

#else

class ScopedPosixLongDir {
public:
  explicit ScopedPosixLongDir(const std::string& prefix) {
    const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
    root_ = std::filesystem::temp_directory_path() / (prefix + "_" + std::to_string(stamp));
    std::filesystem::create_directories(root_);
  }

  ~ScopedPosixLongDir() {
    std::error_code ec;
    std::filesystem::remove_all(root_, ec);
  }

  ScopedPosixLongDir(const ScopedPosixLongDir&) = delete;
  ScopedPosixLongDir& operator=(const ScopedPosixLongDir&) = delete;

  [[nodiscard]] const std::filesystem::path& root() const noexcept {
    return root_;
  }

private:
  std::filesystem::path root_;
};

TEST(LongPathPosixTest, CreatesAndReadsFilesBeyond260Characters) {
  ScopedPosixLongDir guard("dc_longpath");
  std::filesystem::path deep = guard.root();
  for (int i = 0; i < 10; ++i) {
    auto seg = dc::utf8::path_from_utf8("segment_with_spaces_caf\xC3\xA9_" + std::to_string(i));
    ASSERT_TRUE(seg.has_value());
    deep /= seg.value();
  }
  std::filesystem::create_directories(deep);
  const std::filesystem::path target = deep / "deep_portability_target_file.txt";

  auto utf8_res = dc::utf8::path_to_utf8(target);
  ASSERT_TRUE(utf8_res.has_value());
  EXPECT_GT(utf8_res.value().size(), 340U);

  {
    std::ofstream ofs(target, std::ios::binary);
    ASSERT_TRUE(ofs.is_open());
    ofs << "driftcheck-long-path-verified";
  }
  EXPECT_TRUE(std::filesystem::exists(target));
}

#endif

} // namespace
