#include "driftcheck/core/utf8.hpp"

#include <chrono>
#include <filesystem>
#include <fstream>
#include <gtest/gtest.h>
#include <string>
#include <system_error>

namespace {

class ScopedTempDir {
public:
  explicit ScopedTempDir(const std::string& prefix) {
    const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
    const std::filesystem::path base = std::filesystem::temp_directory_path();
    path_ = base / (prefix + "_" + std::to_string(stamp));
    std::filesystem::create_directories(path_);
  }

  ~ScopedTempDir() {
    std::error_code ec;
    std::filesystem::remove_all(path_, ec);
  }

  ScopedTempDir(const ScopedTempDir&) = delete;
  ScopedTempDir& operator=(const ScopedTempDir&) = delete;

  [[nodiscard]] const std::filesystem::path& path() const noexcept {
    return path_;
  }

private:
  std::filesystem::path path_;
};

TEST(Utf8Test, AcceptsValidUtf8Sequences) {
  EXPECT_TRUE(dc::utf8::validate("").has_value());
  EXPECT_TRUE(dc::utf8::validate("plain ascii path/file.txt").has_value());
  EXPECT_TRUE(dc::utf8::validate("caf\xC3\xA9").has_value());                          // café
  EXPECT_TRUE(dc::utf8::validate("\xE6\x97\xA5\xE6\x9C\xAC\xE8\xAA\x9E").has_value()); // 日本語
  EXPECT_TRUE(dc::utf8::validate("\xF0\x9F\x9A\x80").has_value()); // 🚀 (U+1F680)
}

TEST(Utf8Test, RejectsInvalidUtf8Sequences) {
  const char* invalid_cases[] = {
      "\x80",             // bare continuation byte
      "\xFF",             // invalid leading byte
      "\xC0\xAF",         // overlong 2-byte '/'
      "\xC1\xBF",         // overlong 2-byte
      "\xE0\x80\xAF",     // overlong 3-byte
      "\xED\xA0\x80",     // UTF-16 high surrogate U+D800
      "\xED\xBF\xBF",     // UTF-16 low surrogate U+DFFF
      "\xF0\x80\x80\xAF", // overlong 4-byte
      "\xF4\x90\x80\x80", // code point > U+10FFFF
      "\xC2",             // truncated 2-byte
      "\xE2\x82",         // truncated 3-byte
      "\xF0\x9F\x9A",     // truncated 4-byte
  };

  for (const char* bad : invalid_cases) {
    const auto res = dc::utf8::validate(bad);
    EXPECT_FALSE(res.has_value());
    EXPECT_EQ(res.error().code, dc::ErrorCode::InvalidUtf8);
  }
}

TEST(Utf8Test, RejectsEmbeddedNulInPaths) {
  const std::string with_nul("abc\0def", 7);
  const auto res = dc::utf8::path_from_utf8(with_nul);
  EXPECT_FALSE(res.has_value());
  EXPECT_EQ(res.error().code, dc::ErrorCode::PathError);
}

TEST(Utf8Test, RoundTripsUnicodePathsWithSpacesAndCreatesFile) {
  ScopedTempDir temp_root("dc_utf8_test");
  auto root_utf8_res = dc::utf8::path_to_utf8(temp_root.path());
  ASSERT_TRUE(root_utf8_res.has_value()) << root_utf8_res.error().format();

  const std::string rel_unicode =
      "caf\xC3\xA9 with spaces/\xE6\x97\xA5\xE6\x9C\xAC\xE8\xAA\x9E "
      "\xE0\xA4\xA8\xE0\xA4\xAE\xE0\xA4\xB8\xE0\xA5\x8D\xE0\xA4\xA4\xE0\xA5\x87/"
      "probe file \xF0\x9F\x9A\x80.txt";

  auto rel_path_res = dc::utf8::path_from_utf8(rel_unicode);
  ASSERT_TRUE(rel_path_res.has_value()) << rel_path_res.error().format();

  const std::filesystem::path full_path = temp_root.path() / rel_path_res.value();
  std::filesystem::create_directories(full_path.parent_path());

  {
    std::ofstream ofs(full_path, std::ios::binary);
    ASSERT_TRUE(ofs.is_open());
    ofs << "driftcheck-utf8-ok";
  }

  EXPECT_TRUE(std::filesystem::exists(full_path));

  auto roundtrip_res = dc::utf8::path_to_utf8(full_path);
  ASSERT_TRUE(roundtrip_res.has_value()) << roundtrip_res.error().format();
  EXPECT_NE(roundtrip_res.value().find("caf\xC3\xA9 with spaces"), std::string::npos);
  EXPECT_NE(roundtrip_res.value().find("\xE6\x97\xA5\xE6\x9C\xAC\xE8\xAA\x9E"), std::string::npos);
  EXPECT_NE(roundtrip_res.value().find("probe file \xF0\x9F\x9A\x80.txt"), std::string::npos);

  auto reparsed_res = dc::utf8::path_from_utf8(roundtrip_res.value());
  ASSERT_TRUE(reparsed_res.has_value());
  EXPECT_TRUE(std::filesystem::exists(reparsed_res.value()));
}

#ifdef _WIN32

TEST(Utf8Win32Test, StrictUtf8AndUtf16ConversionRejectsInvalidSequences) {
  const std::string utf8 =
      "Win32 caf\xC3\xA9 \xE6\x97\xA5\xE6\x9C\xAC\xE8\xAA\x9E \xF0\x9F\x9A\x80";
  const auto wide_res = dc::utf8::utf8_to_wide(utf8);
  ASSERT_TRUE(wide_res.has_value()) << wide_res.error().format();

  const auto back_res = dc::utf8::wide_to_utf8(wide_res.value());
  ASSERT_TRUE(back_res.has_value()) << back_res.error().format();
  EXPECT_EQ(back_res.value(), utf8);

  // Empty strings must convert cleanly without Win32 zero-length errors.
  const auto empty_wide = dc::utf8::utf8_to_wide("");
  ASSERT_TRUE(empty_wide.has_value());
  EXPECT_TRUE(empty_wide.value().empty());
  const auto empty_utf8 = dc::utf8::wide_to_utf8(L"");
  ASSERT_TRUE(empty_utf8.has_value());
  EXPECT_TRUE(empty_utf8.value().empty());

  // Unpaired UTF-16 surrogates must be rejected by WC_ERR_INVALID_CHARS.
  const std::wstring unpaired_high(1U, static_cast<wchar_t>(0xD800));
  const std::wstring unpaired_low(1U, static_cast<wchar_t>(0xDC00));
  EXPECT_FALSE(dc::utf8::wide_to_utf8(unpaired_high).has_value());
  EXPECT_FALSE(dc::utf8::wide_to_utf8(unpaired_low).has_value());

  // Invalid UTF-8 must be rejected strictly.
  EXPECT_FALSE(dc::utf8::utf8_to_wide("\xED\xA0\x80").has_value());
  EXPECT_FALSE(dc::utf8::utf8_to_wide("\xFF\xFE").has_value());
}

#endif // _WIN32

} // namespace
