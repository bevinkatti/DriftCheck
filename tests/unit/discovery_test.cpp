#include "driftcheck/core/utf8.hpp"
#include "driftcheck/discovery/discovery.hpp"
#include "driftcheck/platform/fs_probe.hpp"

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <gtest/gtest.h>
#include <string>
#include <system_error>
#include <vector>

#ifndef DRIFTCHECK_FIXTURES_DIR
#error "DRIFTCHECK_FIXTURES_DIR must be defined by CMakeLists.txt"
#endif

namespace {

[[nodiscard]] bool contains_item(const std::vector<std::string>& items, std::string_view target) {
  return std::ranges::find(items, target) != items.end();
}

[[nodiscard]] std::filesystem::path fixture_path(std::string_view name) {
  auto base_res = dc::utf8::path_from_utf8(DRIFTCHECK_FIXTURES_DIR);
  if (!base_res) {
    return {};
  }
  auto sub_res = dc::utf8::path_from_utf8(name);
  if (!sub_res) {
    return {};
  }
  return base_res.value() / sub_res.value();
}

class ScopedDiscoveryTempDir {
public:
  explicit ScopedDiscoveryTempDir(const std::string& prefix) {
    const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
    const auto sub = dc::utf8::path_from_utf8(prefix + "_" + std::to_string(stamp));
    if (sub) {
      path_ = std::filesystem::temp_directory_path() / sub.value();
      std::filesystem::create_directories(path_);
    }
  }

  ~ScopedDiscoveryTempDir() {
    std::error_code ec;
    std::filesystem::remove_all(path_, ec);
  }

  ScopedDiscoveryTempDir(const ScopedDiscoveryTempDir&) = delete;
  ScopedDiscoveryTempDir& operator=(const ScopedDiscoveryTempDir&) = delete;

  [[nodiscard]] const std::filesystem::path& path() const noexcept {
    return path_;
  }

private:
  std::filesystem::path path_;
};

TEST(DiscoveryTest, DetectsCmakeCppAndGitHubActionsFixture) {
  const auto res = dc::discovery::discover_repository(fixture_path("cmake_cpp"));
  ASSERT_TRUE(res.has_value()) << res.error().format();

  EXPECT_TRUE(contains_item(res.value().languages, "cmake"));
  EXPECT_TRUE(contains_item(res.value().languages, "cpp"));
  EXPECT_FALSE(contains_item(res.value().languages, "c"));
  EXPECT_TRUE(contains_item(res.value().build_systems, "cmake"));
  EXPECT_TRUE(contains_item(res.value().test_frameworks, "ctest"));
  EXPECT_TRUE(contains_item(res.value().test_frameworks, "googletest"));
  EXPECT_TRUE(contains_item(res.value().manifests, "CMakeLists.txt"));
  EXPECT_TRUE(contains_item(res.value().ci_configs, ".github/workflows/ci.yml"));
}

TEST(DiscoveryTest, DetectsRustCargoFixture) {
  const auto res = dc::discovery::discover_repository(fixture_path("rust_cargo"));
  ASSERT_TRUE(res.has_value()) << res.error().format();

  EXPECT_TRUE(contains_item(res.value().languages, "rust"));
  EXPECT_TRUE(contains_item(res.value().build_systems, "cargo"));
  EXPECT_TRUE(contains_item(res.value().test_frameworks, "cargo-test"));
  EXPECT_TRUE(contains_item(res.value().manifests, "Cargo.toml"));
}

TEST(DiscoveryTest, DetectsPythonPytestFixture) {
  const auto res = dc::discovery::discover_repository(fixture_path("python_pkg"));
  ASSERT_TRUE(res.has_value()) << res.error().format();

  EXPECT_TRUE(contains_item(res.value().languages, "python"));
  EXPECT_TRUE(contains_item(res.value().build_systems, "python"));
  EXPECT_TRUE(contains_item(res.value().test_frameworks, "pytest"));
  EXPECT_TRUE(contains_item(res.value().manifests, "pyproject.toml"));
}

TEST(DiscoveryTest, DetectsNodeTypescriptPnpmVitestFixture) {
  const auto res = dc::discovery::discover_repository(fixture_path("node_ts"));
  ASSERT_TRUE(res.has_value()) << res.error().format();

  EXPECT_TRUE(contains_item(res.value().languages, "javascript"));
  EXPECT_TRUE(contains_item(res.value().languages, "typescript"));
  EXPECT_TRUE(contains_item(res.value().build_systems, "npm"));
  EXPECT_TRUE(contains_item(res.value().build_systems, "pnpm"));
  EXPECT_TRUE(contains_item(res.value().test_frameworks, "vitest"));
  EXPECT_TRUE(contains_item(res.value().manifests, "package.json"));
  EXPECT_TRUE(contains_item(res.value().manifests, "pnpm-lock.yaml"));
  EXPECT_TRUE(contains_item(res.value().manifests, "tsconfig.json"));
}

TEST(DiscoveryTest, HandlesUnicodeSpacesAndMalformedFilesGracefully) {
  const auto res = dc::discovery::discover_repository(fixture_path("unicode_malformed"));
  ASSERT_TRUE(res.has_value()) << res.error().format();

  EXPECT_TRUE(contains_item(res.value().languages, "javascript"));
  EXPECT_TRUE(contains_item(res.value().ci_configs, ".github/workflows/empty.yml"));
  EXPECT_FALSE(res.value().warnings.empty());
}

TEST(DiscoveryTest, RejectsMissingDirectory) {
  ScopedDiscoveryTempDir temp("dc_disc_missing");
  const auto res = dc::discovery::discover_repository(temp.path() / "nonexistent");
  EXPECT_FALSE(res.has_value());
}

TEST(DiscoveryTest, GuardsAgainstSymlinkLoopsAndBrokenSymlinks) {
  ScopedDiscoveryTempDir temp("dc_disc_symlink");
  ASSERT_FALSE(temp.path().empty());

  const auto probe_res = dc::platform::probe_directory(temp.path());
  ASSERT_TRUE(probe_res.has_value());
  if (probe_res.value().symlink_capability != dc::platform::SymlinkCapability::Supported) {
    GTEST_SKIP() << "Symlink creation not supported/privileged on this host directory";
  }

  const std::filesystem::path sub = temp.path() / "sub";
  std::filesystem::create_directories(sub);
  {
    std::ofstream ofs(sub / "hello.py");
    ofs << "print('ok')\n";
  }

  std::error_code ec;
  std::filesystem::create_directory_symlink(temp.path(), sub / "loop_to_root", ec);
  ASSERT_FALSE(ec) << ec.message();
  std::filesystem::create_symlink(temp.path() / "does_not_exist", sub / "broken_link", ec);
  ASSERT_FALSE(ec) << ec.message();

  const auto res = dc::discovery::discover_repository(temp.path());
  ASSERT_TRUE(res.has_value()) << res.error().format();
  EXPECT_TRUE(contains_item(res.value().languages, "python"));
  EXPECT_EQ(res.value().symlinks_skipped, 2U);
}

TEST(DiscoveryTest, DiscoversFilesBeyond260Characters) {
  ScopedDiscoveryTempDir temp("dc_disc_longpath");
  ASSERT_FALSE(temp.path().empty());

  std::filesystem::path deep = temp.path();
  for (int i = 0; i < 16; ++i) {
    deep /= "deep_repo_segment_" + std::to_string(i);
  }

#ifdef _WIN32
  const auto ext_res = dc::utf8::to_extended_length_win32_path(deep.native());
  ASSERT_TRUE(ext_res.has_value());
  const std::filesystem::path access_deep(ext_res.value());
#else
  const std::filesystem::path access_deep = deep;
#endif

  std::filesystem::create_directories(access_deep);
  {
    std::ofstream cmake_ofs(access_deep / "CMakeLists.txt");
    cmake_ofs << "project(DeepRepo LANGUAGES CXX)\n";
    std::ofstream cpp_ofs(access_deep / "deep.cpp");
    cpp_ofs << "int main() { return 0; }\n";
  }

  const auto utf8_deep = dc::utf8::path_to_utf8(deep);
  ASSERT_TRUE(utf8_deep.has_value());
  EXPECT_GT(utf8_deep.value().size(), 320U);

  const auto res = dc::discovery::discover_repository(temp.path());
  ASSERT_TRUE(res.has_value()) << res.error().format();
  EXPECT_TRUE(contains_item(res.value().languages, "cmake"));
  EXPECT_TRUE(contains_item(res.value().languages, "cpp"));
  EXPECT_FALSE(contains_item(res.value().languages, "c"));
  EXPECT_TRUE(contains_item(res.value().build_systems, "cmake"));
}

TEST(DiscoveryTest, SkipsDefaultExcludedSubdirectoriesAndCountsThem) {
  ScopedDiscoveryTempDir temp("dc_disc_exclusions");
  ASSERT_FALSE(temp.path().empty());

  std::filesystem::create_directories(temp.path() / "src");
  {
    std::ofstream ofs(temp.path() / "src" / "main.cpp");
    ofs << "int main() { return 0; }\n";
  }

  // Test folders like tests/fixtures must NOT be excluded.
  std::filesystem::create_directories(temp.path() / "tests" / "fixtures");
  {
    std::ofstream ofs(temp.path() / "tests" / "fixtures" / "helper.py");
    ofs << "x = 1\n";
  }

  // Nested excluded directories must be skipped without scanning their contents.
  const std::vector<std::pair<std::string, std::string>> excluded_samples = {
      {"build", "CMakeLists.txt"},
      {"node_modules", "package.json"},
      {"target", "Cargo.toml"},
      {".venv", "site.py"},
      {"cmake-build-debug", "CMakeLists.txt"},
      {"out", "bundle.js"},
      {"dist", "index.ts"},
      {"__pycache__", "mod.py"},
      {".git", "HEAD"},
  };
  for (const auto& [dir_name, file_name] : excluded_samples) {
    std::filesystem::create_directories(temp.path() / dir_name / "nested");
    std::ofstream ofs(temp.path() / dir_name / "nested" / file_name);
    ofs << "ignored\n";
  }

  const auto res = dc::discovery::discover_repository(temp.path());
  ASSERT_TRUE(res.has_value()) << res.error().format();

  EXPECT_EQ(res.value().excluded_directories, excluded_samples.size());
  EXPECT_TRUE(res.value().git_repo_detected);
  EXPECT_EQ(res.value().files_scanned, 2U);
  EXPECT_TRUE(contains_item(res.value().languages, "cpp"));
  EXPECT_TRUE(contains_item(res.value().languages, "python"));
  EXPECT_FALSE(contains_item(res.value().languages, "cmake"));
  EXPECT_FALSE(contains_item(res.value().languages, "javascript"));
  EXPECT_FALSE(contains_item(res.value().languages, "typescript"));
  EXPECT_FALSE(contains_item(res.value().languages, "rust"));
  EXPECT_TRUE(res.value().build_systems.empty());
  EXPECT_TRUE(res.value().manifests.empty());
}

TEST(DiscoveryTest, AllowsExplicitScanOfRootNamedBuildOrTarget) {
  ScopedDiscoveryTempDir temp("dc_disc_root_build");
  ASSERT_FALSE(temp.path().empty());

  const std::filesystem::path build_root = temp.path() / "build";
  std::filesystem::create_directories(build_root);
  {
    std::ofstream cmake_ofs(build_root / "CMakeLists.txt");
    cmake_ofs << "project(RootBuild LANGUAGES CXX)\n";
    std::ofstream cpp_ofs(build_root / "app.cpp");
    cpp_ofs << "int main() { return 0; }\n";
  }

  const auto res = dc::discovery::discover_repository(build_root);
  ASSERT_TRUE(res.has_value()) << res.error().format();
  EXPECT_EQ(res.value().excluded_directories, 0U);
  EXPECT_EQ(res.value().files_scanned, 2U);
  EXPECT_TRUE(contains_item(res.value().languages, "cmake"));
  EXPECT_TRUE(contains_item(res.value().languages, "cpp"));
  EXPECT_TRUE(contains_item(res.value().manifests, "CMakeLists.txt"));
}

TEST(DiscoveryTest, ExcludesCustomDirectoriesAndCapturesScannedEntries) {
  ScopedDiscoveryTempDir temp("dc_disc_custom_excl");
  ASSERT_FALSE(temp.path().empty());

  std::filesystem::create_directories(temp.path() / "src");
  std::filesystem::create_directories(temp.path() / "tests" / "fixtures");
  std::filesystem::create_directories(temp.path() / "vendor" / "sub");

  {
    std::ofstream s(temp.path() / "src" / "app.cpp");
    s << "int main() { return 0; }\n";
    std::ofstream f(temp.path() / "tests" / "fixtures" / "ignored.py");
    f << "x = 1\n";
    std::ofstream v(temp.path() / "vendor" / "sub" / "Cargo.toml");
    v << "[package]\nname = \"v\"\n";
  }

  dc::discovery::DiscoveryOptions opts;
  opts.excluded_dirs = {"tests/fixtures/", "./vendor"};

  const auto res = dc::discovery::discover_repository_detailed(temp.path(), opts);
  ASSERT_TRUE(res.has_value()) << res.error().format();

  EXPECT_EQ(res.value().summary.excluded_directories, 2U);
  EXPECT_EQ(res.value().summary.files_scanned, 1U);
  EXPECT_TRUE(contains_item(res.value().summary.languages, "cpp"));
  EXPECT_FALSE(contains_item(res.value().summary.languages, "python"));
  EXPECT_FALSE(contains_item(res.value().summary.languages, "rust"));

  bool saw_app = false;
  for (const auto& entry : res.value().entries) {
    if (entry.relative_path == "src/app.cpp") {
      saw_app = true;
    }
    EXPECT_EQ(entry.relative_path.find("tests/fixtures"), std::string::npos);
    EXPECT_EQ(entry.relative_path.find("vendor"), std::string::npos);
  }
  EXPECT_TRUE(saw_app);
}

} // namespace
