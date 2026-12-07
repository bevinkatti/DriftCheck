#include "driftcheck/cli/app.hpp"
#include "driftcheck/core/utf8.hpp"

#include <chrono>
#include <filesystem>
#include <fstream>
#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <sstream>
#include <string>
#include <system_error>
#include <vector>

#ifndef DRIFTCHECK_FIXTURES_DIR
#error "DRIFTCHECK_FIXTURES_DIR must be defined by CMakeLists.txt"
#endif

namespace {

class ScopedCliTempDir {
public:
  explicit ScopedCliTempDir(const std::string& prefix) {
    const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
    const auto sub = dc::utf8::path_from_utf8(prefix + "_" + std::to_string(stamp));
    if (sub) {
      path_ = std::filesystem::temp_directory_path() / sub.value();
      std::filesystem::create_directories(path_);
    }
  }

  ~ScopedCliTempDir() {
    std::error_code ec;
    std::filesystem::remove_all(path_, ec);
  }

  ScopedCliTempDir(const ScopedCliTempDir&) = delete;
  ScopedCliTempDir& operator=(const ScopedCliTempDir&) = delete;

  [[nodiscard]] const std::filesystem::path& path() const noexcept {
    return path_;
  }

private:
  std::filesystem::path path_;
};

TEST(CliTest, HelpReturnsExitZeroAndListsPhase1Commands) {
  std::ostringstream out;
  std::ostringstream err;
  const int code = dc::cli::run({"driftcheck", "--help"}, out, err);

  EXPECT_EQ(code, dc::cli::kExitOk);
  EXPECT_TRUE(err.str().empty());
  EXPECT_NE(out.str().find("version"), std::string::npos);
  EXPECT_NE(out.str().find("probe"), std::string::npos);
  EXPECT_NE(out.str().find("scan"), std::string::npos);
}

TEST(CliTest, VersionSubcommandHelpReturnsExitZero) {
  std::ostringstream out;
  std::ostringstream err;
  const int code = dc::cli::run({"driftcheck", "version", "--help"}, out, err);

  EXPECT_EQ(code, dc::cli::kExitOk);
  EXPECT_TRUE(err.str().empty());
  EXPECT_NE(out.str().find("--format"), std::string::npos);
}

TEST(CliTest, VersionTextOutputReturnsExitZero) {
  std::ostringstream out;
  std::ostringstream err;
  const int code = dc::cli::run({"driftcheck", "version"}, out, err);

  EXPECT_EQ(code, dc::cli::kExitOk);
  EXPECT_TRUE(err.str().empty());
  EXPECT_NE(out.str().find("DriftCheck"), std::string::npos);
  EXPECT_NE(out.str().find("native_abi:"), std::string::npos);
  EXPECT_NE(out.str().find("os:"), std::string::npos);
  EXPECT_NE(out.str().find("arch:"), std::string::npos);
  EXPECT_NE(out.str().find("cpus:"), std::string::npos);
}

TEST(CliTest, VersionJsonOutputIsValidStructuredJson) {
  std::ostringstream out;
  std::ostringstream err;
  const int code = dc::cli::run({"driftcheck", "version", "--format", "json"}, out, err);

  EXPECT_EQ(code, dc::cli::kExitOk);
  EXPECT_TRUE(err.str().empty());

  const auto parsed = nlohmann::json::parse(out.str());
  EXPECT_EQ(parsed.at("name"), "DriftCheck");
  EXPECT_FALSE(parsed.at("version").get<std::string>().empty());
  EXPECT_GE(parsed.at("native_abi_version").get<std::uint32_t>(), 1U);

  const auto& host = parsed.at("host");
  EXPECT_FALSE(host.at("os_family").get<std::string>().empty());
  EXPECT_FALSE(host.at("os_version").get<std::string>().empty());
  EXPECT_FALSE(host.at("cpu_arch").get<std::string>().empty());
  EXPECT_FALSE(host.at("endianness").get<std::string>().empty());
  EXPECT_GE(host.at("pointer_width_bits").get<std::uint32_t>(), 32U);
  EXPECT_GE(host.at("logical_cpu_count").get<std::uint32_t>(), 1U);
  EXPECT_FALSE(host.at("path_separator").get<std::string>().empty());
}

TEST(CliTest, ProbeTextAndJsonOutputsWork) {
  const std::string target = std::string(DRIFTCHECK_FIXTURES_DIR) + "/cmake_cpp";

  {
    std::ostringstream out;
    std::ostringstream err;
    const int code = dc::cli::run({"driftcheck", "probe", "--path", target}, out, err);
    EXPECT_EQ(code, dc::cli::kExitOk);
    EXPECT_TRUE(err.str().empty());
    EXPECT_NE(out.str().find("case_sensitivity:"), std::string::npos);
    EXPECT_NE(out.str().find("symlink_capability:"), std::string::npos);
  }

  {
    std::ostringstream out;
    std::ostringstream err;
    const int code =
        dc::cli::run({"driftcheck", "probe", "--path", target, "--format", "json"}, out, err);
    EXPECT_EQ(code, dc::cli::kExitOk);
    EXPECT_TRUE(err.str().empty());

    const auto parsed = nlohmann::json::parse(out.str());
    EXPECT_EQ(parsed.at("schema_version"), "1.0");
    EXPECT_FALSE(parsed.at("target_probe").at("case_sensitivity").get<std::string>().empty());
    EXPECT_FALSE(parsed.at("target_probe").at("symlink_capability").get<std::string>().empty());
  }
}

TEST(CliTest, ScanTextAndJsonOutputsWork) {
  const std::string target = std::string(DRIFTCHECK_FIXTURES_DIR) + "/cmake_cpp";

  {
    std::ostringstream out;
    std::ostringstream err;
    const int code = dc::cli::run({"driftcheck", "scan", target}, out, err);
    EXPECT_EQ(code, dc::cli::kExitOk);
    EXPECT_TRUE(err.str().empty());
    EXPECT_NE(out.str().find("languages:"), std::string::npos);
    EXPECT_NE(out.str().find("build_systems:"), std::string::npos);
  }

  {
    std::ostringstream out;
    std::ostringstream err;
    const int code = dc::cli::run({"driftcheck", "scan", target, "--format", "json"}, out, err);
    EXPECT_EQ(code, dc::cli::kExitOk);
    EXPECT_TRUE(err.str().empty());

    const auto parsed = nlohmann::json::parse(out.str());
    EXPECT_EQ(parsed.at("schema_version"), "1.0");
    EXPECT_TRUE(parsed.at("diagnostics").is_array());
    EXPECT_TRUE(parsed.at("diagnostics").empty());
    EXPECT_FALSE(parsed.at("discovery").at("languages").empty());
    EXPECT_FALSE(parsed.at("discovery").at("build_systems").empty());
    EXPECT_TRUE(parsed.at("discovery").contains("excluded_directories"));
    EXPECT_EQ(parsed.at("target_probe").at("target_path"),
              parsed.at("discovery").at("target_path"));
  }

  {
    std::ostringstream out;
    std::ostringstream err;
    const int code = dc::cli::run({"driftcheck", "scan", ".", "--format", "json"}, out, err);
    EXPECT_EQ(code, dc::cli::kExitOk);
    const auto parsed = nlohmann::json::parse(out.str());
    EXPECT_NE(parsed.at("target_probe").at("target_path"), ".");
    EXPECT_EQ(parsed.at("target_probe").at("target_path"),
              parsed.at("discovery").at("target_path"));
  }
}

TEST(CliTest, ProbeAndScanReturnExitOneOnMissingDirectory) {
  const std::string missing = std::string(DRIFTCHECK_FIXTURES_DIR) + "/missing_dir_xyz";

  {
    std::ostringstream out;
    std::ostringstream err;
    EXPECT_EQ(dc::cli::run({"driftcheck", "probe", "--path", missing}, out, err),
              dc::cli::kExitRuntimeError);
    EXPECT_FALSE(err.str().empty());
  }

  {
    std::ostringstream out;
    std::ostringstream err;
    EXPECT_EQ(dc::cli::run({"driftcheck", "scan", missing}, out, err), dc::cli::kExitRuntimeError);
    EXPECT_FALSE(err.str().empty());
  }
}

TEST(CliTest, InvalidArgsReturnExitCodeTwo) {
  const std::vector<std::vector<std::string>> bad_invocations = {
      {},
      {"driftcheck"},
      {"driftcheck", "--unknown-flag"},
      {"driftcheck", "nonexistent-subcommand"},
      {"driftcheck", "version", "--format", "yaml"},
      {"driftcheck", "probe", "--format", "xml"},
      {"driftcheck", "scan", ".", "--format", "toml"},
      {"driftcheck", "scan", ".", "--fail-on", "fatal"},
      {"driftcheck", "scan", ".", "--exclude", ""},
  };

  for (const auto& args : bad_invocations) {
    std::ostringstream out;
    std::ostringstream err;
    const int code = dc::cli::run(args, out, err);
    EXPECT_EQ(code, dc::cli::kExitInvalidArgs);
    EXPECT_FALSE(err.str().empty());
  }
}

TEST(CliTest, ScanFailOnReturnsExitCodeThreeAndExcludeFiltersDirectories) {
  ScopedCliTempDir temp("dc_cli_phase2");
  ASSERT_FALSE(temp.path().empty());

  const auto utf8_root = dc::utf8::path_to_utf8(temp.path());
  ASSERT_TRUE(utf8_root.has_value());

  std::filesystem::create_directories(temp.path() / "src");
  std::filesystem::create_directories(temp.path() / "ignored_dir");
  {
    std::ofstream cmake_ofs(temp.path() / "CMakeLists.txt");
    cmake_ofs << "cmake_minimum_required(VERSION 3.25)\nproject(Demo LANGUAGES CXX)\n";
    cmake_ofs << "add_executable(app src/main.cpp)\n";

    std::ofstream main_ofs(temp.path() / "src" / "main.cpp");
    main_ofs << "int main() { return 0; }\n";

    // Warning inside root package.json (DC-PROC-001)
    std::ofstream pkg_ofs(temp.path() / "package.json");
    pkg_ofs << "{ \"name\": \"demo\", \"scripts\": { \"clean\": \"rm -rf dist\" } }\n";

    // Error inside ignored_dir (CRLF .sh -> DC-RT-001)
    std::ofstream sh_ofs(temp.path() / "ignored_dir" / "bad.sh", std::ios::binary);
    sh_ofs << "#!/bin/sh\r\necho bad\n";
  }

  // 1. Without --fail-on, successful scan still exits 0 even with diagnostics.
  {
    std::ostringstream out;
    std::ostringstream err;
    const int code = dc::cli::run({"driftcheck", "scan", utf8_root.value()}, out, err);
    EXPECT_EQ(code, dc::cli::kExitOk);
    EXPECT_TRUE(err.str().empty());
    EXPECT_NE(out.str().find("DC-PROC-001"), std::string::npos);
    EXPECT_NE(out.str().find("DC-RT-001"), std::string::npos);
    EXPECT_NE(out.str().find("remediation:"), std::string::npos);
  }

  // 2. With --exclude ignored_dir, DC-RT-001 (error) is skipped; only DC-PROC-001 (warning) stays.
  //    So --fail-on error exits 0, while --fail-on warning exits 3.
  {
    std::ostringstream out;
    std::ostringstream err;
    const int code = dc::cli::run({"driftcheck", "scan", "--exclude", "ignored_dir", "--fail-on",
                                   "error", "--format", "json", utf8_root.value()},
                                  out, err);
    EXPECT_EQ(code, dc::cli::kExitOk);
    EXPECT_TRUE(err.str().empty());
    const auto parsed = nlohmann::json::parse(out.str());
    EXPECT_EQ(parsed.at("schema_version"), "1.0");
    ASSERT_EQ(parsed.at("diagnostics").size(), 1U);
    EXPECT_EQ(parsed.at("diagnostics")[0].at("rule_id"), "DC-PROC-001");
  }

  {
    std::ostringstream out;
    std::ostringstream err;
    const int code =
        dc::cli::run({"driftcheck", "scan", utf8_root.value(), "--exclude", "ignored_dir",
                      "--exclude", "extra_nonexistent", "--fail-on", "warning", "--format", "json"},
                     out, err);
    EXPECT_EQ(code, dc::cli::kExitThresholdFailed);
    EXPECT_TRUE(err.str().empty());
    const auto parsed = nlohmann::json::parse(out.str());
    ASSERT_EQ(parsed.at("diagnostics").size(), 1U);
    EXPECT_EQ(parsed.at("diagnostics")[0].at("rule_id"), "DC-PROC-001");
  }
}

} // namespace
