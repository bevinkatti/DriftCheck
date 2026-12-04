#include "driftcheck/cli/app.hpp"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <sstream>
#include <string>
#include <vector>

#ifndef DRIFTCHECK_FIXTURES_DIR
#error "DRIFTCHECK_FIXTURES_DIR must be defined by CMakeLists.txt"
#endif

namespace {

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
  };

  for (const auto& args : bad_invocations) {
    std::ostringstream out;
    std::ostringstream err;
    const int code = dc::cli::run(args, out, err);
    EXPECT_EQ(code, dc::cli::kExitInvalidArgs);
    EXPECT_FALSE(err.str().empty());
  }
}

} // namespace
