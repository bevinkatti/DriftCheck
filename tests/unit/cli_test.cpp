#include "driftcheck/cli/app.hpp"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <sstream>
#include <string>
#include <vector>

namespace {

TEST(CliTest, HelpReturnsExitZeroAndListsVersionCommand) {
  std::ostringstream out;
  std::ostringstream err;
  const int code = dc::cli::run({"driftcheck", "--help"}, out, err);

  EXPECT_EQ(code, dc::cli::kExitOk);
  EXPECT_TRUE(err.str().empty());
  EXPECT_NE(out.str().find("version"), std::string::npos);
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

TEST(CliTest, InvalidArgsReturnExitCodeTwo) {
  const std::vector<std::vector<std::string>> bad_invocations = {
      {},
      {"driftcheck"},
      {"driftcheck", "--unknown-flag"},
      {"driftcheck", "nonexistent-subcommand"},
      {"driftcheck", "version", "--format", "yaml"},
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
