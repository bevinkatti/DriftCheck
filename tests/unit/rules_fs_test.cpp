#include "driftcheck/core/utf8.hpp"
#include "driftcheck/diagnostics/diagnostic.hpp"
#include "driftcheck/discovery/discovery.hpp"
#include "driftcheck/platform/fs_probe.hpp"
#include "driftcheck/platform/host_info.hpp"
#include "driftcheck/reporting/report.hpp"
#include "driftcheck/rules/rule.hpp"
#include "driftcheck/rules/rule_engine.hpp"

#include <chrono>
#include <filesystem>
#include <fstream>
#include <gtest/gtest.h>
#include <string>
#include <system_error>
#include <vector>

namespace {

class ScopedRuleFsTempDir {
public:
  explicit ScopedRuleFsTempDir(const std::string& prefix) {
    const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
    const auto sub = dc::utf8::path_from_utf8(prefix + "_" + std::to_string(stamp));
    if (sub) {
      path_ = std::filesystem::temp_directory_path() / sub.value();
      std::filesystem::create_directories(path_);
    }
  }

  ~ScopedRuleFsTempDir() {
    std::error_code ec;
    std::filesystem::remove_all(path_, ec);
  }

  ScopedRuleFsTempDir(const ScopedRuleFsTempDir&) = delete;
  ScopedRuleFsTempDir& operator=(const ScopedRuleFsTempDir&) = delete;

  [[nodiscard]] const std::filesystem::path& path() const noexcept {
    return path_;
  }

private:
  std::filesystem::path path_;
};

[[nodiscard]] dc::discovery::ScannedEntry make_entry(std::string rel_path, std::string parent_dir,
                                                     std::string name,
                                                     dc::discovery::EntryKind kind,
                                                     std::string symlink_target = {}) {
  dc::discovery::ScannedEntry e;
  e.relative_path = std::move(rel_path);
  e.parent_dir = std::move(parent_dir);
  e.name = std::move(name);
  e.kind = kind;
  e.symlink_target = std::move(symlink_target);
  return e;
}

[[nodiscard]] std::vector<dc::diagnostics::Diagnostic>
filter_by_rule(const std::vector<dc::diagnostics::Diagnostic>& all, std::string_view rule_id) {
  std::vector<dc::diagnostics::Diagnostic> out;
  for (const auto& d : all) {
    if (d.rule_id() == rule_id) {
      out.push_back(d);
    }
  }
  return out;
}

TEST(RulesFsTest, CaseCollisionRuleDetectsSiblingCollisionsAndAllowsCrossDirNames) {
  dc::rules::RuleContext ctx;
  ctx.target_probe.case_sensitivity = dc::platform::CaseSensitivity::Sensitive;
  ctx.entries = {
      make_entry("src/Config.h", "src", "Config.h", dc::discovery::EntryKind::File),
      make_entry("src/config.h", "src", "config.h", dc::discovery::EntryKind::File),
      make_entry("include/Util", "include", "Util", dc::discovery::EntryKind::Directory),
      make_entry("include/util", "include", "util", dc::discovery::EntryKind::File),
      // Different directories with same case-folded name must NOT collide.
      make_entry("tests/readme.md", "tests", "readme.md", dc::discovery::EntryKind::File),
      make_entry("docs/README.md", "docs", "README.md", dc::discovery::EntryKind::File),
      // Duplicate exact entry name should not self-collide.
      make_entry("src/Config.h", "src", "Config.h", dc::discovery::EntryKind::File),
  };

  const auto engine = dc::rules::RuleEngine::with_default_rules();
  const auto res = engine.evaluate_all(ctx);
  ASSERT_TRUE(res.has_value()) << res.error().format();

  const auto fs001 = filter_by_rule(res.value(), "DC-FS-001");
  ASSERT_EQ(fs001.size(), 2U);

  EXPECT_EQ(fs001[0].severity(), dc::diagnostics::Severity::Error);
  EXPECT_EQ(fs001[0].confidence(), dc::diagnostics::Confidence::Probable);
  EXPECT_EQ(fs001[0].detection_method(), dc::diagnostics::DetectionMethod::StaticAnalysis);
  EXPECT_NE(fs001[0].summary().find("Util"), std::string::npos);

  EXPECT_NE(fs001[1].summary().find("Config.h"), std::string::npos);
  EXPECT_NE(fs001[1].summary().find("config.h"), std::string::npos);
}

TEST(RulesFsTest, CaseCollisionRuleWorksOnCaseSensitiveTempDirectoryWhenSupported) {
  ScopedRuleFsTempDir temp("dc_rule_case");
  ASSERT_FALSE(temp.path().empty());

  const auto probe_res = dc::platform::probe_directory(temp.path());
  ASSERT_TRUE(probe_res.has_value()) << probe_res.error().format();
  if (probe_res.value().case_sensitivity != dc::platform::CaseSensitivity::Sensitive) {
    GTEST_SKIP() << "Host temp directory is not case-sensitive";
  }

  std::filesystem::create_directories(temp.path() / "src");
  {
    std::ofstream a(temp.path() / "src" / "Header.hpp");
    a << "// A\n";
    std::ofstream b(temp.path() / "src" / "header.hpp");
    b << "// B\n";
  }

  const auto disc_res = dc::discovery::discover_repository_detailed(temp.path());
  ASSERT_TRUE(disc_res.has_value()) << disc_res.error().format();

  dc::rules::RuleContext ctx;
  ctx.root_path = disc_res.value().resolved_root;
  ctx.target_probe = probe_res.value();
  ctx.discovery = disc_res.value().summary;
  ctx.entries = disc_res.value().entries;

  const auto engine = dc::rules::RuleEngine::with_default_rules();
  const auto res = engine.evaluate_all(ctx);
  ASSERT_TRUE(res.has_value());

  const auto fs001 = filter_by_rule(res.value(), "DC-FS-001");
  ASSERT_EQ(fs001.size(), 1U);
  EXPECT_EQ(fs001[0].confidence(), dc::diagnostics::Confidence::Probable);
}

TEST(RulesFsTest, InvalidWindowsFilenameRuleCatchesForbiddenCharsAndReservedNames) {
  dc::rules::RuleContext ctx;
  ctx.entries = {
      // True positives
      make_entry("data/a:b.txt", "data", "a:b.txt", dc::discovery::EntryKind::File),
      make_entry("data/bad<name>.txt", "data", "bad<name>.txt", dc::discovery::EntryKind::File),
      make_entry("data/pipe|file", "data", "pipe|file", dc::discovery::EntryKind::File),
      make_entry("data/trail_space ", "data", "trail_space ", dc::discovery::EntryKind::File),
      make_entry("data/trail_dot.", "data", "trail_dot.", dc::discovery::EntryKind::File),
      make_entry("CON", "", "CON", dc::discovery::EntryKind::File),
      make_entry("docs/aux.txt", "docs", "aux.txt", dc::discovery::EntryKind::File),
      make_entry("logs/nul.json", "logs", "nul.json", dc::discovery::EntryKind::File),
      make_entry("ports/COM1.log", "ports", "COM1.log", dc::discovery::EntryKind::File),
      make_entry("ports/lpt9", "ports", "lpt9", dc::discovery::EntryKind::Directory),
      // True negatives
      make_entry(".gitignore", "", ".gitignore", dc::discovery::EntryKind::File),
      make_entry(".github", "", ".github", dc::discovery::EntryKind::Directory),
      make_entry("tests/conftest.py", "tests", "conftest.py", dc::discovery::EntryKind::File),
      make_entry("include/auxiliary.hpp", "include", "auxiliary.hpp",
                 dc::discovery::EntryKind::File),
      make_entry("include/null.hpp", "include", "null.hpp", dc::discovery::EntryKind::File),
      make_entry("ports/com10.txt", "ports", "com10.txt", dc::discovery::EntryKind::File),
      make_entry("docs/my.aux.txt", "docs", "my.aux.txt", dc::discovery::EntryKind::File),
  };

  const auto engine = dc::rules::RuleEngine::with_default_rules();
  const auto res = engine.evaluate_all(ctx);
  ASSERT_TRUE(res.has_value()) << res.error().format();

  const auto fs002 = filter_by_rule(res.value(), "DC-FS-002");
  EXPECT_EQ(fs002.size(), 10U);
  for (const auto& d : fs002) {
    EXPECT_EQ(d.severity(), dc::diagnostics::Severity::Error);
    EXPECT_EQ(d.confidence(), dc::diagnostics::Confidence::Probable);
  }
}

#ifndef _WIN32
TEST(RulesFsTest, InvalidWindowsFilenameRuleDetectsRealPosixFiles) {
  ScopedRuleFsTempDir temp("dc_rule_wininvalid");
  ASSERT_FALSE(temp.path().empty());

  {
    std::ofstream colon_f(temp.path() / "a:b.txt");
    colon_f << "x\n";
    std::ofstream aux_f(temp.path() / "aux.txt");
    aux_f << "y\n";
  }

  const auto disc_res = dc::discovery::discover_repository_detailed(temp.path());
  ASSERT_TRUE(disc_res.has_value());

  dc::rules::RuleContext ctx;
  ctx.root_path = disc_res.value().resolved_root;
  ctx.discovery = disc_res.value().summary;
  ctx.entries = disc_res.value().entries;

  const auto engine = dc::rules::RuleEngine::with_default_rules();
  const auto res = engine.evaluate_all(ctx);
  ASSERT_TRUE(res.has_value());

  const auto fs002 = filter_by_rule(res.value(), "DC-FS-002");
  EXPECT_EQ(fs002.size(), 2U);
}
#endif

TEST(RulesFsTest, HostPathsRuleDetectsHardcodedPathsAndGuardsRegexCommentsUrlsAndWinBlocks) {
  const std::string gh_tok = std::string("ghp_") + "1234567890abcdef1234";

  dc::rules::RuleContext ctx;
  ctx.entries = {
      make_entry("CMakeLists.txt", "", "CMakeLists.txt", dc::discovery::EntryKind::File),
      make_entry("Makefile", "", "Makefile", dc::discovery::EntryKind::File),
      make_entry("package.json", "", "package.json", dc::discovery::EntryKind::File),
      make_entry("pyproject.toml", "", "pyproject.toml", dc::discovery::EntryKind::File),
      make_entry(".github/workflows/ci.yml", ".github/workflows", "ci.yml",
                 dc::discovery::EntryKind::File),
  };

  ctx.virtual_files["CMakeLists.txt"] =
      "# Comment mentioning /Users/alice/ignored and C:\\ignored\\path\n"
      "#[[ Bracket comment with /home/bob/ignored and src\\ignored.cpp ]]\n"
      "cmake_minimum_required(VERSION 3.25)\n"
      "set(URL \"https://example.com/Users/alice/docs\")\n"
      "set(RE \"^src\\\\d+\\\\.cpp$\")\n"
      "set(MSG \"hello\\nworld\")\n"
      "add_executable(app \\\n"
      "  src/main.cpp)\n"
      "if(WIN32)\n"
      "  set(WIN_SDK \"C:\\\\Program Files\\\\SDK\\\\inc\")\n"
      "  add_library(plat src\\win\\impl.cpp)\n"
      "endif()\n"
      "include_directories(/Users/alice/dev/include)\n"
      "add_library(bad src\\helper.cpp)\n";

  ctx.virtual_files["Makefile"] = "# /home/bob/ignored\n"
                                  "ifeq ($(OS),Windows_NT)\n"
                                  "OUT = build\\app.exe\n"
                                  "endif\n"
                                  "INC = -I/home/bob/sdk/include\n";

  ctx.virtual_files["package.json"] =
      "{\n"
      "  \"name\": \"demo\",\n"
      "  \"description\": \"See https://example.com/home/user\",\n"
      "  \"jest\": { \"testRegex\": \"\\\\d+\\\\.ts$\" },\n"
      "  \"scripts\": {\n"
      "    \"clean-printf\": \"node -e \\\"console.log('hello\\\\nworld')\\\"\",\n"
      "    \"build\": \"node scripts\\\\build.js\",\n"
      "    \"leak\": \"curl -H 'Authorization: Bearer secret_token_value_123' /Users/alice/out\"\n"
      "  }\n"
      "}\n";

  ctx.virtual_files["pyproject.toml"] = "[tool.sample]\n"
                                        "docs = \"https://docs.example.com/home/intro\"\n"
                                        "local_sdk = \"C:/dev/python_sdk\"\n";

  ctx.virtual_files[".github/workflows/ci.yml"] =
      "name: CI\n"
      "on: [push]\n"
      "jobs:\n"
      "  win-only:\n"
      "    runs-on: windows-2022\n"
      "    steps:\n"
      "      - run: build\\Release\\app.exe\n"
      "  linux-ok:\n"
      "    runs-on: ubuntu-24.04\n"
      "    steps:\n"
      "      - run: find src -type f \\( -name '*.cpp' \\)\n"
      "      - run: echo '[/\\\\]'\n"
      "  cross:\n"
      "    runs-on: ${{ matrix.os }}\n"
      "    steps:\n"
      "      - if: runner.os == 'Windows'\n"
      "        run: C:\\tools\\vcpkg\\vcpkg.exe\n"
      "      - run: echo " +
      gh_tok + " && copy C:\\Users\\dev\\secret.txt out\n";

  const auto engine = dc::rules::RuleEngine::with_default_rules();
  const auto res = engine.evaluate_all(ctx);
  ASSERT_TRUE(res.has_value()) << res.error().format();

  const auto fs003 = filter_by_rule(res.value(), "DC-FS-003");
  // Expected matches:
  // 1. CMakeLists.txt: /Users/alice/dev/include
  // 2. CMakeLists.txt: src\helper.cpp
  // 3. Makefile: /home/bob/sdk/include
  // 4. package.json: scripts\build.js
  // 5. package.json: /Users/alice/out (with Bearer token redacted!)
  // 6. pyproject.toml: C:/dev/python_sdk
  // 7. ci.yml: C:\Users\dev\secret.txt (with ghp_ token redacted!)
  ASSERT_EQ(fs003.size(), 7U) << dc::reporting::format_scan_text(
      dc::reporting::ScanReport{"1.0", "0.1.0", ctx.host, ctx.target_probe, ctx.discovery, fs003});

  // Ensure secrets are redacted in both Diagnostic objects and serialized JSON.
  for (const auto& d : fs003) {
    EXPECT_LE(static_cast<int>(d.confidence()),
              static_cast<int>(dc::diagnostics::Confidence::Probable));
    for (const auto& ev : d.evidence()) {
      EXPECT_EQ(ev.detail.find(gh_tok), std::string::npos);
      EXPECT_EQ(ev.detail.find("secret_token_value_123"), std::string::npos);
    }
    const std::string json_out = dc::reporting::format_diagnostic_json(d);
    EXPECT_EQ(json_out.find(gh_tok), std::string::npos);
    EXPECT_EQ(json_out.find("secret_token_value_123"), std::string::npos);
  }
}

TEST(RulesFsTest, SymlinkRuleCorrelatesWithUnsupportedHostProbeToReachConfirmed) {
  const auto engine = dc::rules::RuleEngine::with_default_rules();

  // Case 1: Host supports symlinks -> static Probable Warning.
  {
    dc::rules::RuleContext ctx;
    ctx.target_probe.symlink_capability = dc::platform::SymlinkCapability::Supported;
    ctx.entries = {
        make_entry("scripts/latest", "scripts", "latest", dc::discovery::EntryKind::Symlink,
                   "v2/run.sh"),
    };
    const auto res = engine.evaluate_all(ctx);
    ASSERT_TRUE(res.has_value());
    const auto fs004 = filter_by_rule(res.value(), "DC-FS-004");
    ASSERT_EQ(fs004.size(), 1U);
    EXPECT_EQ(fs004[0].severity(), dc::diagnostics::Severity::Warning);
    EXPECT_EQ(fs004[0].confidence(), dc::diagnostics::Confidence::Probable);
    EXPECT_EQ(fs004[0].detection_method(), dc::diagnostics::DetectionMethod::StaticAnalysis);
  }

  // Case 2: Host symlink_capability == Unsupported -> upgraded to Confirmed Error with evidence.
  {
    dc::rules::RuleContext ctx;
    ctx.target_probe.symlink_capability = dc::platform::SymlinkCapability::Unsupported;
    ctx.target_probe.symlink_probe_os_error = 1314U;
    ctx.entries = {
        make_entry("scripts/latest", "scripts", "latest", dc::discovery::EntryKind::Symlink,
                   "v2/run.sh"),
    };
    const auto res = engine.evaluate_all(ctx);
    ASSERT_TRUE(res.has_value());
    const auto fs004 = filter_by_rule(res.value(), "DC-FS-004");
    ASSERT_EQ(fs004.size(), 1U);
    EXPECT_EQ(fs004[0].severity(), dc::diagnostics::Severity::Error);
    EXPECT_EQ(fs004[0].confidence(), dc::diagnostics::Confidence::Confirmed);
    EXPECT_EQ(fs004[0].detection_method(),
              dc::diagnostics::DetectionMethod::CorrelatedReproduction);
    bool saw_verified = false;
    for (const auto& ev : fs004[0].evidence()) {
      if (ev.kind == "verified_runtime_evidence") {
        saw_verified = true;
        EXPECT_NE(ev.detail.find("dc_probe_symlink_capability"), std::string::npos);
        EXPECT_NE(ev.detail.find("1314"), std::string::npos);
      }
    }
    EXPECT_TRUE(saw_verified);
  }
}

TEST(RulesFsTest, SymlinkRuleDetectsRealSymlinkWithoutFollowingCycles) {
  ScopedRuleFsTempDir temp("dc_rule_symlink");
  ASSERT_FALSE(temp.path().empty());

  const auto probe_res = dc::platform::probe_directory(temp.path());
  ASSERT_TRUE(probe_res.has_value());
  if (probe_res.value().symlink_capability != dc::platform::SymlinkCapability::Supported) {
    GTEST_SKIP() << "Symlink creation not supported/privileged on this host directory";
  }

  std::filesystem::create_directories(temp.path() / "sub");
  std::error_code ec;
  std::filesystem::create_directory_symlink(temp.path(), temp.path() / "sub" / "loop", ec);
  ASSERT_FALSE(ec) << ec.message();

  const auto disc_res = dc::discovery::discover_repository_detailed(temp.path());
  ASSERT_TRUE(disc_res.has_value());

  dc::rules::RuleContext ctx;
  ctx.root_path = disc_res.value().resolved_root;
  ctx.target_probe = probe_res.value();
  ctx.discovery = disc_res.value().summary;
  ctx.entries = disc_res.value().entries;

  const auto engine = dc::rules::RuleEngine::with_default_rules();
  const auto res = engine.evaluate_all(ctx);
  ASSERT_TRUE(res.has_value());

  const auto fs004 = filter_by_rule(res.value(), "DC-FS-004");
  ASSERT_EQ(fs004.size(), 1U);
  EXPECT_EQ(fs004[0].source_location()->file, "sub/loop");
}

} // namespace
