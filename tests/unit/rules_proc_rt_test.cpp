#include "driftcheck/core/utf8.hpp"
#include "driftcheck/diagnostics/diagnostic.hpp"
#include "driftcheck/discovery/discovery.hpp"
#include "driftcheck/platform/fs_probe.hpp"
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

class ScopedRuleRuntimeTempDir {
public:
  explicit ScopedRuleRuntimeTempDir(const std::string& prefix) {
    const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
    const auto sub = dc::utf8::path_from_utf8(prefix + "_" + std::to_string(stamp));
    if (sub) {
      path_ = std::filesystem::temp_directory_path() / sub.value();
      std::filesystem::create_directories(path_);
    }
  }

  ~ScopedRuleRuntimeTempDir() {
    std::error_code ec;
    std::filesystem::remove_all(path_, ec);
  }

  ScopedRuleRuntimeTempDir(const ScopedRuleRuntimeTempDir&) = delete;
  ScopedRuleRuntimeTempDir& operator=(const ScopedRuleRuntimeTempDir&) = delete;

  [[nodiscard]] const std::filesystem::path& path() const noexcept {
    return path_;
  }

private:
  std::filesystem::path path_;
};

[[nodiscard]] dc::discovery::ScannedEntry
make_file_entry(std::string rel_path, std::string parent_dir, std::string name) {
  dc::discovery::ScannedEntry e;
  e.relative_path = std::move(rel_path);
  e.parent_dir = std::move(parent_dir);
  e.name = std::move(name);
  e.kind = dc::discovery::EntryKind::File;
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

TEST(RulesProcTest, DetectsUnguardedShellAssumptionsAndRespectsOsGuards) {
  const std::string gh_tok = std::string("ghp_") + "1234567890abcdef1234";

  dc::rules::RuleContext ctx;
  ctx.entries = {
      make_file_entry("package.json", "", "package.json"),
      make_file_entry("CMakeLists.txt", "", "CMakeLists.txt"),
      make_file_entry(".github/workflows/ci.yml", ".github/workflows", "ci.yml"),
  };

  ctx.virtual_files["package.json"] =
      "{\n"
      "  \"name\": \"proc-test\",\n"
      "  \"scripts\": {\n"
      "    \"safe-clean\": \"rimraf dist\",\n"
      "    \"safe-env\": \"cross-env NODE_ENV=production node app.js\",\n"
      "    \"safe-git\": \"git config --set user.name=ci\",\n"
      "    \"bad-rm\": \"rm -rf dist\",\n"
      "    \"bad-chmod\": \"chmod +x scripts/run.sh\",\n"
      "    \"bad-export\": \"export GITHUB_TOKEN=" +
      gh_tok +
      " && node deploy.js\",\n"
      "    \"bad-script\": \"./scripts/build.sh\",\n"
      "    \"bad-del\": \"del /f dist\",\n"
      "    \"bad-set\": \"set FOO=bar && node app.js\",\n"
      "    \"bad-cmd\": \"cmd /c echo hi\"\n"
      "  }\n"
      "}\n";

  ctx.virtual_files["CMakeLists.txt"] =
      "cmake_minimum_required(VERSION 3.25)\n"
      "execute_process(\n"
      "  COMMAND \"${CMAKE_COMMAND}\" -E\n"
      "          rm -rf \"${CMAKE_BINARY_DIR}/tmp\")\n"
      "if(UNIX)\n"
      "  execute_process(COMMAND chmod +x \"${CMAKE_SOURCE_DIR}/tool.sh\")\n"
      "endif()\n"
      "if(WIN32)\n"
      "  execute_process(COMMAND cmd /c echo win)\n"
      "endif()\n"
      "add_custom_command(OUTPUT out.txt COMMAND rm -rf gen)\n";

  ctx.virtual_files[".github/workflows/ci.yml"] =
      "name: CI\n"
      "on: [push]\n"
      "jobs:\n"
      "  linux-job:\n"
      "    runs-on: ubuntu-24.04\n"
      "    steps:\n"
      "      - run: rm -rf build && chmod +x run.sh && export FOO=1 && ./run.sh\n"
      "  macos-job:\n"
      "    runs-on: macos-15\n"
      "    steps:\n"
      "      - run: ./scripts/package.sh\n"
      "  win-job:\n"
      "    runs-on: windows-2022\n"
      "    steps:\n"
      "      - shell: cmd\n"
      "        run: set FOO=1 && del /f out.txt\n"
      "  cross-matrix:\n"
      "    strategy:\n"
      "      matrix:\n"
      "        os: [ubuntu-latest, windows-latest]\n"
      "    runs-on: ${{ matrix.os }}\n"
      "    steps:\n"
      "      - name: Safe git bash on all runners\n"
      "        shell: bash\n"
      "        run: |\n"
      "          rm -rf out\n"
      "          export MODE=ci\n"
      "          ./scripts/ok.sh\n"
      "      - name: Safe Windows-guarded step\n"
      "        if: runner.os == 'Windows'\n"
      "        shell: cmd\n"
      "        run: cmd /c del /f tmp.txt\n"
      "      - name: Unsafe cross-platform POSIX step\n"
      "        run: chmod +x ./deploy.sh\n"
      "      - name: Unsafe cross-platform Windows cmd shell\n"
      "        shell: cmd\n"
      "        run: echo hello\n";

  const auto engine = dc::rules::RuleEngine::with_default_rules();
  const auto res = engine.evaluate_all(ctx);
  ASSERT_TRUE(res.has_value()) << res.error().format();

  const auto proc001 = filter_by_rule(res.value(), "DC-PROC-001");
  // Expected:
  // package.json: bad-rm, bad-chmod, bad-export, bad-script, bad-del, bad-set, bad-cmd (7)
  // CMakeLists.txt: add_custom_command rm -rf gen (1)
  // ci.yml: Unsafe cross-platform POSIX step (1), Unsafe cross-platform Windows cmd shell (1)
  ASSERT_EQ(proc001.size(), 10U) << dc::reporting::format_scan_text(dc::reporting::ScanReport{
      "1.0", "0.1.0", ctx.host, ctx.target_probe, ctx.discovery, proc001});

  for (const auto& d : proc001) {
    EXPECT_EQ(d.severity(), dc::diagnostics::Severity::Warning);
    EXPECT_EQ(d.confidence(), dc::diagnostics::Confidence::Probable);
    for (const auto& ev : d.evidence()) {
      EXPECT_EQ(ev.detail.find(gh_tok), std::string::npos);
    }
  }
}

TEST(RulesRuntimeTest, DetectsCrlfAndUtf8BomInRuntimeTempScriptsAndCleansUp) {
  ScopedRuleRuntimeTempDir temp("dc_rule_rt");
  ASSERT_FALSE(temp.path().empty());

  const std::string gh_tok = std::string("ghp_") + "1234567890abcdef1234";

  auto write_raw_bytes = [&](const std::string& rel_path, const std::string& raw_bytes) {
    const std::filesystem::path full = temp.path() / dc::utf8::path_from_utf8(rel_path).value();
    std::filesystem::create_directories(full.parent_path());
    std::ofstream ofs(full, std::ios::binary);
    ASSERT_TRUE(ofs.is_open());
    ofs.write(raw_bytes.data(), static_cast<std::streamsize>(raw_bytes.size()));
    ofs.close();
  };

  // True positives:
  // 1. .sh with raw CRLF + embedded secret in offending line
  write_raw_bytes("scripts/crlf.sh", "#!/usr/bin/env bash\nTOKEN=" + gh_tok + "\r\necho ok\n");
  // 2. .bash with UTF-8 BOM + LF
  write_raw_bytes("scripts/bom.bash", "\xEF\xBB\xBF#!/usr/bin/env bash\necho ok\n");
  // 3. Extensionless #! script with CRLF on line 1
  write_raw_bytes("bin/run_task", "#!/bin/sh\r\necho hello\n");
  // 4. Extensionless #! python3 script with BOM
  write_raw_bytes("bin/py_bom", "\xEF\xBB\xBF#!/usr/bin/env python3\nprint('hi')\n");
  // 5. Python #! script with CRLF on line 1
  write_raw_bytes("bin/py_crlf_shebang", "#!/usr/bin/env python3\r\nprint('hi')\n");

  // True negatives:
  // 6. Clean LF .sh
  write_raw_bytes("scripts/clean.sh", "#!/usr/bin/env bash\necho clean\n");
  // 7. Non-shell python #! with LF line 1 and CRLF body
  write_raw_bytes("bin/py_body_crlf", "#!/usr/bin/env python3\nprint('ok')\r\n");
  // 8. Windows batch script with CRLF
  write_raw_bytes("scripts/win.bat", "@echo off\r\necho ok\r\n");
  // 9. Binary blob with NUL byte inside .sh (ignored safely)
  write_raw_bytes("scripts/binary.sh", std::string("#!/bin/sh\0\r\n", 12));

  const auto disc_res = dc::discovery::discover_repository_detailed(temp.path());
  ASSERT_TRUE(disc_res.has_value()) << disc_res.error().format();

  dc::rules::RuleContext ctx;
  ctx.root_path = disc_res.value().resolved_root;
  ctx.discovery = disc_res.value().summary;
  ctx.entries = disc_res.value().entries;

  const auto engine = dc::rules::RuleEngine::with_default_rules();
  const auto res = engine.evaluate_all(ctx);
  ASSERT_TRUE(res.has_value()) << res.error().format();

  const auto rt001 = filter_by_rule(res.value(), "DC-RT-001");
  ASSERT_EQ(rt001.size(), 5U) << dc::reporting::format_scan_text(
      dc::reporting::ScanReport{"1.0", "0.1.0", ctx.host, ctx.target_probe, ctx.discovery, rt001});

  for (const auto& d : rt001) {
    EXPECT_EQ(d.severity(), dc::diagnostics::Severity::Error);
    EXPECT_EQ(d.confidence(), dc::diagnostics::Confidence::Probable);
    for (const auto& ev : d.evidence()) {
      EXPECT_EQ(ev.detail.find(gh_tok), std::string::npos);
    }
  }
}

} // namespace
