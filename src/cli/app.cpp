#include "driftcheck/cli/app.hpp"

#include "driftcheck/core/utf8.hpp"
#include "driftcheck/core/version.hpp"
#include "driftcheck/discovery/discovery.hpp"
#include "driftcheck/platform/fs_probe.hpp"
#include "driftcheck/platform/host_info.hpp"
#include "driftcheck/reporting/report.hpp"

#include <CLI/CLI.hpp>
#include <ostream>
#include <string>
#include <utility>
#include <vector>

namespace dc::cli {

namespace {

[[nodiscard]] int execute_version(const std::string& format, std::ostream& out, std::ostream& err) {
  auto report_res = dc::collect_version_report();
  if (!report_res) {
    err << "error: " << report_res.error().format() << '\n';
    return kExitRuntimeError;
  }

  if (format == "json") {
    out << dc::format_version_json(report_res.value());
  } else {
    out << dc::format_version_text(report_res.value());
  }
  return kExitOk;
}

[[nodiscard]] int execute_probe(const std::string& target_utf8, const std::string& format,
                                std::ostream& out, std::ostream& err) {
  auto path_res = dc::utf8::path_from_utf8(target_utf8);
  if (!path_res) {
    err << "error: " << path_res.error().format() << '\n';
    return kExitInvalidArgs;
  }

  auto host_res = dc::platform::probe_host_info();
  if (!host_res) {
    err << "error: " << host_res.error().format() << '\n';
    return kExitRuntimeError;
  }

  auto dir_res = dc::platform::probe_directory(path_res.value());
  if (!dir_res) {
    err << "error: " << dir_res.error().format() << '\n';
    return kExitRuntimeError;
  }

  dc::reporting::ProbeReport report;
  report.tool_version = std::string(dc::tool_version());
  report.host = std::move(host_res).value();
  report.target_probe = std::move(dir_res).value();

  if (format == "json") {
    out << dc::reporting::format_probe_json(report);
  } else {
    out << dc::reporting::format_probe_text(report);
  }
  return kExitOk;
}

[[nodiscard]] int execute_scan(const std::string& target_utf8, const std::string& format,
                               std::ostream& out, std::ostream& err) {
  auto path_res = dc::utf8::path_from_utf8(target_utf8);
  if (!path_res) {
    err << "error: " << path_res.error().format() << '\n';
    return kExitInvalidArgs;
  }

  auto host_res = dc::platform::probe_host_info();
  if (!host_res) {
    err << "error: " << host_res.error().format() << '\n';
    return kExitRuntimeError;
  }

  auto discovery_res = dc::discovery::discover_repository(path_res.value());
  if (!discovery_res) {
    err << "error: " << discovery_res.error().format() << '\n';
    return kExitRuntimeError;
  }

  auto dir_res = dc::platform::probe_directory(path_res.value());
  if (!dir_res) {
    err << "error: " << dir_res.error().format() << '\n';
    return kExitRuntimeError;
  }

  dc::reporting::ScanReport report;
  report.tool_version = std::string(dc::tool_version());
  report.host = std::move(host_res).value();
  report.target_probe = std::move(dir_res).value();
  report.discovery = std::move(discovery_res).value();

  if (format == "json") {
    out << dc::reporting::format_scan_json(report);
  } else {
    out << dc::reporting::format_scan_text(report);
  }
  return kExitOk;
}

} // namespace

int run(const std::vector<std::string>& args, std::ostream& out, std::ostream& err) {
  if (args.empty()) {
    err << "error: missing argv[0] program name\n";
    return kExitInvalidArgs;
  }

  CLI::App app{"DriftCheck - Local-first cross-platform portability diagnostics", "driftcheck"};
  app.require_subcommand(1);

  std::string version_format = "text";
  CLI::App* version_cmd = app.add_subcommand("version", "Print DriftCheck version and host info");
  version_cmd->add_option("--format", version_format, "Output format (text or json)")
      ->check(CLI::IsMember({"text", "json"}))
      ->capture_default_str();

  std::string probe_path = ".";
  std::string probe_format = "text";
  CLI::App* probe_cmd =
      app.add_subcommand("probe", "Probe host and per-directory filesystem capabilities");
  probe_cmd->add_option("--path", probe_path, "Target directory to probe")->capture_default_str();
  probe_cmd->add_option("--format", probe_format, "Output format (text or json)")
      ->check(CLI::IsMember({"text", "json"}))
      ->capture_default_str();

  std::string scan_path = ".";
  std::string scan_format = "text";
  CLI::App* scan_cmd =
      app.add_subcommand("scan", "Passively discover repository layout and probe target directory");
  scan_cmd->add_option("path", scan_path, "Target repository directory")->capture_default_str();
  scan_cmd->add_option("--format", scan_format, "Output format (text or json)")
      ->check(CLI::IsMember({"text", "json"}))
      ->capture_default_str();

  std::vector<const char*> argv_ptrs;
  argv_ptrs.reserve(args.size());
  for (const std::string& arg : args) {
    argv_ptrs.push_back(arg.c_str());
  }

  try {
    app.parse(static_cast<int>(argv_ptrs.size()), argv_ptrs.data());
  } catch (const CLI::CallForHelp& e) {
    static_cast<void>(app.exit(e, out, err));
    return kExitOk;
  } catch (const CLI::CallForAllHelp& e) {
    static_cast<void>(app.exit(e, out, err));
    return kExitOk;
  } catch (const CLI::ParseError& e) {
    static_cast<void>(app.exit(e, out, err));
    return kExitInvalidArgs;
  }

  if (version_cmd->parsed()) {
    return execute_version(version_format, out, err);
  }
  if (probe_cmd->parsed()) {
    return execute_probe(probe_path, probe_format, out, err);
  }
  if (scan_cmd->parsed()) {
    return execute_scan(scan_path, scan_format, out, err);
  }

  err << "error: no valid command executed\n";
  return kExitInvalidArgs;
}

} // namespace dc::cli
