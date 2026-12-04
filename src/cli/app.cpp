#include "driftcheck/cli/app.hpp"

#include "driftcheck/core/version.hpp"

#include <CLI/CLI.hpp>
#include <ostream>
#include <string>
#include <vector>

namespace dc::cli {

int run(const std::vector<std::string>& args, std::ostream& out, std::ostream& err) {
  if (args.empty()) {
    err << "error: missing argv[0] program name\n";
    return kExitInvalidArgs;
  }

  CLI::App app{"DriftCheck - Local-first cross-platform portability diagnostics", "driftcheck"};
  app.require_subcommand(1);

  std::string format = "text";
  CLI::App* version_cmd = app.add_subcommand("version", "Print DriftCheck version and host info");
  version_cmd->add_option("--format", format, "Output format (text or json)")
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

  err << "error: no valid command executed\n";
  return kExitInvalidArgs;
}

} // namespace dc::cli
