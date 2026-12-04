#include "driftcheck/core/version.hpp"

#include <nlohmann/json.hpp>
#include <sstream>
#include <string>
#include <utility>

#ifndef DRIFTCHECK_VERSION
#define DRIFTCHECK_VERSION "0.1.0"
#endif

namespace dc {

std::string_view tool_version() noexcept {
  return DRIFTCHECK_VERSION;
}

Result<VersionReport> collect_version_report() {
  auto host_res = platform::probe_host_info();
  if (!host_res) {
    return Result<VersionReport>::err(std::move(host_res).error());
  }

  VersionReport report;
  report.name = "DriftCheck";
  report.version = std::string(tool_version());
  report.native_abi_version = host_res.value().native_abi_version;
  report.host = std::move(host_res).value();
  return report;
}

std::string format_version_text(const VersionReport& report) {
  std::ostringstream oss;
  oss << report.name << ' ' << report.version << '\n';
  oss << "native_abi: v" << report.native_abi_version << '\n';
  oss << "os: " << platform::to_string_view(report.host.os_family) << ' ' << report.host.os_version
      << '\n';
  oss << "arch: " << platform::to_string_view(report.host.cpu_arch) << " ("
      << report.host.pointer_width_bits << "-bit, "
      << platform::to_string_view(report.host.endianness) << "-endian)" << '\n';
  oss << "cpus: " << report.host.logical_cpu_count << '\n';
  oss << "path_separator: " << report.host.path_separator << '\n';
  return oss.str();
}

std::string format_version_json(const VersionReport& report) {
  std::string sep(1U, report.host.path_separator);
  const nlohmann::json payload = {
      {"name", report.name},
      {"version", report.version},
      {"native_abi_version", report.native_abi_version},
      {"host",
       {{"os_family", platform::to_string_view(report.host.os_family)},
        {"os_version", report.host.os_version},
        {"cpu_arch", platform::to_string_view(report.host.cpu_arch)},
        {"endianness", platform::to_string_view(report.host.endianness)},
        {"pointer_width_bits", report.host.pointer_width_bits},
        {"logical_cpu_count", report.host.logical_cpu_count},
        {"path_separator", sep}}}};

  std::string dumped = payload.dump(2);
  dumped.push_back('\n');
  return dumped;
}

} // namespace dc
