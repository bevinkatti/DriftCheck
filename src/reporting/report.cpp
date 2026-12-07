#include "driftcheck/reporting/report.hpp"

#include "driftcheck/core/redact.hpp"

#include <nlohmann/json.hpp>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace dc::reporting {

namespace {

[[nodiscard]] nlohmann::json host_to_json(const platform::HostInfo& host) {
  const std::string sep(1U, host.path_separator);
  return nlohmann::json{{"os_family", platform::to_string_view(host.os_family)},
                        {"os_version", dc::redact::redact_text(host.os_version)},
                        {"cpu_arch", platform::to_string_view(host.cpu_arch)},
                        {"endianness", platform::to_string_view(host.endianness)},
                        {"pointer_width_bits", host.pointer_width_bits},
                        {"logical_cpu_count", host.logical_cpu_count},
                        {"path_separator", sep}};
}

[[nodiscard]] nlohmann::json dir_probe_to_json(const platform::DirectoryProbeResult& probe) {
  return nlohmann::json{{"target_path", dc::redact::redact_text(probe.target_path)},
                        {"case_sensitivity", platform::to_string_view(probe.case_sensitivity)},
                        {"symlink_capability", platform::to_string_view(probe.symlink_capability)},
                        {"case_probe_os_error", probe.case_probe_os_error},
                        {"symlink_probe_os_error", probe.symlink_probe_os_error}};
}

[[nodiscard]] std::vector<std::string> redact_list(const std::vector<std::string>& items) {
  std::vector<std::string> out;
  out.reserve(items.size());
  for (const auto& item : items) {
    out.push_back(dc::redact::redact_text(item));
  }
  return out;
}

[[nodiscard]] nlohmann::json diagnostic_to_json_obj(const diagnostics::Diagnostic& diag) {
  nlohmann::json evidence_arr = nlohmann::json::array();
  for (const auto& item : diag.evidence()) {
    evidence_arr.push_back({{"kind", dc::redact::redact_text(item.kind)},
                            {"summary", dc::redact::redact_text(item.summary)},
                            {"detail", dc::redact::redact_text(item.detail)}});
  }

  nlohmann::json source_loc = nullptr;
  const auto& opt_loc = diag.source_location();
  if (opt_loc.has_value()) {
    const auto& loc = opt_loc.value();
    source_loc = nlohmann::json{
        {"file", dc::redact::redact_text(loc.file)}, {"line", loc.line}, {"column", loc.column}};
  }

  return nlohmann::json{{"rule_id", diag.rule_id()},
                        {"severity", diagnostics::to_string_view(diag.severity())},
                        {"category", diagnostics::to_string_view(diag.category())},
                        {"confidence", diagnostics::to_string_view(diag.confidence())},
                        {"detection_method", diagnostics::to_string_view(diag.detection_method())},
                        {"summary", dc::redact::redact_text(diag.summary())},
                        {"affected_platforms", redact_list(diag.affected_platforms())},
                        {"source_location", std::move(source_loc)},
                        {"evidence", std::move(evidence_arr)},
                        {"remediation", dc::redact::redact_text(diag.remediation())},
                        {"reproduction_steps", redact_list(diag.reproduction_steps())}};
}

void append_csv_line(std::ostringstream& oss, std::string_view label,
                     const std::vector<std::string>& values) {
  oss << label << ": ";
  if (values.empty()) {
    oss << "none\n";
    return;
  }
  for (std::size_t i = 0; i < values.size(); ++i) {
    if (i > 0U) {
      oss << ", ";
    }
    oss << dc::redact::redact_text(values[i]);
  }
  oss << '\n';
}

} // namespace

std::string format_diagnostic_json(const diagnostics::Diagnostic& diag) {
  std::string out = diagnostic_to_json_obj(diag).dump(2);
  out.push_back('\n');
  return out;
}

std::string format_probe_text(const ProbeReport& report) {
  std::ostringstream oss;
  oss << "DriftCheck Probe " << report.tool_version << '\n';
  oss << "target_path: " << dc::redact::redact_text(report.target_probe.target_path) << '\n';
  oss << "os: " << platform::to_string_view(report.host.os_family) << ' '
      << dc::redact::redact_text(report.host.os_version) << '\n';
  oss << "arch: " << platform::to_string_view(report.host.cpu_arch) << " ("
      << report.host.pointer_width_bits << "-bit, "
      << platform::to_string_view(report.host.endianness) << "-endian)" << '\n';
  oss << "cpus: " << report.host.logical_cpu_count << '\n';
  oss << "path_separator: " << report.host.path_separator << '\n';
  oss << "case_sensitivity: " << platform::to_string_view(report.target_probe.case_sensitivity)
      << '\n';
  oss << "symlink_capability: " << platform::to_string_view(report.target_probe.symlink_capability)
      << '\n';
  return oss.str();
}

std::string format_probe_json(const ProbeReport& report) {
  const nlohmann::json payload = {{"schema_version", report.schema_version},
                                  {"tool_version", report.tool_version},
                                  {"native_abi_version", report.host.native_abi_version},
                                  {"host", host_to_json(report.host)},
                                  {"target_probe", dir_probe_to_json(report.target_probe)}};
  std::string out = payload.dump(2);
  out.push_back('\n');
  return out;
}

std::string format_scan_text(const ScanReport& report) {
  std::ostringstream oss;
  oss << "DriftCheck Scan " << report.tool_version << '\n';
  oss << "target_path: " << dc::redact::redact_text(report.discovery.target_path) << '\n';
  oss << "repo_root: " << dc::redact::redact_text(report.discovery.repo_root) << '\n';
  oss << "git_repo: " << (report.discovery.git_repo_detected ? "yes" : "no") << '\n';
  oss << "host: " << platform::to_string_view(report.host.os_family) << ' '
      << dc::redact::redact_text(report.host.os_version) << " ("
      << platform::to_string_view(report.host.cpu_arch) << ")\n";
  oss << "case_sensitivity: " << platform::to_string_view(report.target_probe.case_sensitivity)
      << '\n';
  oss << "symlink_capability: " << platform::to_string_view(report.target_probe.symlink_capability)
      << '\n';
  append_csv_line(oss, "languages", report.discovery.languages);
  append_csv_line(oss, "build_systems", report.discovery.build_systems);
  append_csv_line(oss, "manifests", report.discovery.manifests);
  append_csv_line(oss, "test_frameworks", report.discovery.test_frameworks);
  append_csv_line(oss, "ci_configs", report.discovery.ci_configs);
  oss << "counts: files=" << report.discovery.files_scanned
      << ", dirs=" << report.discovery.directories_scanned
      << ", excluded_dirs=" << report.discovery.excluded_directories
      << ", symlinks_skipped=" << report.discovery.symlinks_skipped
      << ", unreadable=" << report.discovery.unreadable_entries << '\n';
  oss << "diagnostics: " << report.diagnostics.size() << '\n';
  for (std::size_t i = 0; i < report.diagnostics.size(); ++i) {
    const diagnostics::Diagnostic& diag = report.diagnostics[i];
    oss << "  [" << (i + 1U) << "] " << diag.rule_id() << " ["
        << diagnostics::to_string_view(diag.severity()) << "] ["
        << diagnostics::to_string_view(diag.confidence()) << "] ";
    const auto& opt_loc = diag.source_location();
    if (opt_loc.has_value()) {
      oss << dc::redact::redact_text(opt_loc->file);
      if (opt_loc->line > 0U) {
        oss << ':' << opt_loc->line;
      }
    } else {
      oss << "(repository)";
    }
    oss << '\n';
    oss << "      summary: " << dc::redact::redact_text(diag.summary()) << '\n';
    if (!diag.evidence().empty()) {
      const diagnostics::EvidenceItem& primary_ev = diag.evidence().front();
      oss << "      evidence: " << dc::redact::redact_text(primary_ev.summary);
      if (!primary_ev.detail.empty()) {
        oss << " (" << dc::redact::redact_text(primary_ev.detail) << ')';
      }
      oss << '\n';
    }
    if (!diag.remediation().empty()) {
      oss << "      remediation: " << dc::redact::redact_text(diag.remediation()) << '\n';
    }
  }
  if (!report.discovery.warnings.empty()) {
    append_csv_line(oss, "warnings", report.discovery.warnings);
  }
  return oss.str();
}

std::string format_scan_json(const ScanReport& report) {
  nlohmann::json diag_arr = nlohmann::json::array();
  for (const auto& diag : report.diagnostics) {
    diag_arr.push_back(diagnostic_to_json_obj(diag));
  }

  const nlohmann::json discovery_json = {
      {"target_path", dc::redact::redact_text(report.discovery.target_path)},
      {"repo_root", dc::redact::redact_text(report.discovery.repo_root)},
      {"git_repo_detected", report.discovery.git_repo_detected},
      {"languages", redact_list(report.discovery.languages)},
      {"build_systems", redact_list(report.discovery.build_systems)},
      {"manifests", redact_list(report.discovery.manifests)},
      {"test_frameworks", redact_list(report.discovery.test_frameworks)},
      {"ci_configs", redact_list(report.discovery.ci_configs)},
      {"warnings", redact_list(report.discovery.warnings)},
      {"files_scanned", report.discovery.files_scanned},
      {"directories_scanned", report.discovery.directories_scanned},
      {"excluded_directories", report.discovery.excluded_directories},
      {"symlinks_skipped", report.discovery.symlinks_skipped},
      {"unreadable_entries", report.discovery.unreadable_entries}};

  const nlohmann::json payload = {{"schema_version", report.schema_version},
                                  {"tool_version", report.tool_version},
                                  {"native_abi_version", report.host.native_abi_version},
                                  {"host", host_to_json(report.host)},
                                  {"target_probe", dir_probe_to_json(report.target_probe)},
                                  {"discovery", discovery_json},
                                  {"diagnostics", std::move(diag_arr)}};
  std::string out = payload.dump(2);
  out.push_back('\n');
  return out;
}

} // namespace dc::reporting
