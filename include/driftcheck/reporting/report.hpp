#ifndef DRIFTCHECK_REPORTING_REPORT_HPP
#define DRIFTCHECK_REPORTING_REPORT_HPP

#include "driftcheck/diagnostics/diagnostic.hpp"
#include "driftcheck/discovery/discovery.hpp"
#include "driftcheck/platform/fs_probe.hpp"
#include "driftcheck/platform/host_info.hpp"

#include <string>
#include <vector>

namespace dc::reporting {

struct ProbeReport {
  std::string schema_version{"1.0"};
  std::string tool_version;
  platform::HostInfo host;
  platform::DirectoryProbeResult target_probe;
};

struct ScanReport {
  std::string schema_version{"1.0"};
  std::string tool_version;
  platform::HostInfo host;
  platform::DirectoryProbeResult target_probe;
  discovery::DiscoverySummary discovery;
  std::vector<diagnostics::Diagnostic> diagnostics;
};

[[nodiscard]] std::string format_diagnostic_json(const diagnostics::Diagnostic& diag);

[[nodiscard]] std::string format_probe_text(const ProbeReport& report);
[[nodiscard]] std::string format_probe_json(const ProbeReport& report);

[[nodiscard]] std::string format_scan_text(const ScanReport& report);
[[nodiscard]] std::string format_scan_json(const ScanReport& report);

} // namespace dc::reporting

#endif // DRIFTCHECK_REPORTING_REPORT_HPP
