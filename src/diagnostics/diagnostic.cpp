#include "driftcheck/diagnostics/diagnostic.hpp"

#include <utility>

namespace dc::diagnostics {

namespace {

[[nodiscard]] Confidence map_static_confidence(StaticConfidence value) noexcept {
  switch (value) {
  case StaticConfidence::Unverified:
    return Confidence::Unverified;
  case StaticConfidence::Potential:
    return Confidence::Potential;
  case StaticConfidence::Probable:
    return Confidence::Probable;
  }
  return Confidence::Unverified;
}

[[nodiscard]] Result<void> validate_common_fields(std::string_view rule_id,
                                                  std::string_view summary) {
  if (rule_id.empty()) {
    return Error::make(ErrorCode::InvalidArgument, "Diagnostic rule_id cannot be empty");
  }
  if (summary.empty()) {
    return Error::make(ErrorCode::InvalidArgument, "Diagnostic summary cannot be empty");
  }
  return Result<void>::ok();
}

[[nodiscard]] Result<void> validate_verified_evidence(const VerifiedEvidence& ev) {
  if (ev.summary.empty()) {
    return Error::make(ErrorCode::InvalidArgument,
                       "VerifiedEvidence summary cannot be empty for confirmed confidence");
  }
  if (ev.probe_or_command.empty()) {
    return Error::make(
        ErrorCode::InvalidArgument,
        "VerifiedEvidence probe_or_command cannot be empty for confirmed confidence");
  }
  return Result<void>::ok();
}

[[nodiscard]] EvidenceItem make_verified_item(VerifiedEvidence ev) {
  std::string detail = ev.probe_or_command;
  if (!ev.detail.empty()) {
    detail += " | ";
    detail += ev.detail;
  }
  return EvidenceItem{.kind = "verified_runtime_evidence",
                      .summary = std::move(ev.summary),
                      .detail = std::move(detail)};
}

} // namespace

Result<Diagnostic> Diagnostic::from_static_finding(StaticDiagnosticSpec spec) {
  auto valid = validate_common_fields(spec.rule_id, spec.summary);
  if (!valid) {
    return Result<Diagnostic>::err(std::move(valid).error());
  }

  Diagnostic diag;
  diag.rule_id_ = std::move(spec.rule_id);
  diag.severity_ = spec.severity;
  diag.category_ = spec.category;
  diag.confidence_ = map_static_confidence(spec.confidence);
  diag.detection_method_ = DetectionMethod::StaticAnalysis;
  diag.summary_ = std::move(spec.summary);
  diag.affected_platforms_ = std::move(spec.affected_platforms);
  diag.source_location_ = std::move(spec.source_location);
  diag.evidence_ = std::move(spec.evidence);
  diag.remediation_ = std::move(spec.remediation);
  diag.reproduction_steps_ = std::move(spec.reproduction_steps);
  return diag;
}

Result<Diagnostic> Diagnostic::from_verified_probe(ProbeDiagnosticSpec spec,
                                                   VerifiedEvidence verified_evidence) {
  auto valid_common = validate_common_fields(spec.rule_id, spec.summary);
  if (!valid_common) {
    return Result<Diagnostic>::err(std::move(valid_common).error());
  }
  if (spec.detection_method == DetectionMethod::StaticAnalysis) {
    return Error::make(
        ErrorCode::InvalidArgument,
        "StaticAnalysis detection_method cannot emit Confirmed diagnostics without verification");
  }
  auto valid_ev = validate_verified_evidence(verified_evidence);
  if (!valid_ev) {
    return Result<Diagnostic>::err(std::move(valid_ev).error());
  }

  Diagnostic diag;
  diag.rule_id_ = std::move(spec.rule_id);
  diag.severity_ = spec.severity;
  diag.category_ = spec.category;
  diag.confidence_ = Confidence::Confirmed;
  diag.detection_method_ = spec.detection_method;
  diag.summary_ = std::move(spec.summary);
  diag.affected_platforms_ = std::move(spec.affected_platforms);
  diag.source_location_ = std::move(spec.source_location);
  diag.evidence_ = std::move(spec.evidence);
  diag.evidence_.push_back(make_verified_item(std::move(verified_evidence)));
  diag.remediation_ = std::move(spec.remediation);
  diag.reproduction_steps_ = std::move(spec.reproduction_steps);
  return diag;
}

Result<Diagnostic> Diagnostic::upgrade_to_confirmed(VerifiedEvidence verified_evidence,
                                                    DetectionMethod method) const {
  if (method == DetectionMethod::StaticAnalysis) {
    return Error::make(ErrorCode::InvalidArgument,
                       "Upgrading diagnostic to Confirmed requires runtime or correlated method");
  }
  auto valid_ev = validate_verified_evidence(verified_evidence);
  if (!valid_ev) {
    return Result<Diagnostic>::err(std::move(valid_ev).error());
  }

  Diagnostic upgraded = *this;
  upgraded.confidence_ = Confidence::Confirmed;
  upgraded.detection_method_ = method;
  upgraded.evidence_.push_back(make_verified_item(std::move(verified_evidence)));
  return upgraded;
}

std::string_view to_string_view(Severity value) noexcept {
  switch (value) {
  case Severity::Info:
    return "info";
  case Severity::Warning:
    return "warning";
  case Severity::Error:
    return "error";
  case Severity::Critical:
    return "critical";
  }
  return "warning";
}

std::string_view to_string_view(Category value) noexcept {
  switch (value) {
  case Category::Filesystem:
    return "filesystem";
  case Category::Process:
    return "process";
  case Category::Runtime:
    return "runtime";
  case Category::Build:
    return "build";
  case Category::Rust:
    return "rust";
  }
  return "filesystem";
}

std::string_view to_string_view(Confidence value) noexcept {
  switch (value) {
  case Confidence::Unverified:
    return "unverified";
  case Confidence::Potential:
    return "potential";
  case Confidence::Probable:
    return "probable";
  case Confidence::Confirmed:
    return "confirmed";
  }
  return "unverified";
}

std::string_view to_string_view(DetectionMethod value) noexcept {
  switch (value) {
  case DetectionMethod::StaticAnalysis:
    return "static_analysis";
  case DetectionMethod::RuntimeProbe:
    return "runtime_probe";
  case DetectionMethod::CorrelatedReproduction:
    return "correlated_reproduction";
  }
  return "static_analysis";
}

} // namespace dc::diagnostics
