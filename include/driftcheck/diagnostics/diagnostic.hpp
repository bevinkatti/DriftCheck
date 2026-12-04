#ifndef DRIFTCHECK_DIAGNOSTICS_DIAGNOSTIC_HPP
#define DRIFTCHECK_DIAGNOSTICS_DIAGNOSTIC_HPP

#include "driftcheck/core/result.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace dc::diagnostics {

enum class Severity : std::uint8_t { Info, Warning, Error, Critical };

enum class Category : std::uint8_t { Filesystem, Process, Runtime, Build, Rust };

enum class Confidence : std::uint8_t { Unverified, Potential, Probable, Confirmed };

/**
 * Compile-time bounded confidence for static analysis rules.
 * `Confirmed` is intentionally omitted so static producers cannot forge
 * confirmed diagnostics.
 */
enum class StaticConfidence : std::uint8_t { Unverified, Potential, Probable };

enum class DetectionMethod : std::uint8_t { StaticAnalysis, RuntimeProbe, CorrelatedReproduction };

struct SourceLocation {
  std::string file;
  std::uint32_t line{0};
  std::uint32_t column{0};

  [[nodiscard]] friend bool operator==(const SourceLocation& lhs,
                                       const SourceLocation& rhs) noexcept = default;
};

struct EvidenceItem {
  std::string kind;
  std::string summary;
  std::string detail;

  [[nodiscard]] friend bool operator==(const EvidenceItem& lhs,
                                       const EvidenceItem& rhs) noexcept = default;
};

/**
 * Runtime probe or reproduction proof required to emit or upgrade a diagnostic
 * to `Confidence::Confirmed`.
 */
struct VerifiedEvidence {
  std::string summary;
  std::string probe_or_command;
  std::string detail;
};

struct StaticDiagnosticSpec {
  std::string rule_id;
  Severity severity{Severity::Warning};
  Category category{Category::Filesystem};
  StaticConfidence confidence{StaticConfidence::Potential};
  std::string summary;
  std::vector<std::string> affected_platforms;
  std::optional<SourceLocation> source_location;
  std::vector<EvidenceItem> evidence;
  std::string remediation;
  std::vector<std::string> reproduction_steps;
};

struct ProbeDiagnosticSpec {
  std::string rule_id;
  Severity severity{Severity::Warning};
  Category category{Category::Filesystem};
  DetectionMethod detection_method{DetectionMethod::RuntimeProbe};
  std::string summary;
  std::vector<std::string> affected_platforms;
  std::optional<SourceLocation> source_location;
  std::vector<EvidenceItem> evidence;
  std::string remediation;
  std::vector<std::string> reproduction_steps;
};

/**
 * Immutable-invariant portability diagnostic record.
 * Static findings are capped at `Confidence::Probable`; `Confidence::Confirmed`
 * requires verified runtime probe or reproduction evidence.
 */
class Diagnostic {
public:
  [[nodiscard]] static Result<Diagnostic> from_static_finding(StaticDiagnosticSpec spec);

  [[nodiscard]] static Result<Diagnostic> from_verified_probe(ProbeDiagnosticSpec spec,
                                                              VerifiedEvidence verified_evidence);

  [[nodiscard]] Result<Diagnostic>
  upgrade_to_confirmed(VerifiedEvidence verified_evidence,
                       DetectionMethod method = DetectionMethod::CorrelatedReproduction) const;

  [[nodiscard]] const std::string& rule_id() const noexcept {
    return rule_id_;
  }
  [[nodiscard]] Severity severity() const noexcept {
    return severity_;
  }
  [[nodiscard]] Category category() const noexcept {
    return category_;
  }
  [[nodiscard]] Confidence confidence() const noexcept {
    return confidence_;
  }
  [[nodiscard]] DetectionMethod detection_method() const noexcept {
    return detection_method_;
  }
  [[nodiscard]] const std::string& summary() const noexcept {
    return summary_;
  }
  [[nodiscard]] const std::vector<std::string>& affected_platforms() const noexcept {
    return affected_platforms_;
  }
  [[nodiscard]] const std::optional<SourceLocation>& source_location() const noexcept {
    return source_location_;
  }
  [[nodiscard]] const std::vector<EvidenceItem>& evidence() const noexcept {
    return evidence_;
  }
  [[nodiscard]] const std::string& remediation() const noexcept {
    return remediation_;
  }
  [[nodiscard]] const std::vector<std::string>& reproduction_steps() const noexcept {
    return reproduction_steps_;
  }

private:
  Diagnostic() = default;

  std::string rule_id_;
  Severity severity_{Severity::Warning};
  Category category_{Category::Filesystem};
  Confidence confidence_{Confidence::Unverified};
  DetectionMethod detection_method_{DetectionMethod::StaticAnalysis};
  std::string summary_;
  std::vector<std::string> affected_platforms_;
  std::optional<SourceLocation> source_location_;
  std::vector<EvidenceItem> evidence_;
  std::string remediation_;
  std::vector<std::string> reproduction_steps_;
};

[[nodiscard]] std::string_view to_string_view(Severity value) noexcept;
[[nodiscard]] std::string_view to_string_view(Category value) noexcept;
[[nodiscard]] std::string_view to_string_view(Confidence value) noexcept;
[[nodiscard]] std::string_view to_string_view(DetectionMethod value) noexcept;

} // namespace dc::diagnostics

#endif // DRIFTCHECK_DIAGNOSTICS_DIAGNOSTIC_HPP
