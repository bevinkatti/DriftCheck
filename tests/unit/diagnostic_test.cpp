#include "driftcheck/diagnostics/diagnostic.hpp"
#include "driftcheck/reporting/report.hpp"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <type_traits>

namespace {

using dc::diagnostics::Category;
using dc::diagnostics::Confidence;
using dc::diagnostics::DetectionMethod;
using dc::diagnostics::Diagnostic;
using dc::diagnostics::EvidenceItem;
using dc::diagnostics::ProbeDiagnosticSpec;
using dc::diagnostics::Severity;
using dc::diagnostics::SourceLocation;
using dc::diagnostics::StaticConfidence;
using dc::diagnostics::StaticDiagnosticSpec;
using dc::diagnostics::VerifiedEvidence;

static_assert(std::is_same_v<std::underlying_type_t<Severity>, std::uint8_t>);
static_assert(std::is_same_v<std::underlying_type_t<Category>, std::uint8_t>);
static_assert(std::is_same_v<std::underlying_type_t<Confidence>, std::uint8_t>);
static_assert(std::is_same_v<std::underlying_type_t<StaticConfidence>, std::uint8_t>);
static_assert(static_cast<std::uint8_t>(StaticConfidence::Probable) <
              static_cast<std::uint8_t>(Confidence::Confirmed));
static_assert(!std::is_default_constructible_v<Diagnostic>);

TEST(DiagnosticTest, StaticFindingsAreCappedAtProbable) {
  auto res = Diagnostic::from_static_finding(StaticDiagnosticSpec{
      .rule_id = "DC-FS-001",
      .severity = Severity::Warning,
      .category = Category::Filesystem,
      .confidence = StaticConfidence::Probable,
      .summary = "Case-variant header name may fail on case-sensitive filesystems",
      .affected_platforms = {"linux"},
      .source_location = SourceLocation{.file = "src/main.cpp", .line = 12U, .column = 1U},
      .evidence = {EvidenceItem{
          .kind = "static_ast", .summary = "Include mismatch", .detail = "Foo.hpp vs foo.hpp"}},
      .remediation = "Match exact include filename casing",
      .reproduction_steps = {"Build on case-sensitive Linux runner"}});

  ASSERT_TRUE(res.has_value()) << res.error().format();
  EXPECT_EQ(res.value().confidence(), Confidence::Probable);
  EXPECT_EQ(res.value().detection_method(), DetectionMethod::StaticAnalysis);
}

TEST(DiagnosticTest, RejectsUnverifiedOrStaticConfirmedAttempts) {
  StaticDiagnosticSpec missing_rule_spec;
  missing_rule_spec.summary = "missing rule id";
  const auto empty_rule = Diagnostic::from_static_finding(missing_rule_spec);
  EXPECT_FALSE(empty_rule.has_value());
  EXPECT_EQ(empty_rule.error().code, dc::ErrorCode::InvalidArgument);

  ProbeDiagnosticSpec static_probe_spec;
  static_probe_spec.rule_id = "DC-FS-002";
  static_probe_spec.detection_method = DetectionMethod::StaticAnalysis;
  static_probe_spec.summary = "Attempted static probe";
  const auto static_method_probe = Diagnostic::from_verified_probe(
      static_probe_spec, VerifiedEvidence{.summary = "Observed collision",
                                          .probe_or_command = "driftcheck probe",
                                          .detail = {}});
  EXPECT_FALSE(static_method_probe.has_value());
  EXPECT_EQ(static_method_probe.error().code, dc::ErrorCode::InvalidArgument);

  ProbeDiagnosticSpec empty_ev_spec;
  empty_ev_spec.rule_id = "DC-FS-002";
  empty_ev_spec.detection_method = DetectionMethod::RuntimeProbe;
  empty_ev_spec.summary = "Attempted empty evidence";
  const auto missing_evidence_probe = Diagnostic::from_verified_probe(
      empty_ev_spec, VerifiedEvidence{.summary = "", .probe_or_command = "", .detail = {}});
  EXPECT_FALSE(missing_evidence_probe.has_value());
  EXPECT_EQ(missing_evidence_probe.error().code, dc::ErrorCode::InvalidArgument);
}

TEST(DiagnosticTest, UpgradesStaticFindingToConfirmedOnlyWithVerifiedEvidence) {
  StaticDiagnosticSpec symlink_spec;
  symlink_spec.rule_id = "DC-FS-003";
  symlink_spec.severity = Severity::Error;
  symlink_spec.category = Category::Filesystem;
  symlink_spec.confidence = StaticConfidence::Potential;
  symlink_spec.summary = "Symlink in repository requires symlink privilege on Windows";
  auto static_res = Diagnostic::from_static_finding(symlink_spec);
  ASSERT_TRUE(static_res.has_value());
  EXPECT_EQ(static_res.value().confidence(), Confidence::Potential);

  // Rejects upgrade with StaticAnalysis or missing evidence.
  EXPECT_FALSE(static_res.value()
                   .upgrade_to_confirmed(VerifiedEvidence{.summary = "Probe failed",
                                                          .probe_or_command = "driftcheck probe",
                                                          .detail = {}},
                                         DetectionMethod::StaticAnalysis)
                   .has_value());
  EXPECT_FALSE(static_res.value()
                   .upgrade_to_confirmed(
                       VerifiedEvidence{.summary = "", .probe_or_command = "", .detail = {}})
                   .has_value());

  auto upgraded_res = static_res.value().upgrade_to_confirmed(
      VerifiedEvidence{.summary = "Symlink creation failed with ERROR_PRIVILEGE_NOT_HELD",
                       .probe_or_command = "dc_probe_symlink_capability",
                       .detail = "win32_error=1314"});
  ASSERT_TRUE(upgraded_res.has_value()) << upgraded_res.error().format();
  EXPECT_EQ(upgraded_res.value().confidence(), Confidence::Confirmed);
  EXPECT_EQ(upgraded_res.value().detection_method(), DetectionMethod::CorrelatedReproduction);
  EXPECT_EQ(upgraded_res.value().evidence().size(), 1U);
}

TEST(DiagnosticTest, SerializesAllRequiredFieldsAndRedactsSecrets) {
  const std::string fake_tok = std::string("ghp_") + "1234567890abcdef1234";
  auto diag_res = Diagnostic::from_verified_probe(
      ProbeDiagnosticSpec{
          .rule_id = "DC-PROC-001",
          .severity = Severity::Warning,
          .category = Category::Process,
          .detection_method = DetectionMethod::RuntimeProbe,
          .summary = "Config passes token " + fake_tok,
          .affected_platforms = {"linux", "windows"},
          .source_location =
              SourceLocation{.file = ".github/workflows/ci.yml", .line = 18U, .column = 5U},
          .evidence = {},
          .remediation = "Remove embedded secret from workflow",
          .reproduction_steps = {"Inspect CI environment"}},
      VerifiedEvidence{.summary = "Verified secret leak in workflow config",
                       .probe_or_command = "driftcheck scan",
                       .detail = {}});
  ASSERT_TRUE(diag_res.has_value());

  const std::string json_text = dc::reporting::format_diagnostic_json(diag_res.value());
  EXPECT_EQ(json_text.find(fake_tok), std::string::npos);

  const auto parsed = nlohmann::json::parse(json_text);
  EXPECT_EQ(parsed.at("rule_id"), "DC-PROC-001");
  EXPECT_EQ(parsed.at("severity"), "warning");
  EXPECT_EQ(parsed.at("category"), "process");
  EXPECT_EQ(parsed.at("confidence"), "confirmed");
  EXPECT_EQ(parsed.at("detection_method"), "runtime_probe");
  EXPECT_NE(parsed.at("summary").get<std::string>().find("[REDACTED:GITHUB_TOKEN]"),
            std::string::npos);
  EXPECT_EQ(parsed.at("source_location").at("file"), ".github/workflows/ci.yml");
  EXPECT_EQ(parsed.at("source_location").at("line"), 18U);
  EXPECT_FALSE(parsed.at("evidence").empty());
  EXPECT_FALSE(parsed.at("remediation").get<std::string>().empty());
  EXPECT_FALSE(parsed.at("reproduction_steps").empty());
}

} // namespace
