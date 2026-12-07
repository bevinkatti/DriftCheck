#ifndef DRIFTCHECK_RULES_RULE_ENGINE_HPP
#define DRIFTCHECK_RULES_RULE_ENGINE_HPP

#include "driftcheck/core/result.hpp"
#include "driftcheck/diagnostics/diagnostic.hpp"
#include "driftcheck/rules/rule.hpp"

#include <memory>
#include <vector>

namespace dc::rules {

/**
 * Orchestrates passive evaluation of registered portability rules and returns
 * redacted, deterministically sorted diagnostics.
 */
class RuleEngine {
public:
  RuleEngine() = default;

  [[nodiscard]] static RuleEngine with_default_rules();

  void register_rule(std::unique_ptr<Rule> rule);

  [[nodiscard]] const std::vector<std::unique_ptr<Rule>>& rules() const noexcept;

  [[nodiscard]] Result<std::vector<diagnostics::Diagnostic>>
  evaluate_all(const RuleContext& context) const;

private:
  std::vector<std::unique_ptr<Rule>> rules_;
};

} // namespace dc::rules

#endif // DRIFTCHECK_RULES_RULE_ENGINE_HPP
