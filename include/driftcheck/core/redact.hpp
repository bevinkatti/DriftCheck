#ifndef DRIFTCHECK_CORE_REDACT_HPP
#define DRIFTCHECK_CORE_REDACT_HPP

#include <string>
#include <string_view>

namespace dc::redact {

/**
 * Redacts private keys, bearer tokens, known API token formats, URL embedded
 * credentials, and sensitive environment/config values from untrusted text.
 */
[[nodiscard]] std::string redact_text(std::string_view input);

/**
 * Returns true if `redact_text(input)` modifies the input text.
 */
[[nodiscard]] bool contains_potential_secret(std::string_view input);

} // namespace dc::redact

#endif // DRIFTCHECK_CORE_REDACT_HPP
