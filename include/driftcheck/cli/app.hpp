#ifndef DRIFTCHECK_CLI_APP_HPP
#define DRIFTCHECK_CLI_APP_HPP

#include <iosfwd>
#include <string>
#include <vector>

namespace dc::cli {

inline constexpr int kExitOk = 0;
inline constexpr int kExitRuntimeError = 1;
inline constexpr int kExitInvalidArgs = 2;
inline constexpr int kExitThresholdFailed = 3;

/**
 * Executes the DriftCheck CLI with UTF-8 arguments (`args[0]` is program name).
 * Returns predictable exit codes: 0 (success), 1 (runtime error), 2 (invalid CLI args),
 * 3 (diagnostic meets or exceeds `--fail-on` severity threshold).
 */
[[nodiscard]] int run(const std::vector<std::string>& args, std::ostream& out, std::ostream& err);

} // namespace dc::cli

#endif // DRIFTCHECK_CLI_APP_HPP
