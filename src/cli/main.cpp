#include "driftcheck/cli/app.hpp"
#include "driftcheck/core/utf8.hpp"

#include <exception>
#include <iostream>
#include <memory>
#include <span>
#include <string>
#include <utility>
#include <vector>

#ifdef _WIN32
// clang-format off
#include <windows.h>
#include <shellapi.h>
// clang-format on
#endif

namespace {

#ifdef _WIN32
struct LocalFreeDeleter {
  void operator()(LPWSTR* ptr) const noexcept {
    if (ptr != nullptr) {
      LocalFree(static_cast<HLOCAL>(ptr));
    }
  }
};

int run_main_impl() {
  static_cast<void>(SetConsoleOutputCP(CP_UTF8));

  int argc = 0;
  std::unique_ptr<LPWSTR, LocalFreeDeleter> argv_w(CommandLineToArgvW(GetCommandLineW(), &argc));
  if (!argv_w || argc <= 0) {
    std::cerr << "error: CommandLineToArgvW failed to parse command line\n";
    return dc::cli::kExitRuntimeError;
  }

  std::vector<std::string> args;
  args.reserve(static_cast<std::size_t>(argc));
  for (int i = 0; i < argc; ++i) {
    auto utf8_res = dc::utf8::wide_to_utf8(argv_w.get()[i]);
    if (!utf8_res) {
      std::cerr << "error: invalid UTF-16 CLI argument: " << utf8_res.error().format() << '\n';
      return dc::cli::kExitInvalidArgs;
    }
    args.push_back(std::move(utf8_res).value());
  }

  return dc::cli::run(args, std::cout, std::cerr);
}
#else
int run_main_impl(int argc, char** argv) {
  std::vector<std::string> args;
  if (argc <= 0 || argv == nullptr) {
    args.emplace_back("driftcheck");
  } else {
    args.reserve(static_cast<std::size_t>(argc));
    for (const char* entry : std::span<char*>(argv, static_cast<std::size_t>(argc))) {
      const char* raw = entry != nullptr ? entry : "";
      auto valid = dc::utf8::validate(raw);
      if (!valid) {
        std::cerr << "error: invalid UTF-8 CLI argument: " << valid.error().format() << '\n';
        return dc::cli::kExitInvalidArgs;
      }
      args.emplace_back(raw);
    }
  }

  return dc::cli::run(args, std::cout, std::cerr);
}
#endif

} // namespace

#ifdef _WIN32

int main() {
  try {
    return run_main_impl();
  } catch (const std::exception& ex) {
    try {
      std::cerr << "fatal: " << ex.what() << '\n';
    } catch (...) {
      return dc::cli::kExitRuntimeError;
    }
    return dc::cli::kExitRuntimeError;
  } catch (...) {
    return dc::cli::kExitRuntimeError;
  }
}

#else

int main(int argc, char** argv) {
  try {
    return run_main_impl(argc, argv);
  } catch (const std::exception& ex) {
    try {
      std::cerr << "fatal: " << ex.what() << '\n';
    } catch (...) {
      return dc::cli::kExitRuntimeError;
    }
    return dc::cli::kExitRuntimeError;
  } catch (...) {
    return dc::cli::kExitRuntimeError;
  }
}

#endif
