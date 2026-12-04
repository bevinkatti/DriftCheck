# ADR 0001: C++20 `dc::Result<T, dc::Error>` and Structured Error Model

- **Status:** Accepted
- **Date:** 2026-12-04
- **Phase:** Phase 0 (Foundation)

## Context

DriftCheck targets strict **C++20** (`/std:c++20` on MSVC, `-std=c++20` on GCC and Apple Clang). Expected operational failures (invalid UTF-8 sequences, permission denials during capability probes, native ABI mismatches, malformed inputs, or I/O failures) occur routinely across platforms and should be handled explicitly in return types rather than via silent fallbacks or thrown exceptions across module boundaries.

`std::expected` was introduced in C++23 and is unavailable under strict C++20 across our target compilers and standard libraries.

## Decision

1. **Implement a zero-dependency, `[[nodiscard]]` `dc::Result<T, E = dc::Error>`** in `include/driftcheck/core/result.hpp` backed by tagged `std::optional<T>` / `std::optional<E>` storage (with distinct internal `OkTag` / `ErrTag` constructors so `T` and `E` can share the same underlying type safely, avoiding `libstdc++` `std::variant` static-analyzer false positives), plus a dedicated `Result<void, E>` specialization.
2. **Define a structured `dc::Error` type** containing:
   - `dc::ErrorCode code` (typed enum class distinguishing invalid arguments, UTF-8 decoding errors, path errors, I/O errors, permission denials, unsupported operations, native ABI mismatches, and internal errors)
   - `std::string message` (human-readable diagnostic explanation)
   - `std::string context` (optional operation or path context)
   - `std::uint32_t native_status` (optional underlying `dc_status_t` or OS error code when crossing the native boundary)
3. **Require explicit inspection**: `dc::Result` is marked `[[nodiscard]]` and supports move-only types, `value_or`, `map`, and `and_then` combinators.

## Consequences

- **Positive:** Compiles identically across MSVC 19.44, GCC, and Apple Clang in strict C++20 mode with zero external dependencies and explicit error propagation at every API boundary.
- **Negative:** Callers check `has_value()` / `operator bool()` explicitly instead of using `std::expected` monadic overloads from C++23, and a thin migration alias could be considered only if the baseline compiler requirement is raised to C++23 in the future.
