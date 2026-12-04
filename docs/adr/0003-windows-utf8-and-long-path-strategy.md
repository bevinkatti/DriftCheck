# ADR 0003: Windows UTF-8 and Long-Path (>260 Char) Strategy

- **Status:** Accepted
- **Date:** 2026-12-04
- **Phase:** Phase 0 (Foundation)

## Context

Portability diagnostics tools regularly inspect repositories containing non-ASCII Unicode filenames, spaces, and deeply nested directory trees (such as generated build outputs or `node_modules` trees exceeding Windows' legacy `MAX_PATH` limit of 260 characters). On Windows, relying solely on the legacy ANSI code page (`ACP`) corrupts non-ASCII CLI arguments and paths, and relying solely on an application manifest fails when hosts have `LongPathsEnabled=0` or when Win32 APIs without extended-length support are invoked.

## Decision

1. **UTF-8 Everywhere Internally:** All internal strings in `driftcheck_core` are UTF-8.
2. **Wide-Character CLI Argument Retrieval on Windows:** `src/cli/main.cpp` retrieves process arguments using `GetCommandLineW()` and `CommandLineToArgvW()`, freeing the `argv` block via RAII (`LocalFree`), and converts each wide argument through the centralized UTF-8 converter before entering CLI11.
3. **Centralized Strict UTF-8 <-> UTF-16 Conversion:** All conversions live in `include/driftcheck/core/utf8.hpp` and `src/core/utf8.cpp`, using `MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, ...)` and `WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, ...)` on Windows plus strict UTF-8 validation on all platforms. Malformed byte sequences and unpaired UTF-16 surrogates are explicitly rejected with `dc::ErrorCode::InvalidUtf8`.
4. **Wide Win32 APIs and `\\?\` Extended-Length Paths:** Native Windows code calls `*W` APIs directly. `dc::utf8::to_extended_length_win32_path()` converts absolute drive paths (`C:\...` -> `\\?\C:\...`) and UNC paths (`\\server\share\...` -> `\\?\UNC\server\share\...`) while normalizing separators and dot segments cleanly.
5. **Embedded Application Manifest as Defense-in-Depth:** `src/cli/windows/driftcheck.manifest` declares `activeCodePage=UTF-8` and `longPathAware=true` as defense-in-depth—never as the sole correctness guarantee.
6. **Independent Test Coverage:** Separate GoogleTest suites validate (a) Unicode/non-ASCII/space-containing paths with invalid UTF-8 rejection and (b) paths exceeding 260 characters on Windows and POSIX.

## Consequences

- **Positive:** Unicode CLI args, paths with spaces/emojis/non-ASCII scripts, and >260-char paths work consistently even on systems where `LongPathsEnabled` is disabled or the host code page is non-UTF-8.
- **Negative:** Native Windows code must consistently route path strings through `dc::utf8` helpers rather than calling `std::filesystem::path::string()` (which uses narrow ACP on MSVC).
