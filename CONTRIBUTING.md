# Contributing to DriftCheck

Thank you for your interest in contributing to **DriftCheck**. Before writing code, please read [docs/PROJECT_SPEC.md](docs/PROJECT_SPEC.md) and [docs/AGENTS.md](docs/AGENTS.md).

## Engineering Standards

- **Strict C++20 (`driftcheck_core`, `driftcheck`)**: Use `/std:c++20` (MSVC) or `-std=c++20` (GCC/Clang). Do not use C++23-only library features such as `std::expected` or `std::print`; use `dc::Result<T, dc::Error>`.
- **Strict C17 (`native/c/` / `driftcheck_native`)**: Keep `native/c/` strictly C17 behind the versioned `dc_native.h` ABI (`DC_NATIVE_ABI_VERSION`, caller-initialized `struct_size`, `<stdint.h>`/`<stddef.h>` fixed-width types, `dc_status_t` codes, explicit buffer capacities, and documented ownership).
- **Warnings as Errors**: All code must compile cleanly with `/W4 /WX` on MSVC and `-Wall -Wextra -Wpedantic -Werror` on GCC/Clang.
- **Windows Unicode & Long Paths**: Do not rely solely on `.manifest` settings. Use wide Win32 APIs (`GetCommandLineW`, `CommandLineToArgvW`, `*W` APIs), centralized UTF-8/UTF-16 conversions, and test Unicode and >260-char long paths independently.
- **Immutable Dependencies**: All `FetchContent` dependencies must be pinned to verified SHA-256 release archives or immutable 40-character Git commit SHAs.
- **No Unproven Claims**: Keep documentation and `docs/research/` strictly grounded in verified measurements and reproducible evidence.

## Building & Testing Locally

### Windows (MSVC + Ninja)

From a Visual Studio 2022 x64 Developer Command Prompt (or after calling `vcvars64.bat`):

```powershell
cmake --preset windows-msvc-debug
cmake --build --preset windows-msvc-debug
ctest --preset windows-msvc-debug --output-on-failure
```

### Linux (GCC / Clang + Sanitizers)

```bash
cmake --preset linux-clang-asan
cmake --build --preset linux-clang-asan
ctest --preset linux-clang-asan --output-on-failure
```

### macOS (Apple Clang)

```bash
cmake --preset macos-clang-debug
cmake --build --preset macos-clang-debug
ctest --preset macos-clang-debug --output-on-failure
```

## Formatting & Static Analysis

Format C/C++ files with `clang-format`:

```bash
clang-format -i <files>
```

Run `clang-tidy` using the generated `compile_commands.json` in your build directory.

## Architectural Decision Records

Significant design choices live in `docs/adr/`. Please add or update an ADR when introducing new ABI boundaries, serialization formats, or cross-platform contracts.
