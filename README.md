# DriftCheck

**DriftCheck** is an open-source, local-first cross-platform portability diagnostics engine written in strict **C++20** and **C17**.

> **Project Status (Phase 0 — Foundation):** DriftCheck is under active staged development per [docs/PROJECT_SPEC.md](docs/PROJECT_SPEC.md). Only Phase 0 foundation components (`driftcheck version`, `driftcheck --help`, core `dc::Result` / UTF-8 utilities, and the versioned C17 host-info probe ABI) are currently implemented. Repository discovery, filesystem/portability rule packs, and reproduction workflows are planned for subsequent phases.

## Implemented Phase 0 Capabilities

- **Strict C++20 Core (`driftcheck_core`)**:
  - `dc::Result<T, dc::Error>` and `dc::Error` explicit error propagation
  - Centralized strict UTF-8 validation and UTF-8 <-> UTF-16 Win32 conversion (`MB_ERR_INVALID_CHARS` / `WC_ERR_INVALID_CHARS`)
  - Extended-length Win32 path handling (`\\?\`) and wide-character CLI retrieval (`GetCommandLineW` + `CommandLineToArgvW`) paired with an embedded UTF-8 / `longPathAware` Windows manifest
- **Versioned C17 Native Platform Layer (`driftcheck_native`)**:
  - `dc_native.h` ABI with `DC_NATIVE_ABI_VERSION`, runtime `dc_native_abi_version()`, caller-initialized `struct_size` validation, `<stdint.h>`/`<stddef.h>` fixed-width fields, `dc_status_t` status codes, and caller-owned buffer capacity negotiation (`capacity` + `out_required`)
  - Native `dc_probe_host_info` and `dc_probe_host_os_version` implementations for Windows (`win32`), Linux (`linux`), and macOS (`macos`)
- **CLI (`driftcheck`)**:
  - `driftcheck --help` (exit code `0`)
  - `driftcheck version` (exit code `0`)
  - `driftcheck version --format json` (exit code `0`)
  - Predictable exit codes (`0` clean, `1` runtime error, `2` invalid CLI arguments)

## Build & Test

### Prerequisites

- **CMake** `>= 3.25`
- **Ninja**
- **Compiler**: MSVC (Visual Studio 2022), GCC, or Clang with C++20 and C17 support
- **Network access** on initial CMake configure to fetch pinned dependencies (`CLI11`, `nlohmann/json`, `GoogleTest`)

### Build Presets

On Windows (from a VS 2022 x64 Developer Command Prompt):

```powershell
cmake --preset windows-msvc-debug
cmake --build --preset windows-msvc-debug
ctest --preset windows-msvc-debug --output-on-failure
```

On Linux (GCC or Clang + ASan/UBSan):

```bash
cmake --preset linux-gcc-debug
cmake --build --preset linux-gcc-debug
ctest --preset linux-gcc-debug --output-on-failure
```

On macOS (Apple Clang):

```bash
cmake --preset macos-clang-debug
cmake --build --preset macos-clang-debug
ctest --preset macos-clang-debug --output-on-failure
```

### Example Usage

```text
driftcheck --help
driftcheck version
driftcheck version --format json
```

## Documentation & Validation Track

- [Product & Architecture Specification](docs/PROJECT_SPEC.md)
- [Architecture Decision Records](docs/adr/)
- [Research & Product Validation Track](docs/research/README.md)
- [Security Policy](SECURITY.md)
- [Contributing Guide](CONTRIBUTING.md)

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
