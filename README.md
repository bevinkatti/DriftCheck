# DriftCheck

**DriftCheck** is an open-source, local-first cross-platform portability diagnostics engine written in strict **C++20** and **C17**.

> **Project Status (Phase 2 — High-Value Portability Rules):** DriftCheck currently implements Phases 0, 1, and 2 per [docs/PROJECT_SPEC.md](docs/PROJECT_SPEC.md): the C17 native platform probe layer (`driftcheck_native`), the strict C++20 core and passive rule engine (`driftcheck_core`), and the `driftcheck` CLI (`version`, `probe`, `scan`). Phase 3 language analyzers (C/C++ AST and Rust companion worker) and Phase 4 opt-in reproduction (`driftcheck test`) remain planned for subsequent phases.

## Implemented Capabilities (Phases 0–2)

- **Strict C++20 Core (`driftcheck_core`)**:
  - `dc::Result<T, dc::Error>` and `dc::Error` explicit error propagation
  - Centralized strict UTF-8 validation and UTF-8 <-> UTF-16 Win32 conversion (`MB_ERR_INVALID_CHARS` / `WC_ERR_INVALID_CHARS`)
  - Extended-length Win32 path handling (`\\?\`) and wide-character CLI retrieval (`GetCommandLineW` + `CommandLineToArgvW`) paired with an embedded UTF-8 / `longPathAware` Windows manifest
  - Type-enforced `dc::diagnostics::Diagnostic` confidence invariant (`StaticConfidence` capped at `Probable`; `Confirmed` requires `VerifiedEvidence` + runtime probe or correlation)
  - Centralized secret redaction (`dc::redact::redact_text`) applied to diagnostic payloads and text/JSON reports
  - Passive repository discovery (`dc::discovery`) with default exclusion sets, custom `--exclude` filtering, and symlink cycle guards
  - Passive Phase 2 rule engine (`dc::rules::RuleEngine`) enforcing zero script/binary execution during `scan`
- **Versioned C17 Native Platform Layer (`driftcheck_native`)**:
  - `dc_native.h` ABI (`DC_NATIVE_ABI_VERSION = 2`) with runtime `dc_native_abi_version()`, caller-initialized `struct_size` validation, fixed-width integers, `dc_status_t` codes, and truncation-safe buffer negotiation
  - Native `win32`, `linux`, and `macos` implementations for `dc_probe_host_info`, `dc_probe_host_os_version`, `dc_probe_dir_case_sensitivity` (exclusive temp-file probe with file-ID/inode verification), and `dc_probe_symlink_capability`
- **Phase 2 Portability Rules**:
  - `DC-FS-001` — Directory Filename Case Collision (entries differing only by ASCII case in the same directory)
  - `DC-FS-002` — Windows-Invalid Filenames & Reserved Device Names (`< > : " \ | ? *`, trailing spaces/dots, and `CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`)
  - `DC-FS-003` — Hardcoded Host Path Separators & Absolute Paths (`/Users/...`, `/home/...`, `C:\...`, and unguarded backslash paths in `CMakeLists.txt`, `Makefile`, `package.json`, `pyproject.toml`, `.github/workflows/*.yml`, guarded against regex escapes, comments, URLs, and Windows-only blocks)
  - `DC-FS-004` — Repository Symlink Portability Hazard (symlinks discovered without traversal; correlates with `target_probe.symlink_capability == unsupported` to reach `Confirmed`)
  - `DC-PROC-001` — Unguarded OS-Specific Shell Assumptions (`rm -rf`, `chmod +x`, `export VAR=`, `./script.sh`, `del /f`, `set VAR=`, `cmd /c` outside explicitly OS-pinned or `shell: bash` steps/blocks)
  - `DC-RT-001` — Shell Script CRLF / UTF-8 BOM Execution Hazard (`.sh`, `.bash`, and `#!` scripts containing raw `\r\n` or leading UTF-8 BOM `EF BB BF`)
- **CLI (`driftcheck`)**:
  - `driftcheck --help`
  - `driftcheck version [--format text|json]`
  - `driftcheck probe [--path <dir>] [--format text|json]`
  - `driftcheck scan [path] [--format text|json] [--fail-on info|warning|error|critical] [--exclude <dir>]` (repeatable `--exclude`)
  - Predictable exit codes (`0` clean/ok, `1` runtime error, `2` invalid CLI arguments, `3` diagnostic severity meets or exceeds `--fail-on` threshold)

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
driftcheck version --format json
driftcheck probe --path . --format json
driftcheck scan . --exclude tests/fixtures --format text
driftcheck scan . --exclude tests/fixtures --fail-on warning --format json
```

## Documentation & Validation Track

- [Product & Architecture Specification](docs/PROJECT_SPEC.md)
- [Architecture Decision Records](docs/adr/)
- [Research & Product Validation Track](docs/research/README.md)
- [Security Policy](SECURITY.md)
- [Contributing Guide](CONTRIBUTING.md)

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
