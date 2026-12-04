# DriftCheck — Product & Architecture Specification

## 1. Product Vision & Validation Hypothesis
**DriftCheck** is an open-source, local-first cross-platform software reliability and portability diagnostics tool.

**The Core Problem (v0.1 Wedge):**
Code works on one developer's machine (typically Windows or macOS) and fails on another OS, architecture, or Linux CI runner. Teams lose hours isolating whether a failure stems from filesystem case sensitivity, path separators, symlink privileges, shell quoting, line endings, locale/encoding, or target-specific build configurations.

**Target Workflow (Product Hypothesis):**
DriftCheck aims to help developers diagnose *why* portability failures occur via a 5-stage pipeline:
1. **DISCOVER** — Passively inspect repository layout, languages, build systems, dependency manifests, and CI workflows without executing untrusted repo code.
2. **PROBE** — Measure actual host and directory capabilities (per-directory case sensitivity, symlink permissions, OS/arch, process/encoding behavior).
3. **REPRODUCE** — Run opt-in, targeted minimal probes or tests to verify suspected portability hazards.
4. **CORRELATE** — Link source/config assumptions directly to observed platform differences and execution evidence.
5. **EXPLAIN** — Emit actionable diagnostics with rule IDs, source locations, confidence levels, concrete evidence, reproduction instructions, and remediation.

**Ongoing Product Validation (Required Track):**
Differentiation is treated as an **unproven hypothesis** until validated by evidence. Maintain `docs/research/` as an active, living track alongside implementation:
- Competitor and ecosystem gap analysis (static linters, CI matrices, container workflows, language-specific tooling).
- Real-world portability failure corpus collected from public repositories and issue trackers.
- Reproducible benchmarks and false-positive/false-negative evaluations.
- Do not claim DriftCheck is differentiated or superior to existing tools in docs or releases without supporting evidence.

**Non-Goals:**
Not a generic static code linter, Docker/container provisioner, CI platform, telemetry dashboard, or passive environment-fingerprinting script.

---

## 2. Technology Architecture & Strict Boundaries

### Core Engine — Strict C++20
Used for: CLI, repository discovery, diagnostic data model, rule engine, evidence correlation, concurrency (`std::jthread`), JSON/human reporting, and analyzer orchestration.
- **Standard:** Strict C++20 (`/std:c++20` on MSVC, `-std=c++20` on GCC/Clang). Do NOT use C++23-only library features (`std::expected`, `std::print`). Implement a small, zero-dependency, `[[nodiscard]]` `dc::Result<T, dc::Error>` type.
- **Modern C++ Discipline:** RAII, explicit ownership (no raw owning pointers), move semantics, strong types, zero global mutable state, explicit error propagation across module boundaries.

### Windows UTF-8 & Long-Path Strategy
All internal engine strings are UTF-8. Do **not** rely exclusively on an application manifest for Windows Unicode correctness:
- Retrieve CLI arguments on Windows via wide-character Win32 APIs (`GetCommandLineW` + `CommandLineToArgvW`).
- Centralize all UTF-8 <-> UTF-16 conversions in a single tested utility using `MultiByteToWideChar` / `WideCharToMultiByte` with strict invalid-sequence checks (`MB_ERR_INVALID_CHARS`, `WC_ERR_INVALID_CHARS`).
- Call wide-character Win32 APIs (`*W`) directly in native Windows code and handle extended-length paths (`\\?\`) cleanly.
- Embed a Windows `.manifest` (`activeCodePage: UTF-8`, `longPathAware: true`) as defense-in-depth, not the sole guarantee.
- Maintain **independent** test suites for (a) Unicode/non-ASCII/space-containing paths and (b) long paths exceeding 260 characters.

### Native Platform Layer — C17 (`native/c/`)
Used **strictly** for low-level OS syscalls and capability probes that standard C++20 cannot express portably:
- **Per-Directory Case-Sensitivity Probe (Ground Truth):** Do NOT rely on POSIX `pathconf`. Perform a controlled temporary-directory probe inside the target directory:
  1. Create a uniquely named temporary file with mixed-case ASCII characters using exclusive creation (`O_CREAT | O_EXCL` on POSIX, `CREATE_NEW` on Windows).
  2. Attempt to open or stat the flipped-case filename.
  3. If found, verify it refers to the identical underlying file via `(st_dev, st_ino)` on POSIX or volume serial + file index (`GetFileInformationByHandle` / `FileIdInfo`) on Windows.
  4. Record the observed result (`case_sensitive`, `case_insensitive`, or `unknown` if the directory is non-writable/restricted).
  5. Safely delete the temporary file in all exit paths.
  This accurately handles filesystems whose case behavior varies per directory (e.g., NTFS per-directory case sensitivity, ext4 `casefold`, mounted subvolumes).
- **Symlink Capability Probe:** Detect actual symlink creation capability/privileges (e.g., Windows Developer Mode / `SeCreateSymbolicLinkPrivilege`).
- **Host Info Probe:** OS family, OS version, CPU architecture, pointer width, endianness, logical CPU count, and native path separator.
- **Process & File-Locking Primitives (Later Phases):** Shell-less process spawning (`CreateProcessW` / `posix_spawn`) with timeouts and OS-specific locking probes.

**Native C17 ABI Contract (`dc_native.h`):**
Every public native header must be strict C17 (`extern "C"`) and explicitly define:
- **ABI Versioning:** Compile-time `DC_NATIVE_ABI_VERSION` macro plus runtime `uint32_t dc_native_abi_version(void)` check.
- **Explicit Struct Sizes:** Every input/output struct begins with `uint32_t struct_size`, initialized by the caller and validated by the C implementation before reading/writing fields.
- **Fixed-Width Integers:** Use `<stdint.h>` and `<stddef.h>` exclusively across ABI boundaries (no bare `int`/`long` for protocol fields).
- **Explicit Error Codes:** Typed `dc_status_t` enum (`DC_STATUS_OK`, `DC_STATUS_INVALID_ARG`, `DC_STATUS_INVALID_STRUCT_SIZE`, `DC_STATUS_BUFFER_TOO_SMALL`, `DC_STATUS_PERMISSION_DENIED`, `DC_STATUS_UNSUPPORTED`, `DC_STATUS_IO_ERROR`, etc.).
- **Explicit Buffer Capacities & Ownership:** Caller-owned buffers pass `(char* buf, size_t capacity, size_t* out_required)` for truncation-safe writes; any heap-allocated native object must expose a paired `dc_*_free()` destructor.
- **Platform Isolation:** Separate `win32`, `linux`, and `macos` implementations. Never assume `macOS == Linux` (macOS APFS is case-insensitive by default and has no `/proc`). Never duplicate C++ logic in C.

### Rust Analyzer — Deferred to Phase 3 (`rust/analyzer/`)
Rust is **not** scaffolded in Phase 0. It is introduced in Phase 3 after validating that a dedicated analyzer adds measurable diagnostic accuracy for Rust repositories (`cargo_metadata`, `#[cfg]` / `#[cfg_attr]` via `syn`, `build.rs`, target-specific dependencies, cross-compilation, FFI assumptions).
- **Integration Boundary:** Single-invocation companion worker (`driftcheck-rust-analyzer`) behind a C++ `IRustAnalyzer` interface, spawned at most once per scan when `Cargo.toml` is discovered, communicating via versioned JSON over `stdin`/`stdout`.
- Keeps CMake and Cargo builds decoupled, isolates panics, and allows building core DriftCheck without a Rust toolchain.

### Additional Language Adapters (Post-v0.1)
C and C++ first, Rust in Phase 3, Python and JS/TS incrementally later. All adapters feed the single common C++ diagnostic data model.

### Dependencies (Minimal & Immutably Pinned)
- `CLI11` (CLI parsing)
- `nlohmann/json` (JSON output and IPC)
- `GoogleTest` (unit and integration testing)
- **Pinning Policy:** Pin every dependency in CMake `FetchContent` to an **immutable 40-character Git commit SHA** or a **verified release archive URL with `URL_HASH SHA256=...`**. Never pin to floating branches or unverified mutable release tags.

---

## 3. Evidence & Confidence Contract (Type-Enforced)
Every diagnostic must contain:
- `rule_id` (e.g., `DC-FS-001`)
- `severity` (`info`, `warning`, `error`, `critical`)
- `category` (`filesystem`, `process`, `runtime`, `build`, `rust`)
- `confidence` (`unverified`, `potential`, `probable`, `confirmed`)
- `summary`, `affected_platforms`, `source_location` (when available)
- `evidence`, `remediation`, `reproduction_steps`, `detection_method`

**Hard Rule:** Never report a static suspicion as `confirmed`. Enforce in C++ types: static rules may emit at most `probable`; upgrading to `confirmed` requires attaching verified runtime probe or reproduction evidence in the correlation layer.

---

## 4. Security & Privacy Model
Treat every scanned repository as untrusted input.
- **Local-First:** Zero telemetry, zero automatic uploads.
- **Passive by Default:** `discover` and `scan` must NEVER execute build scripts, Makefile targets, `build.rs`, npm scripts, or repo binaries.
- **Explicit Consent for Active Probes:** Reproduction (`driftcheck test`) requires explicit opt-in and runs with strict timeouts, resource limits, and shell-less invocation (no `system()`, no shell string interpolation).
- **Filesystem Safety:** Guard against symlink traversal loops, path traversal outside the repo root, and temp-file race conditions.
- **Secret Redaction:** Redact tokens, API keys, passwords, SSH private keys, and sensitive environment variables from all outputs and diagnostic bundles.

---

## 5. CLI Design (Incremental Rollout)
Only register commands with real, tested implementations. Never ship stubbed commands.

- **Phase 0:** `driftcheck version [--format json]`, `driftcheck --help`
- **Phase 1:** `driftcheck probe [--path <dir>] [--format json]`, `driftcheck scan <path> [--format json]` (passive discovery)
- **Phase 2:** `driftcheck scan` with initial filesystem, process, and runtime diagnostics
- **Phase 3:** `driftcheck scan --language cpp|rust`
- **Phase 4:** `driftcheck test` (opt-in reproduction) & `driftcheck report`

**CLI Standards:** Predictable exit codes (`0` clean, `1` runtime error, `2` invalid CLI args, `3` policy/threshold failure in CI), non-interactive CI execution, full Unicode and long-path support.

---

## 6. Target Directory Structure (Create Incrementally)
Do **not** create empty placeholder directories ahead of their phase:

```text
driftcheck/
├── CMakeLists.txt
├── CMakePresets.json
├── docs/
│   ├── PROJECT_SPEC.md
│   ├── architecture.md
│   ├── development.md
│   ├── security-model.md
│   ├── adr/
│   └── research/             # Living competitor analysis, failure corpus, benchmark evidence
├── include/driftcheck/       # Public C++ headers (core, diagnostics, platform, engine)
├── src/                      # C++ implementations (core, cli, discovery, diagnostics, reporting)
├── native/c/                 # Versioned C17 OS syscall probes (include/dc_native.h + src/)
├── rust/analyzer/            # Phase 3: Cargo workspace for Rust analysis worker
├── tests/                    # unit/, integration/, fixtures/
└── .github/workflows/        # Cross-platform CI (Windows, Linux, macOS)
```

---

## 7. Phased Roadmap & Definition of Done

- **Phase 0 — Foundation:** CMake + Ninja + `CMakePresets.json`, immutably pinned deps (SHA256 / commit SHA), strict C++20 core (`dc::Result`, `dc::Error`, centralized UTF-8/UTF-16 conversion, Windows wide-char CLI + manifest), versioned C17 `dc_native.h` ABI with Win32/Linux/macOS host-info probe, working `driftcheck version [--format json]`, GoogleTest suite (including independent Unicode and long-path tests), `.clang-format`, `.clang-tidy`, GitHub Actions CI (Windows MSVC, Linux GCC+Clang with ASan/UBSan, macOS Clang), ADRs, `docs/research/` baseline, `LICENSE` (Apache-2.0), `SECURITY.md`, `CONTRIBUTING.md`.
- **Phase 1 — Discovery & Capability Probing:** Passive repository discovery (CMake, Cargo, Python, npm/pnpm, GitHub Actions), common diagnostic + evidence schema, JSON report writer, C17 per-directory temp-file case-sensitivity probe & symlink capability probe, `driftcheck probe` and baseline `driftcheck scan`.
- **Phase 2 — High-Value Portability Diagnostics (Windows/macOS vs. Linux CI):** Case-collision detection, hardcoded path separators & Windows-invalid filenames (`CON`, `AUX`, `:`, trailing dots), symlink hazards, POSIX-only shell calls in build/CI configs, encoding/locale mismatches, secret redaction tests.
- **Phase 3 — Language Analyzers:** C/C++ build/include-case/platform-macro checks + `driftcheck-rust-analyzer` (pending validation gate).
- **Phase 4 — Controlled Reproduction & Correlation:** Opt-in isolated probes/tests (`driftcheck test`) upgrading correlated findings to `confirmed`.
- **Phase 5 — CI Action, Real-World Benchmarks & v0.1 Release:** GitHub Action with PR annotations, severity exit codes, reproducible benchmarks against real open-source repos, updated competitive validation.

### Definition of Done (Every Phase)
1. Builds cleanly with warnings-as-errors (`/W4 /WX`, `-Wall -Wextra -Wpedantic -Werror`).
2. Local unit/integration tests pass (`ctest --output-on-failure`)—never fabricate results.
3. Edge cases tested independently (Unicode paths, spaces, long paths > 260 chars, invalid ABI struct sizes, invalid inputs).
4. Cross-platform limitations documented and covered in CI.
5. Docs, ADRs, and `docs/research/` reflect verified facts, never unsubstantiated product claims.