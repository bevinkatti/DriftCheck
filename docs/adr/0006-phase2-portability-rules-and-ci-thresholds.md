# ADR 0006: Phase 2 Portability Rules, False-Positive Guardrails, Probe Correlation, and CI Thresholds

- **Status:** Accepted
- **Date:** 2026-12-07
- **Phase:** Phase 2 (High-Value Portability Diagnostics: Windows/macOS vs. Linux CI)

## Context

Phase 0 and Phase 1 established the C++20 core (`dc::Result`, strict UTF-8/UTF-16 helpers, centralized secret redaction, type-enforced `Diagnostic`, passive `discover_repository`, and text/JSON reporting) and the versioned C17 native platform probe layer (`dc_probe_host_info`, `dc_probe_dir_case_sensitivity`, `dc_probe_symlink_capability`).

Phase 2 introduces DriftCheck's first six high-signal portability rules targeting the primary Windows/macOS vs. Linux CI failure modes, alongside repository line-ending hygiene (`.gitattributes`), custom directory exclusions (`--exclude`), and CI policy thresholds (`--fail-on`, exit code `3`).

Because static rules scan untrusted build manifests, workflows, and filenames heuristically, naive pattern matching produces unacceptable false positives (for example, flagging regex `\d+` as a Windows backslash path, flagging `cmake -E rm -rf` as a POSIX shell assumption, or flagging `ubuntu-24.04` workflow steps as non-portable). At the same time, static rules must strictly preserve ADR 0005's confidence boundary and never emit `Confirmed` diagnostics without verified runtime probe evidence.

## Decision

### 1. Rule Engine Architecture & Passive Execution Invariant

- Define `dc::rules::Rule` and `dc::rules::RuleContext` in `include/driftcheck/rules/rule.hpp` and `dc::rules::RuleEngine` in `include/driftcheck/rules/rule_engine.hpp`.
- `RuleContext` receives `root_path`, `host`, `target_probe`, `discovery`, and collected `ScannedEntry` items (`File`, `Directory`, `Symlink`), plus an optional in-memory `virtual_files` map for pure unit testing without touching the host filesystem.
- `RuleContext::read_file_bounded()` enforces relative-path traversal safety, refuses to follow symlinks, reads through `dc::utf8::to_filesystem_access_path()` (preserving `\\?\` long-path and Unicode support), and caps bytes read per file.
- Scanning remains 100% passive: target repository scripts, Makefiles, `CMakeLists.txt`, and npm scripts are never executed.
- All rule outputs pass diagnostic text, snippets, paths, evidence, and remediation through `dc::redact::redact_text()` at construction time and again during serialization in `dc::reporting`.
- Diagnostics are sorted deterministically by `(rule_id, file, line, column, summary)`.

### 2. Phase 2 Rule Catalog & False-Positive Guardrails

| Rule ID | Category | Default Severity | Max Static Confidence | Target Platforms |
| --- | --- | --- | --- | --- |
| `DC-FS-001` | `filesystem` | `error` | `probable` | `windows`, `macos` |
| `DC-FS-002` | `filesystem` | `error` | `probable` | `windows` |
| `DC-FS-003` | `filesystem` | `warning` | `probable` / `potential` | `windows`, `linux`, `macos` |
| `DC-FS-004` | `filesystem` | `warning` (upgraded to `error` on `unsupported` host probe) | `probable` (upgrades to `confirmed` on probe correlation) | `windows` |
| `DC-PROC-001` | `process` | `warning` | `probable` | `windows`, `linux`, `macos` |
| `DC-RT-001` | `runtime` | `error` | `probable` | `linux`, `macos` |

#### `DC-FS-001` — Directory Filename Case Collision
- **Detection:** Groups discovered `File`, `Directory`, and `Symlink` entries by normalized `parent_dir` and ASCII-lowercased `name`. Emits one finding per bucket containing two or more distinct entry names.
- **Guardrails:** Deduplicates identical `(parent_dir, name)` pairs; ignores entries inside excluded directories.

#### `DC-FS-002` — Windows-Invalid Filenames & Reserved Device Names
- **Detection:** Inspects every entry's `name` component for Windows-forbidden characters (`< > : " \ | ? *` and ASCII control characters `< 0x20`), trailing ASCII space `' '` or trailing `.`, and case-insensitive reserved DOS device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`) matched against the stem before the first `.` (with trailing spaces trimmed from the stem).
- **Guardrails:** Leading dotfiles (`.gitignore`, `.github`, `.gitattributes`) are explicitly allowed because only trailing `.` or `' '` is invalid on Windows. Identifiers sharing prefixes (e.g., `conftest.py`, `auxiliary.hpp`, `null.hpp`, `COM10.txt`) are not flagged.

#### `DC-FS-003` — Hardcoded Host Path Separators & Absolute Paths
- **Scope:** Inspects cross-platform build/config manifests (`CMakeLists.txt`, `Makefile`, `GNUmakefile`, `package.json`, `pyproject.toml`, `.github/workflows/*.yml`, `.github/workflows/*.yaml`).
- **Detection:**
  - Hardcoded host-specific absolute paths (`/Users/<name>/...`, `/home/<name>/...`, `[A-Za-z]:\...`, `[A-Za-z]:/...`) at `StaticConfidence::Probable`.
  - Unguarded relative backslash path separators (`src\main.cpp`, `.\scripts\run.ps1`, `..\tools\gen.py`) at `StaticConfidence::Potential`.
- **Guardrails:**
  - Skips `#` comment lines (CMake, Makefile, TOML, YAML) and CMake `#[[ ... ]]` bracket comments.
  - Ignores URL schemes (`http://`, `https://`, `ftp://`, `ssh://`, `git://`) containing `/Users/` or `/home/`.
  - Ignores line-continuation backslashes (`\` at EOL), shell-escaped punctuation (`\(`, `\)`, `\[`, `\]`, `\"`, `\'`, `\$`), regex character classes/escapes (`[/\\]`, `\d+`, `\w+`, `\s+`, `\b`, `\x`, `\u`), and C string escapes (`\n`, `\r`, `\t`, `\0`) inside quoted strings. Relative backslash detection requires either a `.`/`..` prefix or a multi-character (`>= 2`) path segment before `\` and a path-like segment after `\`.
  - Parses `package.json` via `nlohmann::json` so JSON escaping (`\"`, `\\`) is decoded accurately before analysis and keys ending in `Regex`/`Pattern` are not misclassified.
  - Skips backslash and drive-path checks inside explicitly Windows-guarded blocks (`if(WIN32)` / `if(MSVC)` / `if(CMAKE_HOST_WIN32)` in CMake, `ifeq ($(OS),Windows_NT)` in Makefile, and `runs-on: windows-*` or `runner.os == 'Windows'` in GitHub Actions workflows).

#### `DC-FS-004` — Repository Symlink Portability Hazard
- **Detection:** Inspects every `EntryKind::Symlink` recorded during passive traversal (still never following symlinks into directories or cycles).
- **Probe Correlation:**
  - When `target_probe.symlink_capability` is `Supported` or `Unknown`: emits `StaticConfidence::Probable` (`Severity::Warning`, `DetectionMethod::StaticAnalysis`) with `target_probe.symlink_capability` attached as contextual evidence.
  - When `target_probe.symlink_capability == SymlinkCapability::Unsupported`: upgrades the diagnostic via `Diagnostic::upgrade_to_confirmed()` to `Confidence::Confirmed` (`Severity::Error`, `DetectionMethod::CorrelatedReproduction`) attaching `VerifiedEvidence` referencing `dc_probe_symlink_capability` and `symlink_probe_os_error`.

#### `DC-PROC-001` — Unguarded OS-Specific Shell Assumptions
- **Scope:** Inspects `package.json` `"scripts"`, `CMakeLists.txt` (`execute_process` / `add_custom_command` / `add_custom_target`), and GitHub Actions workflow `run:` steps.
- **Detection:**
  - POSIX-only assumptions: `rm -rf` / `rm -fr` / `rm -r` / `rm -f`, `chmod +x` / `chmod <mode>`, `export <IDENT>=`, `./<script>.sh` (or `bash`/`sh` script calls).
  - Windows-only assumptions: `del /f` / `del /q` / `del /s`, `rmdir /s` / `rd /s`, `set <IDENT>=`, `cmd /c` / `cmd.exe /c`.
- **Guardrails:**
  - In GitHub Actions: ignores steps inside jobs pinned to `ubuntu-*` or `macos-*` or steps with `shell: bash` / `sh` / `zsh` (for POSIX checks), and ignores jobs/steps pinned to `windows-*` or `runner.os == 'Windows'` (for Windows checks and Windows-only jobs).
  - In `CMakeLists.txt`: respects `if(WIN32)`/`if(MSVC)` vs. `if(UNIX)`/`if(APPLE)`/`if(NOT WIN32)` guards, and explicitly ignores `cmake -E rm -rf` / `${CMAKE_COMMAND} -E rm -rf` cross-platform built-in commands.
  - In `package.json`: only scans `"scripts"` commands; `cross-env FOO=bar` and `rimraf` are not flagged.

#### `DC-RT-001` — Shell Script CRLF / UTF-8 BOM Execution Hazard
- **Scope:** Inspects `.sh` and `.bash` files plus any regular non-binary file starting with `#!` (or UTF-8 BOM `\xEF\xBB\xBF` followed by `#!`).
- **Detection:** Flags a leading UTF-8 BOM (`EF BB BF`) or raw `\r\n` (CRLF) line endings.
- **Guardrails:**
  - Skips binary files containing NUL (`\0`) bytes in the header prefix or known binary extensions.
  - For `.sh`/`.bash` or shell-interpreter shebangs (`sh`, `bash`, `dash`, `ash`, `zsh`, `ksh`), CRLF on any line is flagged. For non-shell `#!` interpreters (e.g., `#!/usr/bin/env python3`), BOM at byte 0 or CRLF on line 1 (the kernel shebang line) is flagged without false-positiving on body lines.
  - Capped at `StaticConfidence::Probable` (`DetectionMethod::StaticAnalysis`) until active reproduction is added in Phase 4.

### 3. Probe Correlation Rules & Confidence Invariant

- Static rules construct diagnostics exclusively via `Diagnostic::from_static_finding(...)`, enforcing `Confidence <= Probable` at compile time.
- `DC-FS-001` attaches `target_probe.case_sensitivity` as informational context evidence, remaining `Probable` because probing a local filesystem does not prove a different target OS's mount behavior.
- `DC-FS-004` is the sole Phase 2 rule that upgrades to `Confirmed` when `target_probe.symlink_capability == SymlinkCapability::Unsupported` on the scanned target directory itself, attaching `VerifiedEvidence` from `dc_probe_symlink_capability`.

### 4. CLI Exit Code `3` and `--exclude` Behavior

- `driftcheck scan [path] [--format text|json] [--fail-on info|warning|error|critical] [--exclude <dir>]`:
  - `--exclude <dir>` is repeatable (each occurrence takes one argument) and skips matching relative directories or directory names during traversal (never excluding the scan root itself).
  - When `--fail-on <threshold>` is omitted, successful scans always exit `0` (`kExitOk`) regardless of diagnostics emitted.
  - When `--fail-on <threshold>` is provided, the full report (text or JSON) is still written to `stdout`, and if any emitted diagnostic has `severity >= threshold` (`Info < Warning < Error < Critical`), the CLI exits with code `3` (`kExitThresholdFailed`).
  - Existing codes remain `0` (clean/ok), `1` (runtime/I/O error), and `2` (invalid CLI args).

### 5. Repository Line-Ending & Test Fixture Safety

- Root `.gitattributes` enforces `* text=auto eol=lf` with `*.bat text eol=crlf`, `*.cmd text eol=crlf`, and `*.ps1 text eol=crlf` so Windows checkouts do not drift.
- Windows-illegal filenames (`aux.txt`, `a:b.txt`), case-colliding pairs (`Config.h` + `config.h`), and raw CRLF/BOM `.sh` test inputs MUST NOT be committed to `tests/fixtures/`. They are tested via in-memory `RuleContext::virtual_files` / virtual `ScannedEntry` lists and runtime-generated temporary files cleaned up via RAII.

## Consequences

- **Positive:** High-signal cross-platform checks run passively with deterministic text/JSON output, secret redaction, strict compile-time confidence guarantees, low false positives on DriftCheck itself and real workflows, and safe Windows/Git fixture hygiene.
- **Negative:** Heuristic YAML/CMake/Makefile parsers intentionally stay lightweight in Phase 2 (no full tree-sitter/YAML parser dependency) and rely on clear block/line heuristics that may need refinement if nested multiline matrix expressions expand in later phases.
