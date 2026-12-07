# DriftCheck Research & Product Validation Track

> **Core Principle:** DriftCheck's value proposition and differentiation are treated as **unproven hypotheses** until backed by reproducible evidence. Do not claim superiority or differentiation over existing linters, CI matrices, or container tools without verified benchmarks and corpus data recorded here.

## Purpose of This Track

As defined in [docs/PROJECT_SPEC.md](../PROJECT_SPEC.md), `docs/research/` is maintained alongside engineering phases to answer three empirical questions:

1. **Where do real cross-platform portability failures actually occur?**
   Collect concrete, public failure cases (GitHub issues, build logs, CI failures across Windows, macOS, and Linux) categorized by root cause (case sensitivity, path separators, Windows reserved names, symlink permissions, shell quoting, line endings, locale/encoding, compiler/target macros).
2. **What do existing tools catch vs. miss?**
   Evaluate existing static analyzers, linters, formatting checks, pre-commit hooks, and CI matrix workflows against the collected failure corpus without assuming gaps beforehand.
3. **How accurate and fast is DriftCheck on real repositories?**
   Measure false positives, false negatives, runtime overhead, and actionability of DriftCheck diagnostics against curated corpus fixtures and open-source repositories.

## Planned Directory Structure (Populated Incrementally)

Subdirectories will be added only as concrete evidence artifacts are produced in later phases:

- **Phase 1–2:** Ecosystem & competitor matrix + initial real-world portability failure corpus (links, minimal reproducers, root-cause tags) + dogfood false-positive checks
- **Phase 3–4:** C/C++ and Rust analyzer validation notes + correlation accuracy evaluation
- **Phase 5:** Reproducible benchmark harnesses and quantitative false-positive/false-negative reports

## Phase 2 Validation Log

- **Status:** Phase 2 rules implemented (`DC-FS-001` through `DC-FS-004`, `DC-PROC-001`, `DC-RT-001`); cross-repo comparative benchmarks remain deferred until Phase 5.
- **Dogfood False-Positive Check (DriftCheck Repository):**
  - **Command:** `driftcheck scan . --exclude tests/fixtures --format json` (and `--fail-on info`)
  - **Observed on Windows 11 (`10.0.26300`, `x86_64`, `windows-msvc-release`)**:
    - `files_scanned: 73`, `directories_scanned: 35`, `excluded_directories: 3` (`.git`, `build`, `tests/fixtures`)
    - `target_probe`: `case_sensitivity = case_insensitive`, `symlink_capability = supported`
    - `diagnostics: []` (`0` false positives; exit code `0`)
  - **Observed on WSL2 Ubuntu 24.04.3 LTS (`x86_64`, Linux GCC 13 build on `/mnt/d/opensauce/DriftCheck`)**:
    - `files_scanned: 73`, `directories_scanned: 35`, `excluded_directories: 3`
    - `target_probe`: `case_sensitivity = case_insensitive` (accurately reflecting the mounted DrvFs directory), `symlink_capability = supported`
    - `diagnostics: []` (`0` false positives; exit code `0`)
- **False-Positive Guardrails Identified & Verified in Phase 2:**
  - Shell-escaped parentheses in CI (`find ... \( -name '*.cpp' \)`) and line-continuation backslashes (`\`) must be ignored by `DC-FS-003`.
  - CMake's built-in cross-platform `${CMAKE_COMMAND} -E rm -rf` (including multi-line calls) must be ignored by `DC-PROC-001`.
  - GitHub Actions steps pinned to `ubuntu-*`/`macos-*` or `shell: bash`, and `windows-*` / `runner.os == 'Windows'` blocks, must not trigger unguarded-shell or Windows-path alerts.
  - Compiler include/library flags (`-I/home/...`, `-L/Users/...`) must be detected by `DC-FS-003` while HTTP/HTTPS URL paths (`https://.../Users/...`) and regex escapes (`\d+`, `foo\.bar`) are ignored.
  - Windows-illegal filenames (`aux.txt`, `a:b.txt`), case-colliding pairs, and raw CRLF/BOM scripts must never be committed to Git `tests/fixtures/`; they are tested via virtual `RuleContext` entries and runtime temporary files.
- **Next Validation Milestone (Phase 3–5):** Collect an external multi-repository portability failure corpus and benchmark precision/recall and scan overhead against existing linters and CI workflows.
