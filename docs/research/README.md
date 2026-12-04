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

- **Phase 1–2:** Ecosystem & competitor matrix + initial real-world portability failure corpus (links, minimal reproducers, root-cause tags)
- **Phase 3–4:** C/C++ and Rust analyzer validation notes + correlation accuracy evaluation
- **Phase 5:** Reproducible benchmark harnesses and quantitative false-positive/false-negative reports

## Phase 0 Baseline Status

- **Status:** Track initialized (Phase 0 foundation).
- **Verified Facts So Far:** None claimed for product efficacy yet; Phase 0 establishes only the core C++20 engine skeleton, C17 host-info probe ABI, and cross-platform CI matrix.
- **Next Validation Milestone (Phase 1):** Document concrete capabilities and limitations of existing tools (`git` config checks, ShellCheck, CMake diagnostics, GitHub Actions matrix workflows, pre-commit hooks) before implementing Phase 2 portability rules.
