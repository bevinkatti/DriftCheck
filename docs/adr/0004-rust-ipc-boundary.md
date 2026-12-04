# ADR 0004: Deferred Phase 3 Rust Analyzer IPC Boundary

- **Status:** Accepted (Implementation Deferred to Phase 3)
- **Date:** 2026-12-04
- **Phase:** Phase 0 (Decision Recorded; No Rust Code in Phase 0)

## Context

In Phase 3, DriftCheck plans to evaluate whether a dedicated Rust analyzer (`cargo_metadata`, AST inspection of `#[cfg]` / `#[cfg_attr]` attributes via `syn`, `build.rs` heuristics, target-specific dependencies, and FFI assumptions) adds measurable diagnostic accuracy for Rust repositories. Embedding Rust directly inside the C++ binary via static linking (`cxx` / `cbindgen`) couples CMake and Cargo toolchains, complicates cross-platform sanitizers, requires every contributor/CI job to install a Rust toolchain, and exposes the core engine to Rust panic unwinding across FFI boundaries.

## Decision

1. **Defer Rust Scaffolding to Phase 3:** Zero Rust files or Cargo manifests are created in Phase 0–2.
2. **Process-Isolated Companion Worker Boundary:** When introduced in Phase 3 (pending product-validation gating), the Rust analyzer (`driftcheck-rust-analyzer`) will run as a single-invocation subprocess behind a C++ `IRustAnalyzer` interface, spawned at most once per scan only when `Cargo.toml` is discovered.
3. **Versioned JSON IPC over `stdin`/`stdout`:** The C++ core passes a versioned request payload via `stdin` (without shell string interpolation, using `CreateProcessW` / `posix_spawn` with strict timeouts) and parses structured JSON diagnostics from `stdout`.
4. **Optional Capability Degradation:** Core DriftCheck continues to build, test, and run cleanly on systems without a Rust toolchain.

## Consequences

- **Positive:** Keeps CMake + C++20/C17 builds fast and self-contained, isolates Rust panics and parser failures to a bounded child process, and cleanly decouples CMake and Cargo dependency graphs.
- **Negative:** Adds one subprocess spawn and JSON serialization round-trip when scanning Rust repositories in Phase 3.
