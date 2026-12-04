# Security Policy

## Threat Model & Local-First Principles

DriftCheck treats every inspected repository as untrusted input:

- **Local-First Execution:** No telemetry, automatic uploads, or background network calls.
- **Passive Inspection by Default:** Repository discovery and static analysis must never execute target repository scripts (`build.rs`, `Makefile` targets, `package.json` scripts, or project binaries).
- **Explicit Opt-In for Active Probes (Planned Phase 4):** Reproduction commands will require explicit opt-in, shell-less process spawning (`CreateProcessW` / `posix_spawn`), strict timeouts, and resource bounds.
- **Filesystem & Path Safety:** Wide-character Windows APIs, strict UTF-8/UTF-16 validation (`MB_ERR_INVALID_CHARS` / `WC_ERR_INVALID_CHARS`), symlink loop guards, and temp-file race protections.
- **Secret Redaction:** Sensitive tokens, credentials, and private keys must be redacted before appearing in diagnostic output.

## Supported Versions

DriftCheck is currently in early foundation development (`v0.1.0-dev` / Phase 0). Security fixes apply directly to the default branch.

## Reporting a Vulnerability

Please do not open public GitHub issues for unpatched security vulnerabilities, particularly issues involving:

- Arbitrary code execution when inspecting untrusted repositories
- Path traversal or symlink-following vulnerabilities outside intended probe paths
- Buffer overflows or memory safety errors in `native/c/` (`driftcheck_native`)
- Unredacted secret leakage in reports

Instead, report vulnerabilities privately to the repository maintainers via GitHub Security Advisories ("Report a vulnerability" in the repository Security tab) with:

1. Affected commit SHA and target platform (Windows/Linux/macOS)
2. Minimal reproduction steps or test fixture
3. Observed vs. expected behavior
