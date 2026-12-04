# ADR 0005: Per-Directory Case-Sensitivity Probe, Symlink Probe, and Type-Enforced Diagnostic Schema

- **Status:** Accepted
- **Date:** 2026-12-04
- **Phase:** Phase 1 (Discovery & Capability Probing)

## Context

Filesystem case sensitivity and symbolic link creation capability are not static OS-wide constants:

1. **Per-Directory Case Behavior:** Windows NTFS supports per-directory case sensitivity flags (`fsutil file setCaseSensitiveInfo`), Linux filesystems vary across mounts (`ext4` `casefold`, `tmpfs`, `overlayfs`, DrvFs/NTFS-3g), and macOS APFS defaults to case-insensitive while supporting case-sensitive volumes. POSIX `pathconf(_PC_CASE_SENSITIVE)` does not exist on Linux and cannot reliably reflect per-directory runtime behavior across mounts.
2. **Symlink Privileges:** Unprivileged symlink creation succeeds on POSIX when permitted by the filesystem, whereas Windows requires either elevated privileges (`SeCreateSymbolicLinkPrivilege`) or Developer Mode (`SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE`).
3. **Diagnostic Trustworthiness:** Static inspections and build-file heuristics can identify portability risks, but static patterns alone cannot prove a runtime failure on a given target environment without probe or reproduction evidence.

## Decision

1. **Extend the Versioned C17 ABI (`DC_NATIVE_ABI_VERSION` = 2):**
   - Add `dc_probe_dir_case_sensitivity(const char* dir_path_utf8, dc_case_probe_result_t* out_result)` and `dc_probe_symlink_capability(const char* dir_path_utf8, dc_symlink_probe_result_t* out_result)` to `native/c/include/dc_native.h` with caller-initialized `struct_size`, fixed-width `uint32_t` fields, and `underlying_os_error` diagnostics.
   - Keep POSIX/Darwin feature-test macros (`_POSIX_C_SOURCE`, `_DARWIN_C_SOURCE`) in `CMakeLists.txt` rather than inside `.c` source files.

2. **Exclusive Temp-File Case-Sensitivity Probe with Identity Verification:**
   - Inside the target directory, create a uniquely named mixed-case ASCII temporary file using exclusive creation (`CREATE_NEW` via `*W` extended-length `\\?\` paths on Windows; `O_CREAT | O_EXCL` on POSIX).
   - Attempt to open the flipped-case filename (`OPEN_EXISTING` on Windows; `O_RDONLY | O_NOFOLLOW` on POSIX).
   - If found, verify that both descriptors refer to the same underlying file object (`FILE_ID_INFO` / `BY_HANDLE_FILE_INFORMATION` volume serial + file ID on Windows; `(st_dev, st_ino)` via `fstat` on POSIX).
   - Report `DC_CASE_SENSITIVE`, `DC_CASE_INSENSITIVE`, or `DC_CASE_UNKNOWN` when the directory is non-writable or permission-restricted (`EACCES`, `EPERM`, `EROFS`, `ERROR_ACCESS_DENIED`), and guarantee temp-file deletion across every exit path.

3. **Controlled Symlink Capability Probe:**
   - Create a temporary target file inside the target directory and attempt to create a relative symbolic link to it (`CreateSymbolicLinkW` with `SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE` fallback on Windows; `symlink` + `lstat` verification on POSIX), distinguishing `DC_SYMLINK_SUPPORTED`, `DC_SYMLINK_UNSUPPORTED` (e.g., `ERROR_PRIVILEGE_NOT_HELD`), and `DC_SYMLINK_UNKNOWN` (non-writable directory), while deleting both symlink and target in all exit paths.

4. **Type-Enforced Diagnostic Confidence & Centralized Secret Redaction:**
   - Define `dc::diagnostics::Diagnostic` with private construction and two distinct pathways:
     - `Diagnostic::from_static_finding(...)`, which accepts `StaticConfidence` (`Unverified`, `Potential`, `Probable` — omitting `Confirmed` from the type itself) so static analyzers cannot emit `Confirmed` diagnostics at compile time.
     - `Diagnostic::from_runtime_probe(...)` and `Diagnostic::upgrade_to_confirmed(...)`, which require a non-empty `VerifiedEvidence` payload (`summary`, `probe_or_command`).
   - Route human-readable and JSON report strings through `dc::redact::redact_text()` to scrub private key blocks, bearer tokens, API token patterns, embedded URL credentials, and sensitive environment/config values before output.

## Consequences

- **Positive:** Per-directory probe results reflect ground-truth kernel/filesystem behavior rather than OS-level assumptions; static vs. confirmed confidence is enforced in the C++20 type system; and secret redaction applies uniformly across all Phase 1+ outputs.
- **Negative:** Probing a read-only directory reports `unknown` rather than guessing from OS defaults, which Phase 2 correlation rules must treat explicitly as unconfirmed evidence.
