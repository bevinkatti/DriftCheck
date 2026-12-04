# DriftCheck Engineering Rules for Coding Agents

1. Read `docs/PROJECT_SPEC.md` before making architectural decisions.
2. Work strictly one phase at a time. Never scaffold future phases or create empty directories.
3. Never register stubbed CLI commands or placeholder rules presented as working features.
4. Keep C++ strictly C++20 (no C++23 `std::expected`). Keep `native/c/` strictly C17 behind the versioned `dc_native.h` ABI (explicit `DC_NATIVE_ABI_VERSION`, `struct_size`, fixed-width types, explicit capacities, ownership, and `dc_status_t` codes).
5. On Windows, never rely solely on a manifest for UTF-8—use wide-character Win32 APIs (`GetCommandLineW`, `*W` file APIs) plus centralized strict UTF-8/UTF-16 conversion, and test Unicode and long paths independently.
6. Never use POSIX `pathconf` for case-sensitivity detection—use a controlled, exclusive temp-file probe inside the target directory with inode/file-ID verification and guaranteed cleanup.
7. Pin all third-party dependencies to immutable commit SHAs or verified `URL_HASH SHA256` archives—never unverified release tags.
8. Treat repository inputs as untrusted: never execute target repo scripts during passive scans; never use `system()` or shell string concatenation.
9. Never fabricate build output, test results, benchmarks, or unproven differentiation claims. Run real commands and report actual output.
10. Keep `docs/research/` updated as an ongoing validation track. Stop at each milestone for review.