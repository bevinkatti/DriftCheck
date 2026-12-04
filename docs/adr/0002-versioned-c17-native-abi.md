# ADR 0002: Versioned C17 Native Platform ABI (`dc_native.h`)

- **Status:** Accepted
- **Date:** 2026-12-04
- **Phase:** Phase 0 (Foundation)

## Context

DriftCheck's C++20 core delegates low-level operating system probes and syscall-level checks (host capability detection, and in later phases per-directory temp-file case-sensitivity probing, symlink privilege checks, and shell-less process primitives) to `native/c/` (`driftcheck_native`). Crossing between C17 and C++20 requires an explicit ABI contract that protects against struct layout drift, silent truncation, ambiguous integer sizes, and leaked ownership.

## Decision

Every public interface in `native/c/include/dc_native.h` adheres to the following strict C17 (`extern "C"`) ABI contract:

1. **Compile-Time & Runtime ABI Versioning:** Expose `DC_NATIVE_ABI_VERSION` and `uint32_t dc_native_abi_version(void)`. C++ wrappers verify ABI compatibility before trusting returned structs.
2. **Caller-Initialized `struct_size` Validation:** Every input/output ABI struct begins with `uint32_t struct_size`, initialized by the caller via `sizeof(...)` and validated at entry by the C implementation (`DC_STATUS_INVALID_STRUCT_SIZE` on mismatch).
3. **Fixed-Width Types Exclusively:** ABI structs and function signatures use `<stdint.h>` and `<stddef.h>` (`uint32_t`, `size_t`, etc.) rather than platform-varying `int`, `long`, or C enum fields inside struct layouts.
4. **Explicit `dc_status_t` Error Codes:** Functions return `dc_status_t` (`DC_STATUS_OK`, `DC_STATUS_INVALID_ARG`, `DC_STATUS_INVALID_STRUCT_SIZE`, `DC_STATUS_BUFFER_TOO_SMALL`, `DC_STATUS_PERMISSION_DENIED`, `DC_STATUS_UNSUPPORTED`, `DC_STATUS_IO_ERROR`, `DC_STATUS_INVALID_UTF8`, `DC_STATUS_ABI_MISMATCH`).
5. **Truncation-Safe Caller-Owned Buffers & Documented Ownership:** String-returning native functions accept `(char* buf, size_t capacity, size_t* out_required)`. When `buf == NULL` or `capacity < required`, they write `*out_required` (including the NUL terminator), ensure `buf[0] = '\0'` if `buf != NULL && capacity > 0`, and return `DC_STATUS_BUFFER_TOO_SMALL`. Static strings returned by `dc_status_string()` are library-owned read-only constants; any future heap-allocated native object must expose a paired `dc_*_free()` destructor.
6. **Strict Platform Isolation:** Separate `win32/`, `linux/`, and `macos/` implementations compile only on their target OS, sharing only pure ABI utility helpers (`common/`). Never assume `macOS == Linux`.

## Consequences

- **Positive:** Prevents silent ABI mismatches, eliminates silent buffer truncation, keeps `native/c/` cleanly decoupled from C++ exceptions/STL, and makes OS-specific quirks isolated and testable.
- **Negative:** Requires boilerplate `struct_size` initialization and two-step buffer sizing in C++ wrapper helpers (`src/platform/`).
