#ifndef DRIFTCHECK_NATIVE_DC_NATIVE_H
#define DRIFTCHECK_NATIVE_DC_NATIVE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Compile-time version of the DriftCheck C17 native ABI.
 * Callers should verify runtime compatibility via dc_native_abi_version().
 */
#define DC_NATIVE_ABI_VERSION UINT32_C(1)

/**
 * Explicit error/status codes returned across the C17 native ABI boundary.
 */
typedef enum dc_status_t {
  DC_STATUS_OK = 0,
  DC_STATUS_INVALID_ARG = 1,
  DC_STATUS_INVALID_STRUCT_SIZE = 2,
  DC_STATUS_BUFFER_TOO_SMALL = 3,
  DC_STATUS_PERMISSION_DENIED = 4,
  DC_STATUS_UNSUPPORTED = 5,
  DC_STATUS_IO_ERROR = 6,
  DC_STATUS_INVALID_UTF8 = 7,
  DC_STATUS_ABI_MISMATCH = 8
} dc_status_t;

/**
 * Operating system family identifiers (stored in uint32_t ABI fields).
 */
typedef enum dc_os_family_t {
  DC_OS_UNKNOWN = 0,
  DC_OS_WINDOWS = 1,
  DC_OS_LINUX = 2,
  DC_OS_MACOS = 3
} dc_os_family_t;

/**
 * CPU architecture identifiers (stored in uint32_t ABI fields).
 */
typedef enum dc_cpu_arch_t {
  DC_ARCH_UNKNOWN = 0,
  DC_ARCH_X86_64 = 1,
  DC_ARCH_ARM64 = 2,
  DC_ARCH_X86 = 3,
  DC_ARCH_ARM = 4
} dc_cpu_arch_t;

/**
 * Host byte-order identifiers (stored in uint32_t ABI fields).
 */
typedef enum dc_endianness_t {
  DC_ENDIAN_UNKNOWN = 0,
  DC_ENDIAN_LITTLE = 1,
  DC_ENDIAN_BIG = 2
} dc_endianness_t;

/**
 * Host platform capabilities and architecture metadata.
 *
 * Ownership & ABI rules:
 * - Caller owns the dc_host_info_t storage.
 * - Caller MUST initialize struct_size = (uint32_t)sizeof(dc_host_info_t)
 *   before passing the pointer to dc_probe_host_info().
 * - Fixed-width integers are used exclusively across the ABI boundary.
 */
typedef struct dc_host_info_t {
  uint32_t struct_size;
  uint32_t abi_version;
  uint32_t os_family;
  uint32_t cpu_arch;
  uint32_t endianness;
  uint32_t pointer_width_bits;
  uint32_t logical_cpu_count;
  uint32_t path_separator;
} dc_host_info_t;

/**
 * Returns the runtime ABI version compiled into driftcheck_native.
 */
uint32_t dc_native_abi_version(void);

/**
 * Returns a static, read-only UTF-8 description for a dc_status_t code.
 *
 * Ownership: The returned pointer refers to static library storage and MUST NOT
 * be freed or modified by the caller.
 */
const char* dc_status_string(dc_status_t status);

/**
 * Probes host OS family, CPU architecture, endianness, pointer width,
 * logical CPU count, and native path separator.
 *
 * Preconditions:
 * - out_info != NULL (else returns DC_STATUS_INVALID_ARG).
 * - out_info->struct_size == sizeof(dc_host_info_t)
 *   (else returns DC_STATUS_INVALID_STRUCT_SIZE).
 */
dc_status_t dc_probe_host_info(dc_host_info_t* out_info);

/**
 * Probes the host operating system version string as UTF-8.
 *
 * Buffer capacity & ownership rules:
 * - Caller owns `buf` (may be NULL only when `capacity == 0` and
 *   `out_required != NULL` to query the required byte count).
 * - On DC_STATUS_OK, writes a NUL-terminated UTF-8 string into `buf` and sets
 *   `*out_required` (if non-NULL) to bytes written including the NUL terminator.
 * - On DC_STATUS_BUFFER_TOO_SMALL, sets `*out_required` (if non-NULL) to the
 *   required buffer capacity in bytes (including NUL). If `buf != NULL` and
 *   `capacity > 0`, sets `buf[0] = '\0'`.
 */
dc_status_t dc_probe_host_os_version(char* buf, size_t capacity, size_t* out_required);

#ifdef __cplusplus
}
#endif

#endif /* DRIFTCHECK_NATIVE_DC_NATIVE_H */
