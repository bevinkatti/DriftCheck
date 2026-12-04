#ifndef DRIFTCHECK_NATIVE_DC_NATIVE_INTERNAL_H
#define DRIFTCHECK_NATIVE_DC_NATIVE_INTERNAL_H

#include "dc_native.h"

#include <stddef.h>
#include <stdint.h>

/**
 * Validates out_info != NULL and out_info->struct_size == sizeof(dc_host_info_t),
 * then resets fields while preserving struct_size and setting abi_version.
 */
dc_status_t dc_validate_and_init_host_info(dc_host_info_t* out_info);

/**
 * Validates caller buffer arguments before invoking OS-specific probes.
 */
dc_status_t dc_validate_string_buffer_args(const char* buf, size_t capacity,
                                           const size_t* out_required);

/**
 * Copies a NUL-terminated string into caller-owned buffer with truncation
 * protection and required-size reporting.
 */
dc_status_t dc_copy_utf8_to_buffer(const char* src, char* buf, size_t capacity,
                                   size_t* out_required);

/**
 * Detects host byte order without undefined behavior.
 */
uint32_t dc_detect_host_endianness(void);

#endif /* DRIFTCHECK_NATIVE_DC_NATIVE_INTERNAL_H */
