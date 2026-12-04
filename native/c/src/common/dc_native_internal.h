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
 * Validates dir_path_utf8 (non-NULL, non-empty, valid UTF-8) and out_result
 * (non-NULL, struct_size == sizeof(dc_case_probe_result_t)).
 */
dc_status_t dc_validate_and_init_case_probe(const char* dir_path_utf8,
                                            dc_case_probe_result_t* out_result);

/**
 * Validates dir_path_utf8 (non-NULL, non-empty, valid UTF-8) and out_result
 * (non-NULL, struct_size == sizeof(dc_symlink_probe_result_t)).
 */
dc_status_t dc_validate_and_init_symlink_probe(const char* dir_path_utf8,
                                               dc_symlink_probe_result_t* out_result);

/**
 * Validates strict RFC 3629 UTF-8 encoding (returns 1 if valid, 0 otherwise).
 */
int dc_is_valid_utf8(const char* input);

/**
 * Copies ASCII `src` into `dst` while flipping case of ASCII letters [A-Za-z].
 */
void dc_flip_ascii_case(const char* src, char* dst, size_t dst_cap);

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
