#include "dc_native_internal.h"

#include <string.h>

uint32_t dc_native_abi_version(void) {
  return DC_NATIVE_ABI_VERSION;
}

const char* dc_status_string(dc_status_t status) {
  switch (status) {
  case DC_STATUS_OK:
    return "ok";
  case DC_STATUS_INVALID_ARG:
    return "invalid argument";
  case DC_STATUS_INVALID_STRUCT_SIZE:
    return "invalid struct_size";
  case DC_STATUS_BUFFER_TOO_SMALL:
    return "buffer too small";
  case DC_STATUS_PERMISSION_DENIED:
    return "permission denied";
  case DC_STATUS_UNSUPPORTED:
    return "unsupported";
  case DC_STATUS_IO_ERROR:
    return "i/o error";
  case DC_STATUS_INVALID_UTF8:
    return "invalid utf-8";
  case DC_STATUS_ABI_MISMATCH:
    return "abi mismatch";
  default:
    return "unknown status";
  }
}

dc_status_t dc_validate_and_init_host_info(dc_host_info_t* out_info) {
  if (out_info == NULL) {
    return DC_STATUS_INVALID_ARG;
  }
  if (out_info->struct_size != (uint32_t)sizeof(dc_host_info_t)) {
    return DC_STATUS_INVALID_STRUCT_SIZE;
  }

  memset(out_info, 0, sizeof(*out_info));
  out_info->struct_size = (uint32_t)sizeof(dc_host_info_t);
  out_info->abi_version = DC_NATIVE_ABI_VERSION;
  return DC_STATUS_OK;
}

dc_status_t dc_validate_string_buffer_args(const char* buf, size_t capacity,
                                           const size_t* out_required) {
  if (buf == NULL) {
    if (capacity != 0U || out_required == NULL) {
      return DC_STATUS_INVALID_ARG;
    }
  }
  return DC_STATUS_OK;
}

dc_status_t dc_copy_utf8_to_buffer(const char* src, char* buf, size_t capacity,
                                   size_t* out_required) {
  const dc_status_t arg_status = dc_validate_string_buffer_args(buf, capacity, out_required);
  if (arg_status != DC_STATUS_OK) {
    if (buf != NULL && capacity > 0U) {
      buf[0] = '\0';
    }
    return arg_status;
  }

  if (src == NULL) {
    if (buf != NULL && capacity > 0U) {
      buf[0] = '\0';
    }
    return DC_STATUS_INVALID_ARG;
  }

  const size_t len = strlen(src);
  const size_t required = len + 1U;
  if (out_required != NULL) {
    *out_required = required;
  }

  if (buf == NULL || capacity < required) {
    if (buf != NULL && capacity > 0U) {
      buf[0] = '\0';
    }
    return DC_STATUS_BUFFER_TOO_SMALL;
  }

  memcpy(buf, src, required);
  return DC_STATUS_OK;
}

uint32_t dc_detect_host_endianness(void) {
  const uint16_t probe = UINT16_C(0x0102);
  uint8_t bytes[2] = {0, 0};
  memcpy(bytes, &probe, sizeof(bytes));
  if (bytes[0] == UINT8_C(0x02) && bytes[1] == UINT8_C(0x01)) {
    return DC_ENDIAN_LITTLE;
  }
  if (bytes[0] == UINT8_C(0x01) && bytes[1] == UINT8_C(0x02)) {
    return DC_ENDIAN_BIG;
  }
  return DC_ENDIAN_UNKNOWN;
}
