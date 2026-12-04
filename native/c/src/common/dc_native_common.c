#include "dc_native_internal.h"

#include <string.h>

static int dc_is_cont(uint8_t byte) {
  return (byte & UINT8_C(0xC0)) == UINT8_C(0x80);
}

static int dc_valid_3byte_b1(uint8_t b0, uint8_t b1) {
  if (b0 == UINT8_C(0xE0)) {
    return b1 >= UINT8_C(0xA0) && b1 <= UINT8_C(0xBF);
  }
  if (b0 == UINT8_C(0xED)) {
    return b1 >= UINT8_C(0x80) && b1 <= UINT8_C(0x9F);
  }
  return dc_is_cont(b1);
}

static int dc_valid_4byte_b1(uint8_t b0, uint8_t b1) {
  if (b0 == UINT8_C(0xF0)) {
    return b1 >= UINT8_C(0x90) && b1 <= UINT8_C(0xBF);
  }
  if (b0 == UINT8_C(0xF4)) {
    return b1 >= UINT8_C(0x80) && b1 <= UINT8_C(0x8F);
  }
  return dc_is_cont(b1);
}

static size_t dc_utf8_char_width(const uint8_t* bytes, size_t pos, size_t len) {
  const uint8_t b0 = bytes[pos];
  if (b0 <= UINT8_C(0x7F)) {
    return 1U;
  }
  if (b0 >= UINT8_C(0xC2) && b0 <= UINT8_C(0xDF)) {
    if (pos + 1U < len && dc_is_cont(bytes[pos + 1U])) {
      return 2U;
    }
    return 0U;
  }
  if (b0 >= UINT8_C(0xE0) && b0 <= UINT8_C(0xEF)) {
    if (pos + 2U < len && dc_valid_3byte_b1(b0, bytes[pos + 1U]) && dc_is_cont(bytes[pos + 2U])) {
      return 3U;
    }
    return 0U;
  }
  if (b0 >= UINT8_C(0xF0) && b0 <= UINT8_C(0xF4)) {
    if (pos + 3U < len && dc_valid_4byte_b1(b0, bytes[pos + 1U]) && dc_is_cont(bytes[pos + 2U]) &&
        dc_is_cont(bytes[pos + 3U])) {
      return 4U;
    }
    return 0U;
  }
  return 0U;
}

int dc_is_valid_utf8(const char* input) {
  if (input == NULL) {
    return 0;
  }
  const size_t len = strlen(input);
  const uint8_t* bytes = (const uint8_t*)input;
  size_t pos = 0U;
  while (pos < len) {
    const size_t width = dc_utf8_char_width(bytes, pos, len);
    if (width == 0U) {
      return 0;
    }
    pos += width;
  }
  return 1;
}

void dc_flip_ascii_case(const char* src, char* dst, size_t dst_cap) {
  if (src == NULL || dst == NULL || dst_cap == 0U) {
    return;
  }
  size_t i = 0U;
  while (src[i] != '\0' && (i + 1U) < dst_cap) {
    char ch = src[i];
    if (ch >= 'a' && ch <= 'z') {
      ch = (char)(ch - ('a' - 'A'));
    } else if (ch >= 'A' && ch <= 'Z') {
      ch = (char)(ch + ('a' - 'A'));
    }
    dst[i] = ch;
    ++i;
  }
  dst[i] = '\0';
}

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

dc_status_t dc_validate_and_init_case_probe(const char* dir_path_utf8,
                                            dc_case_probe_result_t* out_result) {
  if (dir_path_utf8 == NULL || dir_path_utf8[0] == '\0' || out_result == NULL) {
    return DC_STATUS_INVALID_ARG;
  }
  if (out_result->struct_size != (uint32_t)sizeof(dc_case_probe_result_t)) {
    return DC_STATUS_INVALID_STRUCT_SIZE;
  }
  if (!dc_is_valid_utf8(dir_path_utf8)) {
    return DC_STATUS_INVALID_UTF8;
  }

  memset(out_result, 0, sizeof(*out_result));
  out_result->struct_size = (uint32_t)sizeof(dc_case_probe_result_t);
  out_result->abi_version = DC_NATIVE_ABI_VERSION;
  out_result->sensitivity = DC_CASE_UNKNOWN;
  return DC_STATUS_OK;
}

dc_status_t dc_validate_and_init_symlink_probe(const char* dir_path_utf8,
                                               dc_symlink_probe_result_t* out_result) {
  if (dir_path_utf8 == NULL || dir_path_utf8[0] == '\0' || out_result == NULL) {
    return DC_STATUS_INVALID_ARG;
  }
  if (out_result->struct_size != (uint32_t)sizeof(dc_symlink_probe_result_t)) {
    return DC_STATUS_INVALID_STRUCT_SIZE;
  }
  if (!dc_is_valid_utf8(dir_path_utf8)) {
    return DC_STATUS_INVALID_UTF8;
  }

  memset(out_result, 0, sizeof(*out_result));
  out_result->struct_size = (uint32_t)sizeof(dc_symlink_probe_result_t);
  out_result->abi_version = DC_NATIVE_ABI_VERSION;
  out_result->capability = DC_SYMLINK_UNKNOWN;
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
