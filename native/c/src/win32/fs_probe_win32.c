#include "dc_native_internal.h"

#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable : 4201)
#endif
#include <windows.h>
#ifdef _MSC_VER
#pragma warning(pop)
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#ifndef SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE
#define SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE 0x2
#endif

static int dc_win32_is_ascii_alpha(wchar_t ch) {
  return (ch >= L'A' && ch <= L'Z') || (ch >= L'a' && ch <= L'z');
}

static int dc_win32_has_extended_prefix(const wchar_t* path) {
  return wcsncmp(path, L"\\\\?\\", 4U) == 0 || wcsncmp(path, L"\\\\.\\", 4U) == 0;
}

static dc_status_t dc_win32_utf8_to_wide_alloc(const char* utf8, wchar_t** out_wide) {
  *out_wide = NULL;
  const int needed = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8, -1, NULL, 0);
  if (needed <= 0) {
    return DC_STATUS_INVALID_UTF8;
  }

  wchar_t* buf = (wchar_t*)calloc((size_t)needed, sizeof(wchar_t));
  if (buf == NULL) {
    return DC_STATUS_IO_ERROR;
  }

  const int written = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8, -1, buf, needed);
  if (written != needed) {
    free(buf);
    return DC_STATUS_INVALID_UTF8;
  }

  *out_wide = buf;
  return DC_STATUS_OK;
}

static wchar_t* dc_win32_dup_and_normalize_slashes(const wchar_t* src) {
  const size_t len = wcslen(src);
  wchar_t* copy = (wchar_t*)calloc(len + 1U, sizeof(wchar_t));
  if (copy == NULL) {
    return NULL;
  }
  for (size_t i = 0U; i < len; ++i) {
    copy[i] = (src[i] == L'/') ? L'\\' : src[i];
  }
  copy[len] = L'\0';
  return copy;
}

static dc_status_t dc_win32_resolve_full_path_alloc(const wchar_t* src, wchar_t** out_abs) {
  *out_abs = NULL;
  const DWORD needed = GetFullPathNameW(src, 0U, NULL, NULL);
  if (needed == 0U) {
    return DC_STATUS_IO_ERROR;
  }

  wchar_t* buf = (wchar_t*)calloc((size_t)needed, sizeof(wchar_t));
  if (buf == NULL) {
    return DC_STATUS_IO_ERROR;
  }

  const DWORD written = GetFullPathNameW(src, needed, buf, NULL);
  if (written == 0U || written >= needed) {
    free(buf);
    return DC_STATUS_IO_ERROR;
  }
  *out_abs = buf;
  return DC_STATUS_OK;
}

static dc_status_t dc_win32_prepend_prefix(const wchar_t* prefix, const wchar_t* body,
                                           wchar_t** out_path) {
  const size_t prefix_len = wcslen(prefix);
  const size_t body_len = wcslen(body);
  wchar_t* result = (wchar_t*)calloc(prefix_len + body_len + 1U, sizeof(wchar_t));
  if (result == NULL) {
    return DC_STATUS_IO_ERROR;
  }
  memcpy(result, prefix, prefix_len * sizeof(wchar_t));
  memcpy(result + prefix_len, body, (body_len + 1U) * sizeof(wchar_t));
  *out_path = result;
  return DC_STATUS_OK;
}

static dc_status_t dc_win32_to_extended_dir(const wchar_t* wide_dir, wchar_t** out_ext_dir) {
  *out_ext_dir = NULL;
  if (dc_win32_has_extended_prefix(wide_dir)) {
    const size_t len = wcslen(wide_dir);
    wchar_t* copy = (wchar_t*)calloc(len + 1U, sizeof(wchar_t));
    if (copy == NULL) {
      return DC_STATUS_IO_ERROR;
    }
    memcpy(copy, wide_dir, (len + 1U) * sizeof(wchar_t));
    *out_ext_dir = copy;
    return DC_STATUS_OK;
  }

  wchar_t* normalized = dc_win32_dup_and_normalize_slashes(wide_dir);
  if (normalized == NULL) {
    return DC_STATUS_IO_ERROR;
  }

  const size_t norm_len = wcslen(normalized);
  const int is_unc = norm_len >= 2U && normalized[0] == L'\\' && normalized[1] == L'\\';
  const int is_drive_abs = norm_len >= 3U && dc_win32_is_ascii_alpha(normalized[0]) &&
                           normalized[1] == L':' && normalized[2] == L'\\';

  wchar_t* abs_path = normalized;
  if (!is_unc && !is_drive_abs) {
    wchar_t* resolved = NULL;
    const dc_status_t res = dc_win32_resolve_full_path_alloc(normalized, &resolved);
    free(normalized);
    if (res != DC_STATUS_OK) {
      return res;
    }
    abs_path = resolved;
  }

  dc_status_t status = DC_STATUS_IO_ERROR;
  if (dc_win32_has_extended_prefix(abs_path)) {
    *out_ext_dir = abs_path;
    return DC_STATUS_OK;
  }

  const size_t abs_len = wcslen(abs_path);
  if (abs_len >= 2U && abs_path[0] == L'\\' && abs_path[1] == L'\\') {
    status = dc_win32_prepend_prefix(L"\\\\?\\UNC\\", abs_path + 2U, out_ext_dir);
  } else {
    status = dc_win32_prepend_prefix(L"\\\\?\\", abs_path, out_ext_dir);
  }
  free(abs_path);
  return status;
}

static dc_status_t dc_win32_join_ascii_child(const wchar_t* ext_dir, const char* child_ascii,
                                             wchar_t** out_full) {
  *out_full = NULL;
  const size_t dir_len = wcslen(ext_dir);
  const size_t child_len = strlen(child_ascii);
  const int needs_sep = (dir_len > 0U && ext_dir[dir_len - 1U] != L'\\') ? 1 : 0;
  const size_t total = dir_len + (size_t)needs_sep + child_len + 1U;

  wchar_t* joined = (wchar_t*)calloc(total, sizeof(wchar_t));
  if (joined == NULL) {
    return DC_STATUS_IO_ERROR;
  }

  memcpy(joined, ext_dir, dir_len * sizeof(wchar_t));
  size_t cursor = dir_len;
  if (needs_sep != 0) {
    joined[cursor] = L'\\';
    ++cursor;
  }
  for (size_t i = 0U; i < child_len; ++i) {
    joined[cursor + i] = (wchar_t)(unsigned char)child_ascii[i];
  }
  joined[cursor + child_len] = L'\0';
  *out_full = joined;
  return DC_STATUS_OK;
}

static dc_status_t dc_win32_verify_target_dir(const wchar_t* ext_dir, uint32_t* out_os_err,
                                              int* out_restricted) {
  *out_restricted = 0;
  const DWORD attrs = GetFileAttributesW(ext_dir);
  if (attrs == INVALID_FILE_ATTRIBUTES) {
    const DWORD err = GetLastError();
    *out_os_err = (uint32_t)err;
    if (err == ERROR_ACCESS_DENIED) {
      *out_restricted = 1;
      return DC_STATUS_OK;
    }
    return DC_STATUS_IO_ERROR;
  }
  if ((attrs & FILE_ATTRIBUTE_DIRECTORY) == 0U) {
    *out_os_err = (uint32_t)ERROR_DIRECTORY;
    return DC_STATUS_IO_ERROR;
  }
  return DC_STATUS_OK;
}

static int dc_win32_handles_same_file(HANDLE h1, HANDLE h2) {
  FILE_ID_INFO id1;
  FILE_ID_INFO id2;
  ZeroMemory(&id1, sizeof(id1));
  ZeroMemory(&id2, sizeof(id2));
  if (GetFileInformationByHandleEx(h1, FileIdInfo, &id1, (DWORD)sizeof(id1)) != 0 &&
      GetFileInformationByHandleEx(h2, FileIdInfo, &id2, (DWORD)sizeof(id2)) != 0) {
    return (id1.VolumeSerialNumber == id2.VolumeSerialNumber &&
            memcmp(&id1.FileId, &id2.FileId, sizeof(id1.FileId)) == 0)
               ? 1
               : 0;
  }

  BY_HANDLE_FILE_INFORMATION bi1;
  BY_HANDLE_FILE_INFORMATION bi2;
  ZeroMemory(&bi1, sizeof(bi1));
  ZeroMemory(&bi2, sizeof(bi2));
  if (GetFileInformationByHandle(h1, &bi1) != 0 && GetFileInformationByHandle(h2, &bi2) != 0) {
    return (bi1.dwVolumeSerialNumber == bi2.dwVolumeSerialNumber &&
            bi1.nFileIndexHigh == bi2.nFileIndexHigh && bi1.nFileIndexLow == bi2.nFileIndexLow)
               ? 1
               : 0;
  }
  return 0;
}

static int dc_win32_is_access_restriction(DWORD err) {
  return (err == ERROR_ACCESS_DENIED || err == ERROR_WRITE_PROTECT) ? 1 : 0;
}

static dc_status_t dc_win32_create_unique_temp_file(const wchar_t* ext_dir, const char* tag,
                                                    const void* seed_ptr, HANDLE* out_handle,
                                                    wchar_t** out_full_path, char* out_name_buf,
                                                    size_t out_name_cap, uint32_t* out_os_err,
                                                    int* out_restricted) {
  *out_handle = INVALID_HANDLE_VALUE;
  *out_full_path = NULL;
  *out_restricted = 0;

  const unsigned long pid = (unsigned long)GetCurrentProcessId();
  const uintptr_t seed = ((uintptr_t)seed_ptr) >> 4U;

  for (unsigned int attempt = 0U; attempt < 32U; ++attempt) {
    const int n = snprintf(out_name_buf, out_name_cap, ".Dc_%s_%lu_%zu_%u_AaBbCc.tmp", tag, pid,
                           (size_t)seed, attempt);
    if (n < 0 || (size_t)n >= out_name_cap) {
      return DC_STATUS_IO_ERROR;
    }

    wchar_t* candidate = NULL;
    const dc_status_t join_status = dc_win32_join_ascii_child(ext_dir, out_name_buf, &candidate);
    if (join_status != DC_STATUS_OK) {
      return join_status;
    }

    const HANDLE handle = CreateFileW(candidate, GENERIC_READ | GENERIC_WRITE,
                                      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                                      CREATE_NEW, FILE_ATTRIBUTE_TEMPORARY, NULL);
    if (handle != INVALID_HANDLE_VALUE) {
      *out_handle = handle;
      *out_full_path = candidate;
      return DC_STATUS_OK;
    }

    const DWORD err = GetLastError();
    free(candidate);
    if (err == ERROR_FILE_EXISTS || err == ERROR_ALREADY_EXISTS) {
      continue;
    }
    *out_os_err = (uint32_t)err;
    if (dc_win32_is_access_restriction(err)) {
      *out_restricted = 1;
      return DC_STATUS_OK;
    }
    return DC_STATUS_IO_ERROR;
  }

  return DC_STATUS_IO_ERROR;
}

static dc_status_t dc_win32_prepare_ext_dir(const char* dir_path_utf8, wchar_t** out_ext_dir,
                                            uint32_t* out_os_err, int* out_restricted) {
  *out_ext_dir = NULL;
  *out_restricted = 0;

  wchar_t* wide_dir = NULL;
  dc_status_t status = dc_win32_utf8_to_wide_alloc(dir_path_utf8, &wide_dir);
  if (status != DC_STATUS_OK) {
    return status;
  }

  wchar_t* ext_dir = NULL;
  status = dc_win32_to_extended_dir(wide_dir, &ext_dir);
  free(wide_dir);
  if (status != DC_STATUS_OK) {
    return status;
  }

  status = dc_win32_verify_target_dir(ext_dir, out_os_err, out_restricted);
  if (status != DC_STATUS_OK || *out_restricted != 0) {
    free(ext_dir);
    return status;
  }

  *out_ext_dir = ext_dir;
  return DC_STATUS_OK;
}

dc_status_t dc_probe_dir_case_sensitivity(const char* dir_path_utf8,
                                          dc_case_probe_result_t* out_result) {
  dc_status_t status = dc_validate_and_init_case_probe(dir_path_utf8, out_result);
  if (status != DC_STATUS_OK) {
    return status;
  }

  wchar_t* ext_dir = NULL;
  int restricted = 0;
  status = dc_win32_prepare_ext_dir(dir_path_utf8, &ext_dir, &out_result->underlying_os_error,
                                    &restricted);
  if (status != DC_STATUS_OK || restricted != 0) {
    return status;
  }

  char primary_name[128] = {0};
  HANDLE h_primary = INVALID_HANDLE_VALUE;
  wchar_t* primary_path = NULL;
  status = dc_win32_create_unique_temp_file(ext_dir, "CaSe", out_result, &h_primary, &primary_path,
                                            primary_name, sizeof(primary_name),
                                            &out_result->underlying_os_error, &restricted);
  if (status != DC_STATUS_OK || restricted != 0) {
    free(ext_dir);
    return status;
  }

  char flipped_name[128] = {0};
  dc_flip_ascii_case(primary_name, flipped_name, sizeof(flipped_name));

  wchar_t* flipped_path = NULL;
  status = dc_win32_join_ascii_child(ext_dir, flipped_name, &flipped_path);
  free(ext_dir);

  if (status == DC_STATUS_OK) {
    const HANDLE h_flipped = CreateFileW(flipped_path, GENERIC_READ,
                                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                         NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    free(flipped_path);

    if (h_flipped == INVALID_HANDLE_VALUE) {
      const DWORD err = GetLastError();
      if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) {
        out_result->sensitivity = DC_CASE_SENSITIVE;
      } else {
        out_result->sensitivity = DC_CASE_UNKNOWN;
        out_result->underlying_os_error = (uint32_t)err;
      }
    } else {
      out_result->sensitivity = dc_win32_handles_same_file(h_primary, h_flipped)
                                    ? DC_CASE_INSENSITIVE
                                    : DC_CASE_SENSITIVE;
      CloseHandle(h_flipped);
    }
  }

  CloseHandle(h_primary);
  DeleteFileW(primary_path);
  free(primary_path);
  return status;
}

static uint32_t dc_win32_classify_symlink_error(DWORD err) {
  if (err == ERROR_PRIVILEGE_NOT_HELD || err == ERROR_ACCESS_DENIED || err == ERROR_NOT_SUPPORTED ||
      err == ERROR_INVALID_FUNCTION) {
    return DC_SYMLINK_UNSUPPORTED;
  }
  return DC_SYMLINK_UNKNOWN;
}

dc_status_t dc_probe_symlink_capability(const char* dir_path_utf8,
                                        dc_symlink_probe_result_t* out_result) {
  dc_status_t status = dc_validate_and_init_symlink_probe(dir_path_utf8, out_result);
  if (status != DC_STATUS_OK) {
    return status;
  }

  wchar_t* ext_dir = NULL;
  int restricted = 0;
  status = dc_win32_prepare_ext_dir(dir_path_utf8, &ext_dir, &out_result->underlying_os_error,
                                    &restricted);
  if (status != DC_STATUS_OK || restricted != 0) {
    return status;
  }

  char target_name[128] = {0};
  HANDLE h_target = INVALID_HANDLE_VALUE;
  wchar_t* target_path = NULL;
  status = dc_win32_create_unique_temp_file(ext_dir, "SyMtRg", out_result, &h_target, &target_path,
                                            target_name, sizeof(target_name),
                                            &out_result->underlying_os_error, &restricted);
  if (status != DC_STATUS_OK || restricted != 0) {
    free(ext_dir);
    return status;
  }
  CloseHandle(h_target);

  char link_name[128] = {0};
  const int n = snprintf(link_name, sizeof(link_name), "%s.lnk", target_name);
  wchar_t* link_path = NULL;
  wchar_t* target_name_w = NULL;
  if (n > 0 && (size_t)n < sizeof(link_name) &&
      dc_win32_join_ascii_child(ext_dir, link_name, &link_path) == DC_STATUS_OK &&
      dc_win32_utf8_to_wide_alloc(target_name, &target_name_w) == DC_STATUS_OK) {
    BOOLEAN created =
        CreateSymbolicLinkW(link_path, target_name_w, SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE);
    if (created == 0 && GetLastError() == ERROR_INVALID_PARAMETER) {
      created = CreateSymbolicLinkW(link_path, target_name_w, 0U);
    }

    if (created != 0) {
      const DWORD link_attrs = GetFileAttributesW(link_path);
      if (link_attrs != INVALID_FILE_ATTRIBUTES &&
          (link_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0U) {
        out_result->capability = DC_SYMLINK_SUPPORTED;
      } else {
        out_result->capability = DC_SYMLINK_UNKNOWN;
      }
      DeleteFileW(link_path);
    } else {
      const DWORD err = GetLastError();
      out_result->underlying_os_error = (uint32_t)err;
      out_result->capability = dc_win32_classify_symlink_error(err);
    }
  } else {
    status = DC_STATUS_IO_ERROR;
  }

  free(target_name_w);
  free(link_path);
  free(ext_dir);
  DeleteFileW(target_path);
  free(target_path);
  return status;
}
