#include "dc_native_internal.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int dc_linux_is_writable_restriction(int err) {
  return (err == EACCES || err == EPERM || err == EROFS) ? 1 : 0;
}

static dc_status_t dc_linux_verify_dir(const char* dir_path_utf8, uint32_t* out_os_err,
                                       int* out_restricted) {
  *out_restricted = 0;
  struct stat st;
  memset(&st, 0, sizeof(st));
  if (stat(dir_path_utf8, &st) != 0) {
    const int err = errno;
    *out_os_err = (err > 0) ? (uint32_t)err : 0U;
    if (err == EACCES || err == EPERM) {
      *out_restricted = 1;
      return DC_STATUS_OK;
    }
    return DC_STATUS_IO_ERROR;
  }
  if (!S_ISDIR(st.st_mode)) {
    *out_os_err = (uint32_t)ENOTDIR;
    return DC_STATUS_IO_ERROR;
  }
  return DC_STATUS_OK;
}

static dc_status_t dc_linux_join_path(const char* dir_path, const char* name, char** out_path) {
  *out_path = NULL;
  const size_t dir_len = strlen(dir_path);
  const size_t name_len = strlen(name);
  const int needs_sep = (dir_len > 0U && dir_path[dir_len - 1U] != '/') ? 1 : 0;
  const size_t total = dir_len + (size_t)needs_sep + name_len + 1U;

  char* joined = (char*)calloc(total, sizeof(char));
  if (joined == NULL) {
    return DC_STATUS_IO_ERROR;
  }
  const int written =
      snprintf(joined, total, "%s%s%s", dir_path, (needs_sep != 0) ? "/" : "", name);
  if (written < 0 || (size_t)written >= total) {
    free(joined);
    return DC_STATUS_IO_ERROR;
  }
  *out_path = joined;
  return DC_STATUS_OK;
}

static dc_status_t dc_linux_create_temp_file(const char* dir_path, const char* tag,
                                             const void* seed_ptr, int* out_fd,
                                             char** out_full_path, char* out_name_buf,
                                             size_t out_name_cap, uint32_t* out_os_err,
                                             int* out_restricted) {
  *out_fd = -1;
  *out_full_path = NULL;
  *out_restricted = 0;

  const unsigned long pid = (unsigned long)getpid();
  const uintptr_t seed = ((uintptr_t)seed_ptr) >> 4U;

  for (unsigned int attempt = 0U; attempt < 32U; ++attempt) {
    const int n = snprintf(out_name_buf, out_name_cap, ".Dc_%s_%lu_%zu_%u_AaBbCc.tmp", tag, pid,
                           (size_t)seed, attempt);
    if (n < 0 || (size_t)n >= out_name_cap) {
      return DC_STATUS_IO_ERROR;
    }

    char* candidate = NULL;
    if (dc_linux_join_path(dir_path, out_name_buf, &candidate) != DC_STATUS_OK) {
      return DC_STATUS_IO_ERROR;
    }

    const int fd = open(candidate, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW, S_IRUSR | S_IWUSR);
    if (fd >= 0) {
      *out_fd = fd;
      *out_full_path = candidate;
      return DC_STATUS_OK;
    }

    const int err = errno;
    free(candidate);
    if (err == EEXIST) {
      continue;
    }
    *out_os_err = (err > 0) ? (uint32_t)err : 0U;
    if (dc_linux_is_writable_restriction(err)) {
      *out_restricted = 1;
      return DC_STATUS_OK;
    }
    return DC_STATUS_IO_ERROR;
  }

  return DC_STATUS_IO_ERROR;
}

static void dc_linux_probe_flipped(const char* dir_path_utf8, const char* primary_name,
                                   const struct stat* st_primary,
                                   dc_case_probe_result_t* out_result, dc_status_t* out_status) {
  char flipped_name[128] = {0};
  dc_flip_ascii_case(primary_name, flipped_name, sizeof(flipped_name));

  char* flipped_path = NULL;
  *out_status = dc_linux_join_path(dir_path_utf8, flipped_name, &flipped_path);
  if (*out_status != DC_STATUS_OK) {
    return;
  }

  const int fd_flipped = open(flipped_path, O_RDONLY | O_NOFOLLOW);
  free(flipped_path);
  if (fd_flipped < 0) {
    const int err = errno;
    if (err == ENOENT) {
      out_result->sensitivity = DC_CASE_SENSITIVE;
    } else {
      out_result->sensitivity = DC_CASE_UNKNOWN;
      out_result->underlying_os_error = (err > 0) ? (uint32_t)err : 0U;
    }
    return;
  }

  struct stat st_flipped;
  memset(&st_flipped, 0, sizeof(st_flipped));
  if (fstat(fd_flipped, &st_flipped) == 0) {
    out_result->sensitivity =
        (st_primary->st_dev == st_flipped.st_dev && st_primary->st_ino == st_flipped.st_ino)
            ? DC_CASE_INSENSITIVE
            : DC_CASE_SENSITIVE;
  } else {
    const int err = errno;
    out_result->sensitivity = DC_CASE_UNKNOWN;
    out_result->underlying_os_error = (err > 0) ? (uint32_t)err : 0U;
  }
  close(fd_flipped);
}

dc_status_t dc_probe_dir_case_sensitivity(const char* dir_path_utf8,
                                          dc_case_probe_result_t* out_result) {
  dc_status_t status = dc_validate_and_init_case_probe(dir_path_utf8, out_result);
  if (status != DC_STATUS_OK) {
    return status;
  }

  int restricted = 0;
  status = dc_linux_verify_dir(dir_path_utf8, &out_result->underlying_os_error, &restricted);
  if (status != DC_STATUS_OK || restricted != 0) {
    return status;
  }

  char primary_name[128] = {0};
  int fd_primary = -1;
  char* primary_path = NULL;
  status = dc_linux_create_temp_file(dir_path_utf8, "CaSe", out_result, &fd_primary, &primary_path,
                                     primary_name, sizeof(primary_name),
                                     &out_result->underlying_os_error, &restricted);
  if (status != DC_STATUS_OK || restricted != 0) {
    return status;
  }

  struct stat st_primary;
  memset(&st_primary, 0, sizeof(st_primary));
  if (fstat(fd_primary, &st_primary) != 0) {
    const int err = errno;
    out_result->underlying_os_error = (err > 0) ? (uint32_t)err : 0U;
    close(fd_primary);
    unlink(primary_path);
    free(primary_path);
    return DC_STATUS_IO_ERROR;
  }

  dc_linux_probe_flipped(dir_path_utf8, primary_name, &st_primary, out_result, &status);
  close(fd_primary);
  unlink(primary_path);
  free(primary_path);
  return status;
}

static uint32_t dc_linux_classify_symlink_error(int err) {
  if (err == EPERM || err == EACCES || err == ENOTSUP || err == EOPNOTSUPP || err == EROFS) {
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

  int restricted = 0;
  status = dc_linux_verify_dir(dir_path_utf8, &out_result->underlying_os_error, &restricted);
  if (status != DC_STATUS_OK || restricted != 0) {
    return status;
  }

  char target_name[128] = {0};
  int fd_target = -1;
  char* target_path = NULL;
  status = dc_linux_create_temp_file(dir_path_utf8, "SyMtRg", out_result, &fd_target, &target_path,
                                     target_name, sizeof(target_name),
                                     &out_result->underlying_os_error, &restricted);
  if (status != DC_STATUS_OK || restricted != 0) {
    return status;
  }
  close(fd_target);

  char link_name[128] = {0};
  const int n = snprintf(link_name, sizeof(link_name), "%s.lnk", target_name);
  char* link_path = NULL;
  if (n > 0 && (size_t)n < sizeof(link_name) &&
      dc_linux_join_path(dir_path_utf8, link_name, &link_path) == DC_STATUS_OK) {
    if (symlink(target_name, link_path) == 0) {
      struct stat st_link;
      memset(&st_link, 0, sizeof(st_link));
      if (lstat(link_path, &st_link) == 0 && S_ISLNK(st_link.st_mode)) {
        out_result->capability = DC_SYMLINK_SUPPORTED;
      } else {
        out_result->capability = DC_SYMLINK_UNKNOWN;
      }
      unlink(link_path);
    } else {
      const int err = errno;
      out_result->underlying_os_error = (err > 0) ? (uint32_t)err : 0U;
      out_result->capability = dc_linux_classify_symlink_error(err);
    }
  } else {
    status = DC_STATUS_IO_ERROR;
  }

  free(link_path);
  unlink(target_path);
  free(target_path);
  return status;
}
