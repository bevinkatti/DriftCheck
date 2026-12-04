#define _POSIX_C_SOURCE 200809L

#include "dc_native_internal.h"

#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/utsname.h>
#include <unistd.h>

static uint32_t dc_map_linux_arch(const char* machine) {
  if (machine == NULL) {
    return DC_ARCH_UNKNOWN;
  }
  if (strcmp(machine, "x86_64") == 0 || strcmp(machine, "amd64") == 0) {
    return DC_ARCH_X86_64;
  }
  if (strcmp(machine, "aarch64") == 0 || strcmp(machine, "arm64") == 0) {
    return DC_ARCH_ARM64;
  }
  if (strcmp(machine, "i386") == 0 || strcmp(machine, "i686") == 0) {
    return DC_ARCH_X86;
  }
  if (strncmp(machine, "arm", 3) == 0) {
    return DC_ARCH_ARM;
  }
  return DC_ARCH_UNKNOWN;
}

static int dc_extract_pretty_name_value(const char* line, char* out, size_t out_cap) {
  static const char kPrefix[] = "PRETTY_NAME=";
  const size_t prefix_len = sizeof(kPrefix) - 1U;
  if (strncmp(line, kPrefix, prefix_len) != 0) {
    return 0;
  }

  const char* value = line + prefix_len;
  size_t len = strlen(value);
  while (len > 0U && (value[len - 1U] == '\n' || value[len - 1U] == '\r')) {
    --len;
  }
  if (len >= 2U) {
    const char first = value[0];
    const char last = value[len - 1U];
    if ((first == '"' && last == '"') || (first == '\'' && last == '\'')) {
      ++value;
      len -= 2U;
    }
  }
  if (len == 0U || len >= out_cap) {
    return 0;
  }

  memcpy(out, value, len);
  out[len] = '\0';
  return 1;
}

static int dc_read_os_release_pretty_name(char* out, size_t out_cap) {
  FILE* fp = fopen("/etc/os-release", "r");
  if (fp == NULL) {
    return 0;
  }

  char line[512];
  int found = 0;
  while (fgets(line, (int)sizeof(line), fp) != NULL) {
    if (dc_extract_pretty_name_value(line, out, out_cap)) {
      found = 1;
      break;
    }
  }

  fclose(fp);
  return found;
}

dc_status_t dc_probe_host_info(dc_host_info_t* out_info) {
  const dc_status_t init_status = dc_validate_and_init_host_info(out_info);
  if (init_status != DC_STATUS_OK) {
    return init_status;
  }

  struct utsname uts;
  memset(&uts, 0, sizeof(uts));
  if (uname(&uts) != 0) {
    return DC_STATUS_IO_ERROR;
  }

  long cpus = sysconf(_SC_NPROCESSORS_ONLN);
  uint32_t cpu_count = 0U;
  if (cpus > 0L) {
    cpu_count = (cpus > (long)UINT32_MAX) ? UINT32_MAX : (uint32_t)cpus;
  }

  out_info->os_family = DC_OS_LINUX;
  out_info->cpu_arch = dc_map_linux_arch(uts.machine);
  out_info->endianness = dc_detect_host_endianness();
  out_info->pointer_width_bits = (uint32_t)(sizeof(void*) * 8U);
  out_info->logical_cpu_count = cpu_count;
  out_info->path_separator = (uint32_t)'/';
  return DC_STATUS_OK;
}

dc_status_t dc_probe_host_os_version(char* buf, size_t capacity, size_t* out_required) {
  const dc_status_t arg_status = dc_validate_string_buffer_args(buf, capacity, out_required);
  if (arg_status != DC_STATUS_OK) {
    if (buf != NULL && capacity > 0U) {
      buf[0] = '\0';
    }
    return arg_status;
  }

  char version[256];
  if (!dc_read_os_release_pretty_name(version, sizeof(version))) {
    struct utsname uts;
    memset(&uts, 0, sizeof(uts));
    if (uname(&uts) != 0) {
      if (buf != NULL && capacity > 0U) {
        buf[0] = '\0';
      }
      return DC_STATUS_IO_ERROR;
    }
    const int written = snprintf(version, sizeof(version), "%s", uts.release);
    if (written < 0 || (size_t)written >= sizeof(version)) {
      if (buf != NULL && capacity > 0U) {
        buf[0] = '\0';
      }
      return DC_STATUS_IO_ERROR;
    }
  }

  return dc_copy_utf8_to_buffer(version, buf, capacity, out_required);
}
