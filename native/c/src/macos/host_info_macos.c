#define _DARWIN_C_SOURCE

#include "dc_native_internal.h"

#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/sysctl.h>
#include <sys/utsname.h>
#include <unistd.h>

static uint32_t dc_map_macos_arch(const char* machine) {
  if (machine == NULL) {
    return DC_ARCH_UNKNOWN;
  }
  if (strcmp(machine, "arm64") == 0 || strcmp(machine, "aarch64") == 0) {
    return DC_ARCH_ARM64;
  }
  if (strcmp(machine, "x86_64") == 0) {
    return DC_ARCH_X86_64;
  }
  if (strcmp(machine, "i386") == 0) {
    return DC_ARCH_X86;
  }
  return DC_ARCH_UNKNOWN;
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

  uint32_t logical_cpus = 0U;
  int sysctl_cpus = 0;
  size_t len = sizeof(sysctl_cpus);
  if (sysctlbyname("hw.logicalcpu", &sysctl_cpus, &len, NULL, 0U) == 0 && sysctl_cpus > 0) {
    logical_cpus = (uint32_t)sysctl_cpus;
  } else {
    const long posix_cpus = sysconf(_SC_NPROCESSORS_ONLN);
    if (posix_cpus > 0L) {
      logical_cpus = (posix_cpus > (long)UINT32_MAX) ? UINT32_MAX : (uint32_t)posix_cpus;
    }
  }

  out_info->os_family = DC_OS_MACOS;
  out_info->cpu_arch = dc_map_macos_arch(uts.machine);
  out_info->endianness = dc_detect_host_endianness();
  out_info->pointer_width_bits = (uint32_t)(sizeof(void*) * 8U);
  out_info->logical_cpu_count = logical_cpus;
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

  char version[128];
  memset(version, 0, sizeof(version));
  size_t ver_len = sizeof(version) - 1U;
  if (sysctlbyname("kern.osproductversion", version, &ver_len, NULL, 0U) != 0 ||
      version[0] == '\0') {
    ver_len = sizeof(version) - 1U;
    if (sysctlbyname("kern.osrelease", version, &ver_len, NULL, 0U) != 0 || version[0] == '\0') {
      if (buf != NULL && capacity > 0U) {
        buf[0] = '\0';
      }
      return DC_STATUS_IO_ERROR;
    }
  }
  version[sizeof(version) - 1U] = '\0';

  return dc_copy_utf8_to_buffer(version, buf, capacity, out_required);
}
