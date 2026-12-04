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

typedef struct dc_rtl_os_version_info_w_t {
  ULONG dwOSVersionInfoSize;
  ULONG dwMajorVersion;
  ULONG dwMinorVersion;
  ULONG dwBuildNumber;
  ULONG dwPlatformId;
  WCHAR szCSDVersion[128];
} dc_rtl_os_version_info_w_t;

typedef LONG(WINAPI* dc_rtl_get_version_fn)(dc_rtl_os_version_info_w_t*);

static uint32_t dc_map_win32_arch(WORD processor_arch) {
  switch (processor_arch) {
  case PROCESSOR_ARCHITECTURE_AMD64:
    return DC_ARCH_X86_64;
  case PROCESSOR_ARCHITECTURE_ARM64:
    return DC_ARCH_ARM64;
  case PROCESSOR_ARCHITECTURE_INTEL:
    return DC_ARCH_X86;
  case PROCESSOR_ARCHITECTURE_ARM:
    return DC_ARCH_ARM;
  default:
    return DC_ARCH_UNKNOWN;
  }
}

dc_status_t dc_probe_host_info(dc_host_info_t* out_info) {
  const dc_status_t init_status = dc_validate_and_init_host_info(out_info);
  if (init_status != DC_STATUS_OK) {
    return init_status;
  }

  SYSTEM_INFO sys_info;
  ZeroMemory(&sys_info, sizeof(sys_info));
  GetNativeSystemInfo(&sys_info);

  DWORD active_cpus = GetActiveProcessorCount(ALL_PROCESSOR_GROUPS);
  if (active_cpus == 0U) {
    active_cpus = sys_info.dwNumberOfProcessors;
  }

  out_info->os_family = DC_OS_WINDOWS;
  out_info->cpu_arch = dc_map_win32_arch(sys_info.wProcessorArchitecture);
  out_info->endianness = dc_detect_host_endianness();
  out_info->pointer_width_bits = (uint32_t)(sizeof(void*) * 8U);
  out_info->logical_cpu_count = (uint32_t)active_cpus;
  out_info->path_separator = (uint32_t)'\\';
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

  HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
  if (ntdll == NULL) {
    if (buf != NULL && capacity > 0U) {
      buf[0] = '\0';
    }
    return DC_STATUS_UNSUPPORTED;
  }

  union {
    FARPROC raw;
    dc_rtl_get_version_fn fn;
  } rtl_get_version;
  rtl_get_version.raw = GetProcAddress(ntdll, "RtlGetVersion");
  if (rtl_get_version.fn == NULL) {
    if (buf != NULL && capacity > 0U) {
      buf[0] = '\0';
    }
    return DC_STATUS_UNSUPPORTED;
  }

  dc_rtl_os_version_info_w_t rovi;
  ZeroMemory(&rovi, sizeof(rovi));
  rovi.dwOSVersionInfoSize = (ULONG)sizeof(rovi);

  if (rtl_get_version.fn(&rovi) != 0) {
    if (buf != NULL && capacity > 0U) {
      buf[0] = '\0';
    }
    return DC_STATUS_IO_ERROR;
  }

  char version[64];
  const int written =
      snprintf(version, sizeof(version), "%lu.%lu.%lu", (unsigned long)rovi.dwMajorVersion,
               (unsigned long)rovi.dwMinorVersion, (unsigned long)rovi.dwBuildNumber);
  if (written < 0 || (size_t)written >= sizeof(version)) {
    if (buf != NULL && capacity > 0U) {
      buf[0] = '\0';
    }
    return DC_STATUS_IO_ERROR;
  }

  return dc_copy_utf8_to_buffer(version, buf, capacity, out_required);
}
