#include "dc_native.h"
#include "driftcheck/platform/host_info.hpp"

#include <cstring>
#include <gtest/gtest.h>
#include <string>
#include <vector>

namespace {

TEST(NativeAbiTest, ReportsExpectedAbiVersionAndStatusStrings) {
  EXPECT_EQ(dc_native_abi_version(), DC_NATIVE_ABI_VERSION);

  const dc_status_t statuses[] = {
      DC_STATUS_OK,
      DC_STATUS_INVALID_ARG,
      DC_STATUS_INVALID_STRUCT_SIZE,
      DC_STATUS_BUFFER_TOO_SMALL,
      DC_STATUS_PERMISSION_DENIED,
      DC_STATUS_UNSUPPORTED,
      DC_STATUS_IO_ERROR,
      DC_STATUS_INVALID_UTF8,
      DC_STATUS_ABI_MISMATCH,
  };
  for (dc_status_t s : statuses) {
    const char* msg = dc_status_string(s);
    ASSERT_NE(msg, nullptr);
    EXPECT_GT(std::strlen(msg), 0U);
  }
}

TEST(NativeAbiTest, RejectsNullPointerAndStructSizeMismatch) {
  EXPECT_EQ(dc_probe_host_info(nullptr), DC_STATUS_INVALID_ARG);

  dc_host_info_t info{};
  info.struct_size = 0U;
  EXPECT_EQ(dc_probe_host_info(&info), DC_STATUS_INVALID_STRUCT_SIZE);

  info.struct_size = static_cast<uint32_t>(sizeof(dc_host_info_t) - 1U);
  EXPECT_EQ(dc_probe_host_info(&info), DC_STATUS_INVALID_STRUCT_SIZE);

  info.struct_size = static_cast<uint32_t>(sizeof(dc_host_info_t) + 8U);
  EXPECT_EQ(dc_probe_host_info(&info), DC_STATUS_INVALID_STRUCT_SIZE);
}

TEST(NativeAbiTest, ProbesRealHostInfoOnCurrentPlatform) {
  dc_host_info_t info{};
  info.struct_size = static_cast<uint32_t>(sizeof(dc_host_info_t));

  ASSERT_EQ(dc_probe_host_info(&info), DC_STATUS_OK);
  EXPECT_EQ(info.struct_size, sizeof(dc_host_info_t));
  EXPECT_EQ(info.abi_version, DC_NATIVE_ABI_VERSION);
  EXPECT_EQ(info.pointer_width_bits, static_cast<uint32_t>(sizeof(void*) * 8U));
  EXPECT_GE(info.logical_cpu_count, 1U);
  EXPECT_TRUE(info.endianness == DC_ENDIAN_LITTLE || info.endianness == DC_ENDIAN_BIG);
  EXPECT_NE(info.cpu_arch, DC_ARCH_UNKNOWN);

#if defined(_WIN32)
  EXPECT_EQ(info.os_family, DC_OS_WINDOWS);
  EXPECT_EQ(info.path_separator, static_cast<uint32_t>('\\'));
#elif defined(__APPLE__)
  EXPECT_EQ(info.os_family, DC_OS_MACOS);
  EXPECT_EQ(info.path_separator, static_cast<uint32_t>('/'));
#elif defined(__linux__)
  EXPECT_EQ(info.os_family, DC_OS_LINUX);
  EXPECT_EQ(info.path_separator, static_cast<uint32_t>('/'));
#endif
}

TEST(NativeAbiTest, EnforcesBufferCapacityAndRequiredSizeContract) {
  EXPECT_EQ(dc_probe_host_os_version(nullptr, 0U, nullptr), DC_STATUS_INVALID_ARG);

  std::size_t required = 0U;
  EXPECT_EQ(dc_probe_host_os_version(nullptr, 8U, &required), DC_STATUS_INVALID_ARG);

  // Size query with NULL buffer and 0 capacity must report required size.
  ASSERT_EQ(dc_probe_host_os_version(nullptr, 0U, &required), DC_STATUS_BUFFER_TOO_SMALL);
  ASSERT_GT(required, 1U);

  // Undersized non-NULL buffer must NUL-terminate and return DC_STATUS_BUFFER_TOO_SMALL.
  std::vector<char> small_buf(required - 1U, 'X');
  std::size_t reported = 0U;
  ASSERT_EQ(dc_probe_host_os_version(small_buf.data(), small_buf.size(), &reported),
            DC_STATUS_BUFFER_TOO_SMALL);
  EXPECT_EQ(reported, required);
  if (!small_buf.empty()) {
    EXPECT_EQ(small_buf[0], '\0');
  }

  // Exact-capacity buffer must succeed with NUL-terminated string.
  std::vector<char> exact_buf(required, '\0');
  std::size_t exact_reported = 0U;
  ASSERT_EQ(dc_probe_host_os_version(exact_buf.data(), exact_buf.size(), &exact_reported),
            DC_STATUS_OK);
  EXPECT_EQ(exact_reported, required);
  EXPECT_EQ(std::strlen(exact_buf.data()) + 1U, required);
}

TEST(NativeAbiTest, CppWrapperReturnsConsistentHostInfo) {
  const auto res = dc::platform::probe_host_info();
  ASSERT_TRUE(res.has_value()) << res.error().format();
  EXPECT_EQ(res.value().native_abi_version, DC_NATIVE_ABI_VERSION);
  EXPECT_FALSE(res.value().os_version.empty());
  EXPECT_GE(res.value().logical_cpu_count, 1U);
  EXPECT_NE(res.value().os_family, dc::platform::OsFamily::Unknown);
  EXPECT_NE(res.value().cpu_arch, dc::platform::CpuArch::Unknown);
}

} // namespace
