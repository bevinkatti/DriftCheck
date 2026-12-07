cmake_minimum_required(VERSION 3.25)

project(
  DriftCheck
  VERSION 0.1.0
  DESCRIPTION "Cross-platform local-first portability diagnostics engine"
  LANGUAGES C CXX)

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_CONFIGURATION_TYPES AND NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE
      Debug
      CACHE STRING "Build configuration type" FORCE)
endif()

option(DRIFTCHECK_BUILD_TESTS "Build DriftCheck unit and CLI smoke tests" ON)
option(DRIFTCHECK_ENABLE_SANITIZERS "Enable ASan and UBSan on supported compilers" OFF)
option(DRIFTCHECK_WARNINGS_AS_ERRORS "Treat compiler warnings as errors on DriftCheck targets" ON)

include(CTest)
include(FetchContent)

# ---------------------------------------------------------------------------
# Third-party dependencies (immutably pinned via verified release SHA-256)
# ---------------------------------------------------------------------------

# CLI11 v2.7.2 (commit cbd58a3696887b34c70949aef21a71735a0c2ad5)
set(CLI11_BUILD_TESTS
    OFF
    CACHE BOOL "" FORCE)
set(CLI11_BUILD_EXAMPLES
    OFF
    CACHE BOOL "" FORCE)
set(CLI11_BUILD_DOCS
    OFF
    CACHE BOOL "" FORCE)
set(CLI11_INSTALL
    OFF
    CACHE BOOL "" FORCE)

FetchContent_Declare(
  CLI11
  URL https://github.com/CLIUtils/CLI11/releases/download/v2.7.2/CLI11-2.7.2-Source.tar.gz
  URL_HASH SHA256=0cb0ef44c4c7129ea972505ee81e6d09c71b2e7fe59ca3a13c47d8a994d682b2
  DOWNLOAD_EXTRACT_TIMESTAMP TRUE
  SYSTEM)

# nlohmann/json v3.12.0 (commit 55f93686c01528224f448c19128836e7df245f72)
set(JSON_BuildTests
    OFF
    CACHE BOOL "" FORCE)
set(JSON_Install
    OFF
    CACHE BOOL "" FORCE)

FetchContent_Declare(
  nlohmann_json
  URL https://github.com/nlohmann/json/releases/download/v3.12.0/json.tar.xz
  URL_HASH SHA256=42f6e95cad6ec532fd372391373363b62a14af6d771056dbfc86160e6dfff7aa
  DOWNLOAD_EXTRACT_TIMESTAMP TRUE
  SYSTEM)

FetchContent_MakeAvailable(CLI11 nlohmann_json)

if(DRIFTCHECK_BUILD_TESTS)
  # GoogleTest v1.18.0 (commit 063de7e9578f82b369302001269680b4b1553359)
  set(BUILD_GMOCK
      OFF
      CACHE BOOL "" FORCE)
  set(INSTALL_GTEST
      OFF
      CACHE BOOL "" FORCE)
  set(gtest_force_shared_crt
      ON
      CACHE BOOL "" FORCE)

  FetchContent_Declare(
    googletest
    URL https://github.com/google/googletest/releases/download/v1.18.0/googletest-1.18.0.tar.gz
    URL_HASH SHA256=6e3191c1455468b3fc35a417fb565c1c5071aee1b7e7f85e30cf48a98d37d8b5
    DOWNLOAD_EXTRACT_TIMESTAMP TRUE
    SYSTEM)

  FetchContent_MakeAvailable(googletest)
endif()

# ---------------------------------------------------------------------------
# Strict compiler flags & sanitizers for DriftCheck-owned targets only
# ---------------------------------------------------------------------------
add_library(driftcheck_build_options INTERFACE)

if(MSVC)
  target_compile_options(
    driftcheck_build_options
    INTERFACE /W4
              /utf-8
              $<$<BOOL:${DRIFTCHECK_WARNINGS_AS_ERRORS}>:/WX>
              $<$<COMPILE_LANGUAGE:CXX>:/permissive-
              /Zc:__cplusplus
              /EHsc>)
  target_compile_definitions(driftcheck_build_options INTERFACE WIN32_LEAN_AND_MEAN NOMINMAX
                                                                  UNICODE _UNICODE)
  if(DRIFTCHECK_ENABLE_SANITIZERS)
    message(FATAL_ERROR "DRIFTCHECK_ENABLE_SANITIZERS is only supported on GCC and Clang.")
  endif()
else()
  target_compile_options(
    driftcheck_build_options
    INTERFACE -Wall
              -Wextra
              -Wpedantic
              -Wshadow
              -Wconversion
              -Wsign-conversion
              $<$<BOOL:${DRIFTCHECK_WARNINGS_AS_ERRORS}>:-Werror>)
  if(DRIFTCHECK_ENABLE_SANITIZERS)
    target_compile_options(driftcheck_build_options INTERFACE -fsanitize=address,undefined
                                                            -fno-omit-frame-pointer)
    target_link_options(driftcheck_build_options INTERFACE -fsanitize=address,undefined)
  endif()
endif()

# ---------------------------------------------------------------------------
# Strict C17 Native Platform Library (driftcheck_native)
# ---------------------------------------------------------------------------
set(DRIFTCHECK_NATIVE_SOURCES native/c/src/common/dc_native_common.c)

if(WIN32)
  list(APPEND DRIFTCHECK_NATIVE_SOURCES native/c/src/win32/host_info_win32.c
       native/c/src/win32/fs_probe_win32.c)
elseif(APPLE)
  list(APPEND DRIFTCHECK_NATIVE_SOURCES native/c/src/macos/host_info_macos.c
       native/c/src/macos/fs_probe_macos.c)
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  list(APPEND DRIFTCHECK_NATIVE_SOURCES native/c/src/linux/host_info_linux.c
       native/c/src/linux/fs_probe_linux.c)
else()
  message(FATAL_ERROR "Unsupported target operating system: ${CMAKE_SYSTEM_NAME}")
endif()

add_library(driftcheck_native STATIC ${DRIFTCHECK_NATIVE_SOURCES})
if(APPLE)
  target_compile_definitions(driftcheck_native PRIVATE _DARWIN_C_SOURCE)
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  target_compile_definitions(driftcheck_native PRIVATE _POSIX_C_SOURCE=200809L)
endif()
target_include_directories(
  driftcheck_native
  PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/native/c/include"
  PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/native/c/src/common")
target_link_libraries(driftcheck_native PRIVATE driftcheck_build_options)
set_target_properties(
  driftcheck_native
  PROPERTIES C_STANDARD 17
             C_STANDARD_REQUIRED ON
             C_EXTENSIONS OFF)

# ---------------------------------------------------------------------------
# Strict C++20 Core Engine Library (driftcheck_core)
# ---------------------------------------------------------------------------
add_library(
  driftcheck_core STATIC
  src/core/redact.cpp
  src/core/utf8.cpp
  src/core/version.cpp
  src/diagnostics/diagnostic.cpp
  src/discovery/discovery.cpp
  src/platform/fs_probe.cpp
  src/platform/host_info.cpp
  src/reporting/report.cpp
  src/rules/rule_engine.cpp
  src/rules/fs_case_collision_rule.cpp
  src/rules/fs_invalid_name_rule.cpp
  src/rules/fs_host_paths_rule.cpp
  src/rules/fs_symlink_rule.cpp
  src/rules/proc_shell_assumptions_rule.cpp
  src/rules/rt_script_encoding_rule.cpp
  src/cli/app.cpp)

target_include_directories(driftcheck_core PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_compile_definitions(driftcheck_core PRIVATE DRIFTCHECK_VERSION="${PROJECT_VERSION}")
target_link_libraries(
  driftcheck_core
  PUBLIC driftcheck_native
  PRIVATE CLI11::CLI11 nlohmann_json::nlohmann_json driftcheck_build_options)
set_target_properties(
  driftcheck_core
  PROPERTIES CXX_STANDARD 20
             CXX_STANDARD_REQUIRED ON
             CXX_EXTENSIONS OFF)

# ---------------------------------------------------------------------------
# DriftCheck CLI Executable (driftcheck)
# ---------------------------------------------------------------------------
add_executable(driftcheck src/cli/main.cpp)

if(WIN32)
  target_sources(driftcheck PRIVATE src/cli/windows/driftcheck.manifest)
  target_link_libraries(driftcheck PRIVATE Shell32)
endif()

target_link_libraries(driftcheck PRIVATE driftcheck_core driftcheck_build_options)
set_target_properties(
  driftcheck
  PROPERTIES CXX_STANDARD 20
             CXX_STANDARD_REQUIRED ON
             CXX_EXTENSIONS OFF)

# ---------------------------------------------------------------------------
# Tests (GoogleTest + CLI smoke tests)
# ---------------------------------------------------------------------------
if(DRIFTCHECK_BUILD_TESTS)
  add_executable(
    driftcheck_tests
    tests/unit/result_test.cpp
    tests/unit/utf8_test.cpp
    tests/unit/long_path_test.cpp
    tests/unit/native_abi_test.cpp
    tests/unit/fs_probe_test.cpp
    tests/unit/diagnostic_test.cpp
    tests/unit/redact_test.cpp
    tests/unit/discovery_test.cpp
    tests/unit/rules_fs_test.cpp
    tests/unit/rules_proc_rt_test.cpp
    tests/unit/cli_test.cpp)

  target_compile_definitions(driftcheck_tests
                             PRIVATE DRIFTCHECK_FIXTURES_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures")
  if(WIN32)
    target_link_libraries(driftcheck_tests PRIVATE Advapi32)
  endif()

  target_link_libraries(
    driftcheck_tests
    PRIVATE driftcheck_core
            driftcheck_native
            nlohmann_json::nlohmann_json
            GTest::gtest_main
            driftcheck_build_options)
  set_target_properties(
    driftcheck_tests
    PROPERTIES CXX_STANDARD 20
               CXX_STANDARD_REQUIRED ON
               CXX_EXTENSIONS OFF)

  include(GoogleTest)
  gtest_discover_tests(driftcheck_tests)

  add_test(
    NAME cli_smoke_help
    COMMAND
      "${CMAKE_COMMAND}" "-DEXE=$<TARGET_FILE:driftcheck>" "-DEXPECTED_CODE=0"
      "-DARGS=--help" "-DEXPECTED_SUBSTRING=version" -P
      "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/check_cli_exit.cmake")

  add_test(
    NAME cli_smoke_version_text
    COMMAND
      "${CMAKE_COMMAND}" "-DEXE=$<TARGET_FILE:driftcheck>" "-DEXPECTED_CODE=0"
      "-DARGS=version" "-DEXPECTED_SUBSTRING=DriftCheck ${PROJECT_VERSION}" -P
      "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/check_cli_exit.cmake")

  add_test(
    NAME cli_smoke_version_json
    COMMAND
      "${CMAKE_COMMAND}" "-DEXE=$<TARGET_FILE:driftcheck>" "-DEXPECTED_CODE=0"
      "-DARGS=version;--format;json" "-DEXPECTED_SUBSTRING=\"version\": \"${PROJECT_VERSION}\"" -P
      "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/check_cli_exit.cmake")

  add_test(
    NAME cli_smoke_probe_json
    COMMAND
      "${CMAKE_COMMAND}" "-DEXE=$<TARGET_FILE:driftcheck>" "-DEXPECTED_CODE=0"
      "-DARGS=probe;--path;${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/cmake_cpp;--format;json"
      "-DEXPECTED_SUBSTRING=\"case_sensitivity\":" -P
      "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/check_cli_exit.cmake")

  add_test(
    NAME cli_smoke_scan_json
    COMMAND
      "${CMAKE_COMMAND}" "-DEXE=$<TARGET_FILE:driftcheck>" "-DEXPECTED_CODE=0"
      "-DARGS=scan;${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/cmake_cpp;--format;json"
      "-DEXPECTED_SUBSTRING=\"build_systems\":" -P
      "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/check_cli_exit.cmake")

  add_test(
    NAME cli_smoke_dogfood_repo_clean
    COMMAND
      "${CMAKE_COMMAND}" "-DEXE=$<TARGET_FILE:driftcheck>" "-DEXPECTED_CODE=0"
      "-DARGS=scan;${CMAKE_CURRENT_SOURCE_DIR};--exclude;tests/fixtures;--fail-on;warning;--format;json"
      "-DEXPECTED_SUBSTRING=\"diagnostics\": []" -P
      "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/check_cli_exit.cmake")

  add_test(
    NAME cli_smoke_invalid_arg
    COMMAND
      "${CMAKE_COMMAND}" "-DEXE=$<TARGET_FILE:driftcheck>" "-DEXPECTED_CODE=2"
      "-DARGS=--unknown-flag" -P
      "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/check_cli_exit.cmake")
endif()
