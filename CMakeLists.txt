# SPDX-License-Identifier: MIT
# Host build of the hardware-independent core (sentry_core) and its unit tests.
#
# This CMake project deliberately builds ONLY the portable core and tests. The
# ESP32 firmware (src/, firmware/) is built with PlatformIO instead -- see
# platformio.ini. Keeping the core buildable with a plain host compiler is what
# makes the detection logic testable in CI without any hardware.
cmake_minimum_required(VERSION 3.16)
project(wifi_sentry_core LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Debug)
endif()

option(SENTRY_WARNINGS_AS_ERRORS "Treat warnings as errors" ON)
option(SENTRY_SANITIZERS "Build tests with ASan/UBSan" OFF)

add_library(sentry_core
  lib/sentry_core/src/mac.cpp
  lib/sentry_core/src/dot11.cpp
  lib/sentry_core/src/pcap.cpp
  lib/sentry_core/src/sanitize.cpp
  lib/sentry_core/src/alerts.cpp
  lib/sentry_core/src/detectors.cpp
  lib/sentry_core/src/wep.cpp
  lib/sentry_core/src/ap_table.cpp
  lib/sentry_core/src/console.cpp
  lib/sentry_core/src/boot.cpp
)
target_include_directories(sentry_core PUBLIC lib/sentry_core/include)

# Warning flags per compiler family, so the same CMakeLists builds with
# GCC/Clang (Linux, macOS, WSL, MinGW) and MSVC (Visual Studio on Windows).
if(MSVC)
  set(SENTRY_WARN /W4 /permissive- /utf-8)
  set(SENTRY_WERROR /WX)
else()
  set(SENTRY_WARN -Wall -Wextra -Wpedantic)
  set(SENTRY_WERROR -Werror)
endif()

target_compile_options(sentry_core PRIVATE ${SENTRY_WARN})
if(SENTRY_WARNINGS_AS_ERRORS)
  target_compile_options(sentry_core PRIVATE ${SENTRY_WERROR})
endif()

enable_testing()

add_executable(sentry_tests
  test/test_main.cpp
  test/sentry_core/test_mac.cpp
  test/sentry_core/test_dot11.cpp
  test/sentry_core/test_pcap.cpp
  test/sentry_core/test_sanitize.cpp
  test/sentry_core/test_alerts.cpp
  test/sentry_core/test_detectors.cpp
  test/sentry_core/test_wep.cpp
  test/sentry_core/test_console.cpp
  test/sentry_core/test_boot.cpp
)
target_link_libraries(sentry_tests PRIVATE sentry_core)
target_include_directories(sentry_tests PRIVATE test)
target_compile_options(sentry_tests PRIVATE ${SENTRY_WARN})

if(SENTRY_SANITIZERS)
  if(MSVC)
    # MSVC ships AddressSanitizer (no UBSan). Needs VS 2019 16.9+.
    target_compile_options(sentry_core PRIVATE /fsanitize=address /Zi)
    target_compile_options(sentry_tests PRIVATE /fsanitize=address /Zi)
  else()
    target_compile_options(sentry_core PRIVATE -fsanitize=address,undefined -g)
    target_compile_options(sentry_tests PRIVATE -fsanitize=address,undefined -g)
    target_link_options(sentry_tests PRIVATE -fsanitize=address,undefined)
  endif()
endif()

add_test(NAME sentry_tests COMMAND sentry_tests)
