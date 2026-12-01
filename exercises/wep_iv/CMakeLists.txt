# SPDX-License-Identifier: MIT
# Copyright (c) 2026 WiFi Sentry contributors
#
# Standalone build for the WEP IV observation exercise. It does not depend on
# the rest of the project, so participants can build just this folder.
#
#   cmake -S . -B build                 # builds YOUR wep_iv.cpp
#   cmake -S . -B build -DUSE_SOLUTION=ON  # builds the reference solution
#   cmake --build build
#   ctest --test-dir build -C Debug --output-on-failure
cmake_minimum_required(VERSION 3.16)
project(wep_iv_exercise CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(USE_SOLUTION "Build the reference solution instead of your wep_iv.cpp" OFF)

if(USE_SOLUTION)
    set(WEP_IV_IMPL solution/wep_iv.cpp)
    message(STATUS "Building the reference solution (solution/wep_iv.cpp)")
else()
    set(WEP_IV_IMPL wep_iv.cpp)
    message(STATUS "Building your implementation (wep_iv.cpp)")
endif()

# The unit tests you must pass, and an observe tool that runs your analyzer
# over a real capture file (sample/wep_sample.pcap, or your own).
add_executable(wep_iv_test wep_iv_test.cpp ${WEP_IV_IMPL})
add_executable(wep_iv_observe observe.cpp ${WEP_IV_IMPL})

foreach(tgt wep_iv_test wep_iv_observe)
    target_include_directories(${tgt} PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}
        ${CMAKE_CURRENT_SOURCE_DIR}/../../test)
    if(MSVC)
        target_compile_options(${tgt} PRIVATE /W4)
    else()
        target_compile_options(${tgt} PRIVATE -Wall -Wextra -Wpedantic)
        # Address/UB sanitizers catch the exact bugs the CERT/MISRA rules are
        # about (out-of-bounds reads, signed overflow). On by default here.
        option(EXERCISE_SANITIZERS "Build with ASan/UBSan" ON)
        if(EXERCISE_SANITIZERS)
            target_compile_options(${tgt} PRIVATE -fsanitize=address,undefined -g)
            target_link_options(${tgt} PRIVATE -fsanitize=address,undefined)
        endif()
    endif()
endforeach()

enable_testing()
add_test(NAME wep_iv_test COMMAND wep_iv_test)
