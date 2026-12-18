// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
//
// Start-up screen: an ASCII-art banner and Linux-style boot lines such as
//
//   [    0.214] [  OK  ] Mounted promiscuous receiver
//   [    0.230] [FAILED] Started BLE scanner
//
// so the operator can see at a glance whether every part came up. Plain ASCII
// only (no ANSI colour codes): the Arduino IDE serial monitor shows escape
// sequences as garbage.
#ifndef SENTRY_BOOT_HPP
#define SENTRY_BOOT_HPP

#include <cstdint>
#include <string>

namespace sentry {

enum class BootStatus : std::uint8_t { Ok, Failed, Info, Skipped };

/// The banner, several lines each ending in '\n'.
const char* boot_banner();

/// One boot line, without a trailing newline.
std::string boot_line(std::uint32_t uptime_ms, BootStatus status,
                      const std::string& what);

/// Summary line printed after the last step, e.g. "Boot finished: 6/6 OK".
std::string boot_summary(unsigned ok, unsigned total);

}  // namespace sentry

#endif  // SENTRY_BOOT_HPP
