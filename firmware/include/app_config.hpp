// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
//
// Compile-time settings for the firmware.
//
// The device joins no network and hosts none. It is operated from a serial
// terminal over USB (type `help`). The radio listens in promiscuous mode; the
// only transmission is the standard active scan, when the operator types
// `scan active`.
#ifndef SENTRY_APP_CONFIG_HPP
#define SENTRY_APP_CONFIG_HPP

#include <cstdint>

namespace sentry {
namespace cfg {

// --- Receiver ---------------------------------------------------------------
// Channel the promiscuous receiver listens on at boot. The serial console
// (`ch`, `hop`) can change it.
constexpr std::uint8_t kDefaultChannel = 6;

// When true, the receiver channel-hops across this list on a timer.
constexpr bool kChannelHopping = true;
constexpr std::uint8_t kHopChannels[] = {1, 6, 11};
constexpr std::uint32_t kHopIntervalMs = 2000;

// Also receive EAPOL (4-way handshake) data frames, for the vulnerability-
// exposure indicators (PMKID / KRACK; see docs/CVE_LAB.md). The RX callback
// admits ONLY EAPOL-Key frames, never general data traffic, and no key
// material is ever extracted. Set false to stay management-only.
constexpr bool kCaptureEapol = true;

// --- BLE --------------------------------------------------------------------
constexpr bool kBleEnabled = true;
constexpr std::uint32_t kBleScanSeconds = 5;
constexpr std::uint32_t kBleScanIntervalMs = 30000;

// --- Indicators -------------------------------------------------------------
constexpr int kStatusLedPin = 2;  // onboard LED on most dev boards

// --- Serial console ---------------------------------------------------------
// Alerts are always printed to Serial as they fire. In addition, a one-line
// status summary is printed every kSerialStatusIntervalMs (the console's
// `watch off` silences it).
constexpr std::uint32_t kSerialStatusIntervalMs = 5000;

}  // namespace cfg
}  // namespace sentry

#endif  // SENTRY_APP_CONFIG_HPP
