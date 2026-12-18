// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
//
// Passive BLE advertisement scanner.
//
// Scanning is passive (setActiveScan(false)): the device listens for
// advertisement packets and never sends scan requests or connects to anything.
// Results are kept in a small bounded table for the serial console. Modern phones
// randomise their BLE address, so this cannot track an individual over time --
// a limitation we surface rather than hide.
#ifndef SENTRY_BLE_SCANNER_HPP
#define SENTRY_BLE_SCANNER_HPP

#include <Arduino.h>

#include <array>
#include <cstdint>

namespace sentry {

struct BleDevice {
    char addr[18] = {0};
    char name[21] = {0};  // advertised name, sanitized + truncated
    std::int8_t rssi = 0;
    bool random_addr = false;
    std::uint32_t last_seen_ms = 0;
    bool used = false;
};

class BleScanner {
   public:
    static constexpr std::size_t kMaxDevices = 32;

    bool begin();
    /// Run one passive scan for `seconds`. Blocks for that duration, so call it
    /// from the main loop on a timer, never from an RX callback.
    void scan(std::uint32_t seconds);

    std::size_t count() const;
    const BleDevice& at(std::size_t i) const { return table_[i]; }
    const std::array<BleDevice, kMaxDevices>& table() const { return table_; }

    /// Called by the internal advertisement callback.
    void record(const char* addr, bool random_addr, const char* name, std::int8_t rssi);

   private:
    std::array<BleDevice, kMaxDevices> table_{};
    bool initialized_ = false;
};

}  // namespace sentry

#endif  // SENTRY_BLE_SCANNER_HPP
