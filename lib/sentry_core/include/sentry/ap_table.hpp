// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
//
// Tables of what the receiver has heard, for the serial console:
//   ApTable  : access points seen in Beacon / Probe Response frames.
//   ProbeLog : network names that nearby devices asked for (Probe Request).
//
// Both are built only from received frames and have a fixed capacity, so a
// flood of fake beacons cannot exhaust memory (the least recently seen entry
// is replaced). ProbeLog deliberately stores only the requested SSID and a
// count -- never the requesting device's MAC address -- so the console cannot
// be used to follow a particular person's phone.
#ifndef SENTRY_AP_TABLE_HPP
#define SENTRY_AP_TABLE_HPP

#include <cstddef>
#include <cstdint>
#include <vector>

#include "sentry/dot11.hpp"
#include "sentry/mac.hpp"

namespace sentry {

struct ApEntry {
    MacAddr bssid;
    char ssid[33] = {0};  ///< Raw SSID bytes as received (sanitize before printing).
    bool hidden = false;
    std::uint8_t channel = 0;  ///< From the DS Parameter Set, else the RX channel.
    std::int8_t rssi = 0;      ///< Most recent signal strength (dBm).
    Security security = Security::Unknown;
    bool wps = false;
    std::uint32_t frames = 0;  ///< Beacons / probe responses received.
    std::uint32_t last_ms = 0;
};

class ApTable {
   public:
    explicit ApTable(std::size_t capacity = 64);

    /// Record a Beacon or Probe Response. Other frames are ignored.
    void observe(const ParsedFrame& f, std::int8_t rssi, std::uint8_t rx_channel,
                 std::uint32_t now_ms);

    /// Record one result of a Wi-Fi scan (passive or active). The firmware
    /// converts the driver's record; `ssid` may be empty for a hidden network.
    void observe_scan(const MacAddr& bssid, const char* ssid, std::uint8_t channel,
                      std::int8_t rssi, Security security, std::uint32_t now_ms);

    std::size_t size() const { return entries_.size(); }
    std::size_t capacity() const { return capacity_; }

    /// Copy of the table, strongest signal first.
    std::vector<ApEntry> sorted_by_rssi() const;

    void clear() { entries_.clear(); }

   private:
    ApEntry* find_or_add(const MacAddr& bssid);

    std::size_t capacity_;
    std::vector<ApEntry> entries_;
};

struct ProbeEntry {
    char ssid[33] = {0};  ///< Raw SSID bytes as received (sanitize before printing).
    std::uint32_t count = 0;
    std::uint32_t last_ms = 0;
};

class ProbeLog {
   public:
    explicit ProbeLog(std::size_t capacity = 32);

    /// Record a Probe Request that names an SSID. Wildcard (empty) probes and
    /// other frames are ignored.
    void observe(const ParsedFrame& f, std::uint32_t now_ms);

    std::size_t size() const { return entries_.size(); }

    /// Copy of the log, most requested first.
    std::vector<ProbeEntry> sorted_by_count() const;

    void clear() { entries_.clear(); }

   private:
    std::size_t capacity_;
    std::vector<ProbeEntry> entries_;
};

}  // namespace sentry

#endif  // SENTRY_AP_TABLE_HPP
