// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
//
// Receive-only 802.11 monitor.
//
// This module enables promiscuous RX, hands captured management frames to the
// portable detector/pcap core, and NEVER transmits. There is no call to
// esp_wifi_80211_tx, no raw-frame send, no deauth/beacon injection anywhere in
// this project -- by design and by policy. The radio only ever listens.
//
// The promiscuous callback runs in the Wi-Fi task, so it does the minimum
// possible: copy the frame into a fixed-size FreeRTOS queue. All parsing and
// detection happens later in poll(), called from the main loop. This keeps
// heap allocation and heavy work out of the RX path.
#ifndef SENTRY_WIFI_SNIFFER_HPP
#define SENTRY_WIFI_SNIFFER_HPP

#include <cstdint>

#include "sentry/alerts.hpp"
#include "sentry/ap_table.hpp"
#include "sentry/detectors.hpp"
#include "sentry/mac.hpp"
#include "sentry/pcap.hpp"

namespace sentry {

struct SnifferStats {
    std::uint32_t frames_seen = 0;
    std::uint32_t frames_dropped = 0;  // queue was full
    std::uint32_t mgmt_parsed = 0;
    std::uint32_t pcap_packets = 0;
    std::uint8_t channel = 0;
};

class WifiSniffer {
   public:
    WifiSniffer(AlertEngine& alerts, DetectorEngine& detectors);

    /// Install the promiscuous RX callback and start listening on `channel`.
    bool begin(std::uint8_t channel);
    void set_channel(std::uint8_t channel);

    /// Drain the RX queue: parse frames, run detectors, write pcap if active.
    /// Call this from loop().
    void poll();

    // --- pcap control (operator-initiated, own-network only) ----------------
    /// Begin writing captured frames to `sink`, keeping only frames whose BSSID
    /// equals `own_bssid`. Passing a zero BSSID disables the filter (captures
    /// all) -- the web layer forbids that unless the operator confirms.
    void start_capture(PcapWriter* writer, const MacAddr& own_bssid, bool filter_to_own);
    void stop_capture();
    bool capturing() const { return writer_ != nullptr; }

    const SnifferStats& stats() const { return stats_; }

    /// Run one Wi-Fi scan of all channels and merge the results into `table`.
    /// Passive (default) only listens. Active sends Probe Requests -- the same
    /// frames any phone sends while looking for networks; nothing else. The
    /// promiscuous receiver is paused during the scan and restored afterwards.
    /// @returns the number of access points found, or -1 if the scan failed.
    int scan(bool active, ApTable& table);

    /// Optional tables for the serial console. Filled from received frames
    /// in poll(); pass nullptr to disable.
    void set_tables(ApTable* aps, ProbeLog* probes) {
        aps_ = aps;
        probes_ = probes;
    }

   private:
    AlertEngine& alerts_;
    DetectorEngine& detectors_;
    PcapWriter* writer_ = nullptr;
    MacAddr own_bssid_;
    bool filter_to_own_ = true;
    SnifferStats stats_;
    ApTable* aps_ = nullptr;
    ProbeLog* probes_ = nullptr;
};

}  // namespace sentry

#endif  // SENTRY_WIFI_SNIFFER_HPP
