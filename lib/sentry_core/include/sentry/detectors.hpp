// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
//
// Passive threat detectors.
//
// Each detector consumes already-parsed management frames and raises alerts.
// All state is bounded (capacity-capped maps with oldest-entry eviction) so
// the engine runs in constant memory on a microcontroller. Nothing here
// transmits — detection is entirely receive-side.
#ifndef SENTRY_DETECTORS_HPP
#define SENTRY_DETECTORS_HPP

#include <cstdint>
#include <string>
#include <unordered_map>

#include "sentry/alerts.hpp"
#include "sentry/dot11.hpp"
#include "sentry/mac.hpp"
#include "sentry/wep.hpp"

namespace sentry {

/// Tunable thresholds. Defaults are chosen to be quiet on a normal home
/// network yet catch the textbook attacks an airspace monitor should flag.
struct DetectorConfig {
    // Deauthentication / disassociation flood.
    std::uint32_t deauth_window_ms = 5000;
    std::uint32_t deauth_threshold = 8;  ///< frames per BSSID per window

    // Probe-request flood from a single station.
    std::uint32_t probe_window_ms = 5000;
    std::uint32_t probe_threshold = 30;

    // Memory caps (entries). Oldest entry is evicted when exceeded.
    std::size_t max_tracked_aps = 128;
    std::size_t max_tracked_ssids = 128;
    std::size_t max_tracked_stations = 128;

    bool alert_open_networks = true;
    bool alert_weak_crypto = true;
    bool alert_hidden_ssid = true;
    bool alert_new_ap = false;  ///< noisy; off by default

    // Receive-only vulnerability-exposure indicators (docs/CVE_LAB.md). Each
    // flags the condition a known attack needs; none performs an attack.
    bool alert_wps = true;                 ///< WPS enabled (Reaver exposure).
    bool alert_downgrade = true;           ///< WPA2/WPA3 transition (Dragonblood class).
    bool alert_handshake = true;           ///< 4-way handshake / PMKID capturable.
    std::uint32_t krack_window_ms = 2000;  ///< window for repeated msg3.
    std::uint32_t krack_msg3_threshold = 3;  ///< msg3 repeats -> KRACK indicator.

    bool alert_wep_iv_reuse = true;     ///< WEP IV reuse observed.
    std::size_t wep_iv_capacity = 256;  ///< IVs retained per AP for reuse check.
};

/// Aggregate detector. Feed it every parsed management frame.
class DetectorEngine {
   public:
    DetectorEngine(AlertEngine& alerts, const DetectorConfig& cfg = {});

    /// Process one parsed frame captured at `now_ms` (monotonic ms).
    /// Invalid or non-management frames are ignored.
    void observe(const ParsedFrame& f, std::uint32_t now_ms);

    void reset();

    // Introspection for tests / status pages.
    std::size_t tracked_aps() const { return aps_.size(); }
    std::size_t tracked_ssids() const { return ssids_.size(); }
    std::size_t tracked_stations() const { return stations_.size(); }

   private:
    struct ApInfo {
        Security security = Security::Unknown;
        std::uint32_t last_ms = 0;
        std::uint32_t deauth_window_start = 0;
        std::uint32_t deauth_count = 0;
        bool reported_open = false;
        bool reported_weak = false;
        bool reported_hidden = false;
        bool reported_wps = false;
        bool reported_downgrade = false;
        bool reported_handshake = false;
        bool reported_wep_iv = false;
        // KRACK indicator: repeated handshake message 3 within a window.
        std::uint32_t msg3_window_start = 0;
        std::uint32_t msg3_count = 0;
    };
    struct SsidInfo {
        MacAddr first_bssid;
        bool multiple = false;
        std::uint32_t last_ms = 0;
        bool reported_collision = false;
    };
    struct StationInfo {
        std::uint32_t window_start = 0;
        std::uint32_t probe_count = 0;
        std::uint32_t last_ms = 0;
    };

    void handle_beaconish(const ParsedFrame& f, std::uint32_t now_ms);
    void handle_deauth(const ParsedFrame& f, std::uint32_t now_ms);
    void handle_probe(const ParsedFrame& f, std::uint32_t now_ms);
    void handle_eapol(const ParsedFrame& f, std::uint32_t now_ms);
    void handle_wep(const ParsedFrame& f, std::uint32_t now_ms);

    template <typename Map>
    void evict_if_needed(Map& m, std::size_t cap);

    AlertEngine& alerts_;
    DetectorConfig cfg_;
    std::unordered_map<MacAddr, ApInfo> aps_;
    std::unordered_map<std::string, SsidInfo> ssids_;
    std::unordered_map<MacAddr, StationInfo> stations_;
    std::unordered_map<MacAddr, WepIvTracker> wep_;
};

}  // namespace sentry

#endif  // SENTRY_DETECTORS_HPP
