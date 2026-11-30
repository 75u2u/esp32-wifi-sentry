// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
//
// Alert aggregation: a small, fixed-memory engine that collects findings from
// the detectors, de-duplicates bursts, keeps a bounded history, and notifies a
// sink (LED, serial, web UI). No dynamic allocation on the hot path — suitable
// for a microcontroller.
#ifndef SENTRY_ALERTS_HPP
#define SENTRY_ALERTS_HPP

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace sentry {

enum class Severity : std::uint8_t {
    Info = 1,
    Warning = 2,
    Critical = 3,
};

const char* to_string(Severity s);

/// What kind of finding produced an alert. Kept stable for the web API.
enum class AlertKind : std::uint8_t {
    OpenNetwork = 0,
    WeakCrypto,      ///< WEP / WPA-TKIP beacon seen.
    DeauthFlood,     ///< Burst of deauth/disassoc frames.
    HiddenSsid,      ///< Beacon with a hidden SSID.
    BssidCollision,  ///< One SSID advertised by multiple BSSIDs (possible twin).
    NewAccessPoint,  ///< First time we have seen this BSSID.
    ProbeFlood,      ///< Unusually many probe requests from one station.
    // Receive-only vulnerability-exposure indicators (see docs/CVE_LAB.md).
    // These flag the *condition* a known attack targets; they do not attack.
    WpsExposure,        ///< WPS enabled -> PIN brute-force exposure (Reaver).
    DowngradeExposure,  ///< WPA2/WPA3 transition -> downgrade (Dragonblood class).
    HandshakeExposure,  ///< 4-way handshake / PMKID capturable (offline-crack risk).
    KeyReinstall,       ///< Repeated handshake msg3 -> key-reinstall (KRACK) sign.
    WepIvReuse,         ///< Repeated WEP IV observed -> WEP is broken.
};

const char* to_string(AlertKind k);

struct Alert {
    std::uint32_t id = 0;        ///< Monotonic, assigned by the engine.
    std::uint32_t first_ms = 0;  ///< Timestamp of first occurrence.
    std::uint32_t last_ms = 0;   ///< Timestamp of most recent occurrence.
    std::uint32_t count = 1;     ///< How many times coalesced.
    AlertKind kind = AlertKind::NewAccessPoint;
    Severity severity = Severity::Info;
    std::string message;    ///< Human-readable, already sanitized.
    std::string dedup_key;  ///< Identity used for coalescing.
};

/// Configuration for de-duplication.
struct AlertConfig {
    std::uint32_t coalesce_window_ms = 10000;  ///< Repeats within this window merge.
    std::size_t history_capacity = 64;         ///< Max retained alerts (ring).
};

/// Fixed-capacity alert engine.
class AlertEngine {
   public:
    using Observer = std::function<void(const Alert&, bool is_new)>;

    explicit AlertEngine(AlertConfig cfg = {});

    /// Set a callback invoked for every raise(): `is_new` is true the first
    /// time a dedup_key is seen within the window, false for a coalesced repeat.
    void set_observer(Observer obs) { observer_ = std::move(obs); }

    /// Record a finding. `dedup_key` identifies the logical event (e.g.
    /// "deauth:<bssid>"); repeats within the window increment the count rather
    /// than adding a new entry. `now_ms` is the caller's monotonic clock.
    /// @returns the stored alert id.
    std::uint32_t raise(AlertKind kind, Severity sev, const std::string& message,
                        const std::string& dedup_key, std::uint32_t now_ms);

    std::size_t size() const { return count_; }
    std::uint32_t total_raised() const { return next_id_ - 1; }

    /// Access history, most-recent-first. index 0 is the newest.
    const Alert* at(std::size_t index) const;

    void clear();

   private:
    Alert* find_active(const std::string& key, std::uint32_t now_ms);

    AlertConfig cfg_;
    std::vector<Alert> ring_;  // sized to history_capacity
    std::size_t head_ = 0;     // next write slot
    std::size_t count_ = 0;    // valid entries
    std::uint32_t next_id_ = 1;
    Observer observer_;
};

}  // namespace sentry

#endif  // SENTRY_ALERTS_HPP
