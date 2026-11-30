// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
#include "sentry/alerts.hpp"

namespace sentry {

const char* to_string(Severity s) {
    switch (s) {
        case Severity::Info:
            return "INFO";
        case Severity::Warning:
            return "WARNING";
        case Severity::Critical:
            return "CRITICAL";
        default:
            return "INFO";
    }
}

const char* to_string(AlertKind k) {
    switch (k) {
        case AlertKind::OpenNetwork:
            return "open_network";
        case AlertKind::WeakCrypto:
            return "weak_crypto";
        case AlertKind::DeauthFlood:
            return "deauth_flood";
        case AlertKind::HiddenSsid:
            return "hidden_ssid";
        case AlertKind::BssidCollision:
            return "bssid_collision";
        case AlertKind::NewAccessPoint:
            return "new_access_point";
        case AlertKind::ProbeFlood:
            return "probe_flood";
        case AlertKind::WpsExposure:
            return "wps_exposure";
        case AlertKind::DowngradeExposure:
            return "downgrade_exposure";
        case AlertKind::HandshakeExposure:
            return "handshake_exposure";
        case AlertKind::KeyReinstall:
            return "key_reinstall";
        case AlertKind::WepIvReuse:
            return "wep_iv_reuse";
        default:
            return "unknown";
    }
}

AlertEngine::AlertEngine(AlertConfig cfg) : cfg_(cfg) {
    if (cfg_.history_capacity == 0) cfg_.history_capacity = 1;
    ring_.resize(cfg_.history_capacity);
}

Alert* AlertEngine::find_active(const std::string& key, std::uint32_t now_ms) {
    for (std::size_t i = 0; i < count_; ++i) {
        // Walk from newest backwards.
        std::size_t idx = (head_ + ring_.size() - 1 - i) % ring_.size();
        Alert& a = ring_[idx];
        if (a.dedup_key == key && (now_ms - a.last_ms) <= cfg_.coalesce_window_ms) {
            return &a;
        }
    }
    return nullptr;
}

std::uint32_t AlertEngine::raise(AlertKind kind, Severity sev, const std::string& message,
                                 const std::string& dedup_key, std::uint32_t now_ms) {
    if (Alert* active = find_active(dedup_key, now_ms)) {
        active->count += 1;
        active->last_ms = now_ms;
        // Escalate severity if this repeat is more serious.
        if (static_cast<std::uint8_t>(sev) >
            static_cast<std::uint8_t>(active->severity)) {
            active->severity = sev;
        }
        if (observer_) observer_(*active, /*is_new=*/false);
        return active->id;
    }

    Alert a;
    a.id = next_id_++;
    a.first_ms = now_ms;
    a.last_ms = now_ms;
    a.count = 1;
    a.kind = kind;
    a.severity = sev;
    a.message = message;
    a.dedup_key = dedup_key;

    ring_[head_] = a;
    head_ = (head_ + 1) % ring_.size();
    if (count_ < ring_.size()) ++count_;

    if (observer_) observer_(a, /*is_new=*/true);
    return a.id;
}

const Alert* AlertEngine::at(std::size_t index) const {
    if (index >= count_) return nullptr;
    std::size_t idx = (head_ + ring_.size() - 1 - index) % ring_.size();
    return &ring_[idx];
}

void AlertEngine::clear() {
    head_ = 0;
    count_ = 0;
    // next_id_ intentionally preserved so ids stay unique across clears.
}

}  // namespace sentry
