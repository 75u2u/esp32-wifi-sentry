// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
#include "sentry/detectors.hpp"

#include "sentry/sanitize.hpp"

namespace sentry {

namespace {
std::string mac_str(const MacAddr& m) {
    char buf[18];
    m.to_string(buf);
    return std::string(buf);
}
}  // namespace

DetectorEngine::DetectorEngine(AlertEngine& alerts, const DetectorConfig& cfg)
    : alerts_(alerts), cfg_(cfg) {}

void DetectorEngine::reset() {
    aps_.clear();
    ssids_.clear();
    stations_.clear();
    wep_.clear();
}

template <typename Map>
void DetectorEngine::evict_if_needed(Map& m, std::size_t cap) {
    if (m.size() <= cap) return;
    // Evict the entry with the oldest last_ms. O(n) but runs only on overflow.
    auto oldest = m.begin();
    for (auto it = m.begin(); it != m.end(); ++it) {
        if (it->second.last_ms < oldest->second.last_ms) oldest = it;
    }
    m.erase(oldest);
}

void DetectorEngine::observe(const ParsedFrame& f, std::uint32_t now_ms) {
    if (!f.valid) return;

    if (f.is_eapol) {
        handle_eapol(f, now_ms);
        return;
    }
    if (f.wep_encrypted) {
        handle_wep(f, now_ms);
        return;
    }
    if (!f.is_management()) return;

    if (f.is_beacon() || f.subtype == MgmtSubtype::ProbeResponse) {
        handle_beaconish(f, now_ms);
    } else if (f.is_deauth() || f.is_disassoc()) {
        handle_deauth(f, now_ms);
    } else if (f.is_probe_request()) {
        handle_probe(f, now_ms);
    }
}

void DetectorEngine::handle_beaconish(const ParsedFrame& f, std::uint32_t now_ms) {
    const MacAddr bssid = f.addr3;
    if (bssid.is_zero() || bssid.is_broadcast()) return;

    auto [it, inserted] = aps_.try_emplace(bssid);
    ApInfo& ap = it->second;
    ap.security = f.security;
    ap.last_ms = now_ms;

    if (inserted) {
        evict_if_needed(aps_, cfg_.max_tracked_aps);
        if (cfg_.alert_new_ap) {
            std::string ssid =
                f.ssid_hidden ? std::string("<hidden>") : sanitize_for_log(f.ssid);
            alerts_.raise(AlertKind::NewAccessPoint, Severity::Info,
                          "New AP " + mac_str(bssid) + " \"" + ssid + "\"",
                          "newap:" + mac_str(bssid), now_ms);
        }
    }

    // Open network.
    if (cfg_.alert_open_networks && f.security == Security::Open && !ap.reported_open) {
        ap.reported_open = true;
        std::string ssid = sanitize_for_log(f.ssid);
        alerts_.raise(AlertKind::OpenNetwork, Severity::Warning,
                      "Open (unencrypted) network \"" + ssid + "\" on " + mac_str(bssid),
                      "open:" + mac_str(bssid), now_ms);
    }

    // Weak crypto (WEP / WPA-TKIP).
    if (cfg_.alert_weak_crypto &&
        (f.security == Security::Wep || f.security == Security::WpaTkip) &&
        !ap.reported_weak) {
        ap.reported_weak = true;
        std::string ssid = sanitize_for_log(f.ssid);
        alerts_.raise(AlertKind::WeakCrypto, Severity::Warning,
                      std::string("Weak encryption (") + to_string(f.security) +
                          ") on \"" + ssid + "\" " + mac_str(bssid),
                      "weak:" + mac_str(bssid), now_ms);
    }

    // Hidden SSID beacon.
    if (cfg_.alert_hidden_ssid && f.is_beacon() && f.ssid_hidden && !ap.reported_hidden) {
        ap.reported_hidden = true;
        alerts_.raise(AlertKind::HiddenSsid, Severity::Info,
                      "Hidden SSID beacon from " + mac_str(bssid),
                      "hidden:" + mac_str(bssid), now_ms);
    }

    // WPS enabled -> PIN brute-force exposure (Reaver). Detection only.
    if (cfg_.alert_wps && f.wps_present && !ap.reported_wps) {
        ap.reported_wps = true;
        std::string ssid = sanitize_for_log(f.ssid);
        alerts_.raise(AlertKind::WpsExposure, Severity::Warning,
                      "WPS enabled on \"" + ssid + "\" " + mac_str(bssid) +
                          " - PIN brute-force exposure (Reaver). Disable WPS.",
                      "wps:" + mac_str(bssid), now_ms);
    }

    // WPA2/WPA3 transition mode -> downgrade exposure (Dragonblood class).
    if (cfg_.alert_downgrade && f.security == Security::Wpa2Wpa3 &&
        !ap.reported_downgrade) {
        ap.reported_downgrade = true;
        std::string ssid = sanitize_for_log(f.ssid);
        alerts_.raise(AlertKind::DowngradeExposure, Severity::Info,
                      "WPA2/WPA3 transition on \"" + ssid + "\" " + mac_str(bssid) +
                          " - a client can be forced down to WPA2 (downgrade).",
                      "downgrade:" + mac_str(bssid), now_ms);
    }

    // BSSID collision (one SSID, several BSSIDs) -> possible evil twin.
    if (f.has_ssid && !f.ssid_hidden && f.ssid_len > 0) {
        std::string key = sanitize_for_log(f.ssid, 32);
        auto [sit, sinserted] = ssids_.try_emplace(key);
        SsidInfo& si = sit->second;
        si.last_ms = now_ms;
        if (sinserted) {
            si.first_bssid = bssid;
            evict_if_needed(ssids_, cfg_.max_tracked_ssids);
        } else if (bssid != si.first_bssid) {
            si.multiple = true;
            if (!si.reported_collision) {
                si.reported_collision = true;
                alerts_.raise(AlertKind::BssidCollision, Severity::Critical,
                              "SSID \"" + key + "\" advertised by multiple BSSIDs (" +
                                  mac_str(si.first_bssid) + ", " + mac_str(bssid) +
                                  ") - possible rogue/twin AP",
                              "twin:" + key, now_ms);
            }
        }
    }
}

void DetectorEngine::handle_deauth(const ParsedFrame& f, std::uint32_t now_ms) {
    // Attribute the frame to a BSSID: addr3 is the BSSID for infrastructure
    // deauth/disassoc frames.
    const MacAddr bssid = f.addr3;
    if (bssid.is_zero()) return;

    auto [it, inserted] = aps_.try_emplace(bssid);
    ApInfo& ap = it->second;
    ap.last_ms = now_ms;
    if (inserted) evict_if_needed(aps_, cfg_.max_tracked_aps);

    // Unsigned subtraction is wraparound-safe here: when millis() rolls over
    // (every ~49 days) the elapsed time stays correct, so the window never
    // misbehaves. Keeping these counters unsigned is deliberate (CERT C
    // INT30-C: well-defined unsigned wrap, not signed overflow).
    if (ap.deauth_count == 0 ||
        (now_ms - ap.deauth_window_start) > cfg_.deauth_window_ms) {
        ap.deauth_window_start = now_ms;
        ap.deauth_count = 0;
    }
    ap.deauth_count += 1;

    if (ap.deauth_count >= cfg_.deauth_threshold) {
        alerts_.raise(AlertKind::DeauthFlood, Severity::Critical,
                      "Deauth/disassoc flood targeting " + mac_str(bssid) + " (" +
                          std::to_string(ap.deauth_count) + " frames in window)",
                      "deauth:" + mac_str(bssid), now_ms);
        // Start a fresh window so we coalesce rather than spam.
        ap.deauth_window_start = now_ms;
        ap.deauth_count = 0;
    }
}

void DetectorEngine::handle_probe(const ParsedFrame& f, std::uint32_t now_ms) {
    const MacAddr src = f.addr2;
    if (src.is_zero()) return;

    auto [it, inserted] = stations_.try_emplace(src);
    StationInfo& st = it->second;
    st.last_ms = now_ms;
    if (inserted) evict_if_needed(stations_, cfg_.max_tracked_stations);

    if (st.probe_count == 0 || (now_ms - st.window_start) > cfg_.probe_window_ms) {
        st.window_start = now_ms;
        st.probe_count = 0;
    }
    st.probe_count += 1;

    if (st.probe_count == cfg_.probe_threshold) {
        alerts_.raise(AlertKind::ProbeFlood, Severity::Info,
                      "High probe-request volume from " + mac_str(src) +
                          (src.is_locally_administered() ? " (randomised MAC)" : ""),
                      "probe:" + mac_str(src), now_ms);
    }
}

void DetectorEngine::handle_eapol(const ParsedFrame& f, std::uint32_t now_ms) {
    // The BSSID (AP) is selected from the ToDS/FromDS bits.
    const MacAddr bssid = f.bssid();
    if (bssid.is_zero()) return;

    auto [it, inserted] = aps_.try_emplace(bssid);
    ApInfo& ap = it->second;
    ap.last_ms = now_ms;
    if (inserted) evict_if_needed(aps_, cfg_.max_tracked_aps);

    // Handshake / PMKID is capturable -> offline-crack exposure. We only note
    // that the condition exists; we never store nonces, the MIC, or the PMKID.
    if (cfg_.alert_handshake && !ap.reported_handshake &&
        (f.pmkid_present || f.eapol_msg != 0)) {
        ap.reported_handshake = true;
        const bool pmkid = f.pmkid_present;
        alerts_.raise(
            AlertKind::HandshakeExposure, pmkid ? Severity::Warning : Severity::Info,
            std::string("4-way handshake observed on ") + mac_str(bssid) +
                (pmkid ? " with a PMKID (clientless-capturable)" : "") +
                " - capturable for offline analysis; use WPA3 or a strong passphrase.",
            "handshake:" + mac_str(bssid), now_ms);
    }

    // KRACK indicator: message 3 is retransmitted abnormally often to a client,
    // which is what a key-reinstallation attack induces. This is a symptom, not
    // proof; we flag it for a human to investigate.
    if (f.eapol_msg == 3) {
        if (ap.msg3_count == 0 ||
            (now_ms - ap.msg3_window_start) > cfg_.krack_window_ms) {
            ap.msg3_window_start = now_ms;
            ap.msg3_count = 0;
        }
        ap.msg3_count += 1;
        if (ap.msg3_count >= cfg_.krack_msg3_threshold) {
            alerts_.raise(AlertKind::KeyReinstall, Severity::Critical,
                          "Repeated handshake msg3 on " + mac_str(bssid) +
                              " - possible key reinstallation (KRACK, CVE-2017-13077). "
                              "Patch endpoints.",
                          "krack:" + mac_str(bssid), now_ms);
            ap.msg3_window_start = now_ms;
            ap.msg3_count = 0;
        }
    }
}

void DetectorEngine::handle_wep(const ParsedFrame& f, std::uint32_t now_ms) {
    if (!cfg_.alert_wep_iv_reuse) return;
    const MacAddr bssid = f.bssid();
    if (bssid.is_zero()) return;

    auto wit = wep_.find(bssid);
    if (wit == wep_.end()) {
        if (wep_.size() >= cfg_.max_tracked_aps) return;  // bounded memory
        wit = wep_.emplace(bssid, WepIvTracker(cfg_.wep_iv_capacity)).first;
    }

    // Reading and counting the cleartext IV only -- no decryption, no key
    // recovery. A repeated IV demonstrates why WEP is breakable.
    if (wit->second.record(f.wep_iv)) {
        auto [it, inserted] = aps_.try_emplace(bssid);
        ApInfo& ap = it->second;
        ap.last_ms = now_ms;
        if (inserted) evict_if_needed(aps_, cfg_.max_tracked_aps);
        if (!ap.reported_wep_iv) {
            ap.reported_wep_iv = true;
            alerts_.raise(AlertKind::WepIvReuse, Severity::Warning,
                          "WEP IV reuse observed on " + mac_str(bssid) +
                              " - WEP is broken; migrate to WPA2-CCMP or WPA3.",
                          "wepiv:" + mac_str(bssid), now_ms);
        }
    }
}

}  // namespace sentry
