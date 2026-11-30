// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
#include <vector>

#include "sentry/detectors.hpp"
#include "sentry/dot11.hpp"
#include "support/check.hpp"
#include "support/frame_builder.hpp"

using namespace sentry;
using namespace sentrytest;

namespace {
// Collect the alert kinds that fire while feeding frames.
struct Capture {
    AlertEngine engine;
    std::vector<AlertKind> new_kinds;
    Capture() {
        engine.set_observer([this](const Alert& a, bool is_new) {
            if (is_new) new_kinds.push_back(a.kind);
        });
    }
    bool saw(AlertKind k) const {
        for (auto x : new_kinds)
            if (x == k) return true;
        return false;
    }
    int count(AlertKind k) const {
        int n = 0;
        for (auto x : new_kinds)
            if (x == k) ++n;
        return n;
    }
};

ParsedFrame pf(const Bytes& b) {
    return parse(b.data(), b.size());
}

const std::uint8_t AP1[6] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x01};
const std::uint8_t AP2[6] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x02};
const std::uint8_t STA[6] = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE};
}  // namespace

TEST_CASE(detect_open_network) {
    Capture cap;
    DetectorEngine d(cap.engine);
    BeaconOpts o;
    o.ssid = "free-wifi";  // open
    d.observe(pf(beacon(AP1, o)), 0);
    CHECK(cap.saw(AlertKind::OpenNetwork));
    // Re-seeing the same AP must not raise a second open alert.
    d.observe(pf(beacon(AP1, o)), 100);
    CHECK_EQ(cap.count(AlertKind::OpenNetwork), 1);
}

TEST_CASE(detect_weak_crypto_wep) {
    Capture cap;
    DetectorEngine d(cap.engine);
    BeaconOpts o;
    o.privacy = true;  // WEP
    d.observe(pf(beacon(AP1, o)), 0);
    CHECK(cap.saw(AlertKind::WeakCrypto));
}

TEST_CASE(wpa2_does_not_alert) {
    Capture cap;
    DetectorEngine d(cap.engine);
    BeaconOpts o;
    o.privacy = true;
    o.rsn = true;
    o.akms = {2};
    d.observe(pf(beacon(AP1, o)), 0);
    CHECK(!cap.saw(AlertKind::OpenNetwork));
    CHECK(!cap.saw(AlertKind::WeakCrypto));
}

TEST_CASE(detect_hidden_ssid) {
    Capture cap;
    DetectorEngine d(cap.engine);
    BeaconOpts o;
    o.hidden = true;
    o.privacy = true;
    o.rsn = true;
    d.observe(pf(beacon(AP1, o)), 0);
    CHECK(cap.saw(AlertKind::HiddenSsid));
}

TEST_CASE(detect_bssid_collision_evil_twin) {
    Capture cap;
    DetectorEngine d(cap.engine);
    BeaconOpts o;
    o.ssid = "corp-wifi";
    o.privacy = true;
    o.rsn = true;
    d.observe(pf(beacon(AP1, o)), 0);   // legit AP
    d.observe(pf(beacon(AP2, o)), 10);  // same SSID, different BSSID
    CHECK(cap.saw(AlertKind::BssidCollision));
    CHECK_EQ(cap.count(AlertKind::BssidCollision), 1);  // reported once
}

TEST_CASE(same_bssid_same_ssid_no_collision) {
    Capture cap;
    DetectorEngine d(cap.engine);
    BeaconOpts o;
    o.ssid = "home";
    o.privacy = true;
    o.rsn = true;
    d.observe(pf(beacon(AP1, o)), 0);
    d.observe(pf(beacon(AP1, o)), 10);
    CHECK(!cap.saw(AlertKind::BssidCollision));
}

TEST_CASE(detect_deauth_flood) {
    Capture cap;
    DetectorConfig c;
    c.deauth_threshold = 5;
    c.deauth_window_ms = 1000;
    DetectorEngine d(cap.engine, c);
    for (int i = 0; i < 5; ++i) d.observe(pf(deauth(AP1, STA)), i * 10);
    CHECK(cap.saw(AlertKind::DeauthFlood));
}

TEST_CASE(deauth_below_threshold_quiet) {
    Capture cap;
    DetectorConfig c;
    c.deauth_threshold = 5;
    c.deauth_window_ms = 1000;
    DetectorEngine d(cap.engine, c);
    for (int i = 0; i < 4; ++i) d.observe(pf(deauth(AP1, STA)), i * 10);
    CHECK(!cap.saw(AlertKind::DeauthFlood));
}

TEST_CASE(deauth_spread_over_time_quiet) {
    Capture cap;
    DetectorConfig c;
    c.deauth_threshold = 5;
    c.deauth_window_ms = 1000;
    DetectorEngine d(cap.engine, c);
    // One frame every 2s: window resets each time, never reaches threshold.
    for (int i = 0; i < 10; ++i) d.observe(pf(deauth(AP1, STA)), i * 2000);
    CHECK(!cap.saw(AlertKind::DeauthFlood));
}

TEST_CASE(detect_probe_flood) {
    Capture cap;
    DetectorConfig c;
    c.probe_threshold = 10;
    c.probe_window_ms = 1000;
    DetectorEngine d(cap.engine, c);
    for (int i = 0; i < 10; ++i) d.observe(pf(probe_request(STA, "x")), i);
    CHECK(cap.saw(AlertKind::ProbeFlood));
}

TEST_CASE(ap_table_eviction_bounds_memory) {
    Capture cap;
    DetectorConfig c;
    c.max_tracked_aps = 4;
    c.alert_open_networks = false;
    c.alert_weak_crypto = false;
    DetectorEngine d(cap.engine, c);
    for (int i = 0; i < 20; ++i) {
        std::uint8_t ap[6] = {0x00,
                              0x00,
                              0x00,
                              0x00,
                              static_cast<std::uint8_t>(i >> 8),
                              static_cast<std::uint8_t>(i & 0xFF)};
        BeaconOpts o;
        o.ssid = "n" + std::to_string(i);
        o.privacy = true;
        o.rsn = true;
        d.observe(pf(beacon(ap, o)), i);
    }
    CHECK(d.tracked_aps() <= static_cast<std::size_t>(4));
}

TEST_CASE(detect_wps_exposure) {
    Capture cap;
    DetectorEngine d(cap.engine);
    BeaconOpts o;
    o.ssid = "home";
    o.privacy = true;
    o.rsn = true;
    o.wps = true;
    d.observe(pf(beacon(AP1, o)), 0);
    CHECK(cap.saw(AlertKind::WpsExposure));
    CHECK_EQ(cap.count(AlertKind::WpsExposure), 1);  // reported once
}

TEST_CASE(detect_downgrade_exposure) {
    Capture cap;
    DetectorEngine d(cap.engine);
    BeaconOpts o;
    o.ssid = "corp";
    o.privacy = true;
    o.rsn = true;
    o.akms = {2, 8};  // WPA2+WPA3 transition
    d.observe(pf(beacon(AP1, o)), 0);
    CHECK(cap.saw(AlertKind::DowngradeExposure));
}

TEST_CASE(detect_handshake_exposure_pmkid) {
    Capture cap;
    DetectorEngine d(cap.engine);
    d.observe(pf(eapol_key(AP1, STA, 1, /*pmkid=*/true)), 0);
    CHECK(cap.saw(AlertKind::HandshakeExposure));
}

TEST_CASE(detect_krack_repeated_msg3) {
    Capture cap;
    DetectorConfig c;
    c.krack_msg3_threshold = 3;
    c.krack_window_ms = 2000;
    DetectorEngine d(cap.engine, c);
    for (int i = 0; i < 3; ++i) d.observe(pf(eapol_key(AP1, STA, 3)), i * 10);
    CHECK(cap.saw(AlertKind::KeyReinstall));
}

TEST_CASE(single_msg3_no_krack) {
    Capture cap;
    DetectorEngine d(cap.engine);
    d.observe(pf(eapol_key(AP1, STA, 3)), 0);
    CHECK(!cap.saw(AlertKind::KeyReinstall));
}

TEST_CASE(detect_wep_iv_reuse) {
    Capture cap;
    DetectorEngine d(cap.engine);
    d.observe(pf(wep_data(AP1, STA, 0x0A0B0C)), 0);
    CHECK(!cap.saw(AlertKind::WepIvReuse));           // first time
    d.observe(pf(wep_data(AP1, STA, 0x0A0B0C)), 10);  // same IV -> reuse
    CHECK(cap.saw(AlertKind::WepIvReuse));
}
