// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
#include "sentry/dot11.hpp"
#include "support/check.hpp"
#include "support/frame_builder.hpp"

using namespace sentry;
using namespace sentrytest;

static const std::uint8_t kBssid[6] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55};
static const std::uint8_t kSta[6] = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE};

TEST_CASE(parse_rejects_short_and_bad_version) {
    std::uint8_t tiny[4] = {0x80, 0, 0, 0};
    CHECK(!parse(tiny, sizeof(tiny)).valid);

    Bytes b = beacon(kBssid, {});
    b[0] |= 0x03;  // corrupt protocol version
    CHECK(!parse(b.data(), b.size()).valid);
}

TEST_CASE(parse_open_beacon) {
    BeaconOpts o;
    o.ssid = "cafe-free-wifi";
    o.channel = 11;
    Bytes b = beacon(kBssid, o);
    ParsedFrame f = parse(b.data(), b.size());
    CHECK(f.valid);
    CHECK(f.is_beacon());
    CHECK(f.has_ssid);
    CHECK(!f.ssid_hidden);
    CHECK_EQ(std::string(f.ssid), std::string("cafe-free-wifi"));
    CHECK_EQ(f.channel, static_cast<std::uint8_t>(11));
    CHECK(f.security == Security::Open);
    CHECK_EQ(f.addr3, MacAddr::from_bytes(kBssid));
}

TEST_CASE(parse_wep_beacon) {
    BeaconOpts o;
    o.privacy = true;  // Privacy bit, no RSN -> WEP
    Bytes b = beacon(kBssid, o);
    ParsedFrame f = parse(b.data(), b.size());
    CHECK(f.security == Security::Wep);
    CHECK(f.privacy_bit);
}

TEST_CASE(parse_wpa2_beacon) {
    BeaconOpts o;
    o.privacy = true;
    o.rsn = true;
    o.akms = {2};  // PSK
    Bytes b = beacon(kBssid, o);
    ParsedFrame f = parse(b.data(), b.size());
    CHECK(f.security == Security::Wpa2);
}

TEST_CASE(parse_wpa3_beacon) {
    BeaconOpts o;
    o.privacy = true;
    o.rsn = true;
    o.akms = {8};  // SAE
    Bytes b = beacon(kBssid, o);
    ParsedFrame f = parse(b.data(), b.size());
    CHECK(f.security == Security::Wpa3);
}

TEST_CASE(parse_wpa2_wpa3_transition) {
    BeaconOpts o;
    o.privacy = true;
    o.rsn = true;
    o.akms = {2, 8};  // PSK + SAE
    Bytes b = beacon(kBssid, o);
    ParsedFrame f = parse(b.data(), b.size());
    CHECK(f.security == Security::Wpa2Wpa3);
}

TEST_CASE(parse_legacy_wpa_vendor) {
    BeaconOpts o;
    o.privacy = true;
    o.wpa_vendor = true;  // vendor WPA IE, no RSN -> WPA/TKIP
    Bytes b = beacon(kBssid, o);
    ParsedFrame f = parse(b.data(), b.size());
    CHECK(f.security == Security::WpaTkip);
}

TEST_CASE(parse_hidden_ssid) {
    BeaconOpts o;
    o.hidden = true;
    Bytes b = beacon(kBssid, o);
    ParsedFrame f = parse(b.data(), b.size());
    CHECK(f.has_ssid);
    CHECK(f.ssid_hidden);
    CHECK_EQ(f.ssid_len, static_cast<std::uint8_t>(0));
}

TEST_CASE(parse_probe_request) {
    Bytes b = probe_request(kSta, "home-ap");
    ParsedFrame f = parse(b.data(), b.size());
    CHECK(f.valid);
    CHECK(f.is_probe_request());
    CHECK_EQ(std::string(f.ssid), std::string("home-ap"));
    CHECK_EQ(f.addr2, MacAddr::from_bytes(kSta));
}

TEST_CASE(parse_deauth_reason) {
    Bytes b = deauth(kBssid, kSta, 7);
    ParsedFrame f = parse(b.data(), b.size());
    CHECK(f.valid);
    CHECK(f.is_deauth());
    CHECK_EQ(f.reason_code, static_cast<std::uint16_t>(7));
}

TEST_CASE(parse_truncated_ie_is_safe) {
    // Beacon whose SSID element claims length 32 but the buffer is cut short.
    Bytes b = beacon(kBssid, {});
    // Find the SSID element (id 0) after the 36-byte fixed part and corrupt its
    // length to overflow the buffer, then truncate.
    b[36] = 0;     // EID SSID
    b[37] = 200;   // bogus length
    b.resize(40);  // far fewer bytes than claimed
    ParsedFrame f = parse(b.data(), b.size());
    // Must not crash / read OOB; frame is still "valid" header-wise.
    CHECK(f.valid);
    CHECK(!f.has_ssid);  // element rejected as truncated
}

TEST_CASE(parse_oversized_ssid_clamped) {
    BeaconOpts o;
    o.ssid = std::string(50, 'A');  // longer than 32
    Bytes b = beacon(kBssid, o);
    ParsedFrame f = parse(b.data(), b.size());
    CHECK(f.has_ssid);
    CHECK_EQ(std::string(f.ssid).size(), static_cast<std::size_t>(32));
}

TEST_CASE(parse_wps_present) {
    BeaconOpts o;
    o.wps = true;
    o.privacy = true;
    o.rsn = true;
    Bytes b = beacon(kBssid, o);
    ParsedFrame f = parse(b.data(), b.size());
    CHECK(f.wps_present);
    BeaconOpts o2;  // no WPS
    o2.privacy = true;
    o2.rsn = true;
    CHECK(!parse(beacon(kBssid, o2).data(), beacon(kBssid, o2).size()).wps_present);
}

TEST_CASE(parse_eapol_message_numbers) {
    for (int m = 1; m <= 4; ++m) {
        Bytes b = eapol_key(kBssid, kSta, m);
        ParsedFrame f = parse(b.data(), b.size());
        CHECK(f.valid);
        CHECK(f.is_eapol);
        CHECK_EQ(static_cast<int>(f.eapol_msg), m);
    }
}

TEST_CASE(parse_eapol_pmkid_presence) {
    ParsedFrame with = parse(eapol_key(kBssid, kSta, 1, /*pmkid=*/true).data(),
                             eapol_key(kBssid, kSta, 1, true).size());
    CHECK(with.is_eapol);
    CHECK(with.pmkid_present);
    ParsedFrame without = parse(eapol_key(kBssid, kSta, 1, false).data(),
                                eapol_key(kBssid, kSta, 1, false).size());
    CHECK(!without.pmkid_present);
}

TEST_CASE(parse_eapol_bssid_direction) {
    // msg1 is from the AP (FromDS): bssid() must resolve to the AP address.
    ParsedFrame m1 =
        parse(eapol_key(kBssid, kSta, 1).data(), eapol_key(kBssid, kSta, 1).size());
    CHECK_EQ(m1.bssid(), MacAddr::from_bytes(kBssid));
    // msg2 is from the STA (ToDS): bssid() is addr1, still the AP.
    ParsedFrame m2 =
        parse(eapol_key(kBssid, kSta, 2).data(), eapol_key(kBssid, kSta, 2).size());
    CHECK_EQ(m2.bssid(), MacAddr::from_bytes(kBssid));
}
