// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
//
// Test-only fixtures that assemble in-memory 802.11 management frames so the
// parser and detectors can be exercised against known inputs. These byte
// buffers exist purely as parser input inside the unit tests; the project has
// no code path that sends them to a radio.
#ifndef SENTRY_TEST_FRAME_BUILDER_HPP
#define SENTRY_TEST_FRAME_BUILDER_HPP

#include <cstdint>
#include <string>
#include <vector>

namespace sentrytest {

using Bytes = std::vector<std::uint8_t>;

inline void put_addr(Bytes& b, const std::uint8_t mac[6]) {
    for (int i = 0; i < 6; ++i) b.push_back(mac[i]);
}

// Append an information element [id][len][body...].
inline void put_ie(Bytes& b, std::uint8_t id, const Bytes& body) {
    b.push_back(id);
    b.push_back(static_cast<std::uint8_t>(body.size()));
    b.insert(b.end(), body.begin(), body.end());
}

inline Bytes ssid_ie_body(const std::string& ssid) {
    return Bytes(ssid.begin(), ssid.end());
}

// RSN element body advertising the given AKM type(s). akm: 2=PSK, 8=SAE.
inline Bytes rsn_body(std::vector<std::uint8_t> akms) {
    Bytes b;
    b.push_back(0x01);
    b.push_back(0x00);  // version 1
    const std::uint8_t ccmp[4] = {0x00, 0x0F, 0xAC, 0x04};
    for (auto x : ccmp) b.push_back(x);  // group cipher CCMP
    b.push_back(0x01);
    b.push_back(0x00);                   // pairwise count 1
    for (auto x : ccmp) b.push_back(x);  // pairwise CCMP
    b.push_back(static_cast<std::uint8_t>(akms.size()));
    b.push_back(0x00);  // AKM count
    for (auto akm : akms) {
        b.push_back(0x00);
        b.push_back(0x0F);
        b.push_back(0xAC);
        b.push_back(akm);
    }
    b.push_back(0x00);
    b.push_back(0x00);  // RSN capabilities
    return b;
}

// Build the 24-byte MAC header for a management frame of `subtype`.
inline Bytes mgmt_header(std::uint8_t subtype, const std::uint8_t a1[6],
                         const std::uint8_t a2[6], const std::uint8_t a3[6]) {
    Bytes b;
    b.push_back(static_cast<std::uint8_t>((subtype << 4) | 0x00));  // type=mgmt(00)
    b.push_back(0x00);                                              // flags
    b.push_back(0x00);
    b.push_back(0x00);  // duration
    put_addr(b, a1);
    put_addr(b, a2);
    put_addr(b, a3);
    b.push_back(0x00);
    b.push_back(0x00);  // seq ctrl
    return b;
}

struct BeaconOpts {
    std::string ssid = "test-net";
    bool hidden = false;
    std::uint8_t channel = 6;
    bool privacy = false;                  // Privacy capability bit
    bool rsn = false;                      // include RSN element
    std::vector<std::uint8_t> akms = {2};  // used when rsn==true
    bool wpa_vendor = false;               // include legacy WPA vendor IE
    bool wps = false;                      // include a WPS vendor IE
};

inline Bytes beacon(const std::uint8_t bssid[6], const BeaconOpts& o) {
    const std::uint8_t bcast[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    Bytes b = mgmt_header(0x8, bcast, bssid, bssid);
    // Fixed params: timestamp(8) interval(2) caps(2).
    for (int i = 0; i < 8; ++i) b.push_back(0x00);
    b.push_back(0x64);
    b.push_back(0x00);                                 // interval
    std::uint16_t caps = o.privacy ? 0x0011 : 0x0001;  // ESS (+Privacy)
    b.push_back(static_cast<std::uint8_t>(caps & 0xFF));
    b.push_back(static_cast<std::uint8_t>(caps >> 8));
    // SSID element.
    put_ie(b, 0, o.hidden ? Bytes{} : ssid_ie_body(o.ssid));
    // DS parameter set (channel).
    put_ie(b, 3, Bytes{o.channel});
    if (o.rsn) put_ie(b, 48, rsn_body(o.akms));
    if (o.wpa_vendor) {
        Bytes v = {0x00, 0x50, 0xF2, 0x01, 0x01, 0x00};
        put_ie(b, 221, v);
    }
    if (o.wps) {
        // WPS: OUI 00-50-F2, OUI-type 4, then a (dummy) data byte.
        Bytes v = {0x00, 0x50, 0xF2, 0x04, 0x10, 0x4A};
        put_ie(b, 221, v);
    }
    return b;
}

// Build an EAPOL-Key (4-way handshake) data frame for parser/detector tests.
// `msg` is 1..4; `from_ap` picks the direction (msg1/3 from AP, msg2/4 from STA).
// `with_pmkid` (msg1 only) inserts an RSN PMKID KDE selector 00-0F-AC-04.
inline Bytes eapol_key(const std::uint8_t bssid[6], const std::uint8_t sta[6], int msg,
                       bool with_pmkid = false) {
    const bool from_ap = (msg == 1 || msg == 3);
    Bytes b;
    b.push_back(0x08);                   // FC0: type=Data(2), subtype=0
    b.push_back(from_ap ? 0x02 : 0x01);  // FC1: FromDS or ToDS
    b.push_back(0x00);
    b.push_back(0x00);  // duration
    if (from_ap) {      // AP -> STA: a1=STA a2=BSSID a3=AP
        put_addr(b, sta);
        put_addr(b, bssid);
        put_addr(b, bssid);
    } else {  // STA -> AP: a1=BSSID a2=STA a3=AP
        put_addr(b, bssid);
        put_addr(b, sta);
        put_addr(b, bssid);
    }
    b.push_back(0x00);
    b.push_back(0x00);  // seq ctrl
    // LLC/SNAP + EtherType 0x888E (802.1X).
    for (int x : {0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8E})
        b.push_back(static_cast<std::uint8_t>(x));
    // 802.1X header: version=2, type=3 (Key), length (filled later, unchecked).
    b.push_back(0x02);
    b.push_back(0x03);
    b.push_back(0x00);
    b.push_back(0x5F);
    // EAPOL-Key: descriptorType(1) keyInfo(2, big-endian) ...
    b.push_back(0x02);  // descriptor type (RSN)
    std::uint16_t ki = 0x0000;
    // Key Info bits: MIC=0x0100 ACK=0x0080 Install=0x0040 Secure=0x0200.
    if (msg == 1)
        ki = 0x008A;  // ACK, pairwise
    else if (msg == 2)
        ki = 0x010A;  // MIC, pairwise
    else if (msg == 3)
        ki = 0x13CA;  // MIC+ACK+Install+Secure(+Enc), pairwise
    else if (msg == 4)
        ki = 0x030A;                                  // MIC+Secure, pairwise
    b.push_back(static_cast<std::uint8_t>(ki >> 8));  // big-endian
    b.push_back(static_cast<std::uint8_t>(ki & 0xFF));
    // keyLength(2) replay(8) nonce(32) iv(16) rsc(8) reserved(8) mic(16) = 90 bytes
    for (int i = 0; i < 90; ++i) b.push_back(0x00);
    // Key Data Length (2, big-endian) + Key Data.
    Bytes kd;
    if (msg == 1 && with_pmkid) {
        // RSN PMKID KDE: 0xDD len OUI(00-0F-AC) type(04) + 16-byte PMKID.
        kd.push_back(0xDD);
        kd.push_back(0x14);
        for (int x : {0x00, 0x0F, 0xAC, 0x04}) kd.push_back(static_cast<std::uint8_t>(x));
        for (int i = 0; i < 16; ++i) kd.push_back(0x00);
    }
    b.push_back(static_cast<std::uint8_t>(kd.size() >> 8));
    b.push_back(static_cast<std::uint8_t>(kd.size() & 0xFF));
    b.insert(b.end(), kd.begin(), kd.end());
    return b;
}

inline Bytes probe_request(const std::uint8_t src[6], const std::string& ssid) {
    const std::uint8_t bcast[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    Bytes b = mgmt_header(0x4, bcast, src, bcast);
    put_ie(b, 0, ssid_ie_body(ssid));
    return b;
}

// Build a WEP-encrypted data frame carrying the given 24-bit IV. The IV is in
// the clear at the start of the frame body (IV[3] + KeyID[1]); the "encrypted"
// payload is dummy bytes. Used to test IV observation, never decryption.
inline Bytes wep_data(const std::uint8_t bssid[6], const std::uint8_t sta[6],
                      std::uint32_t iv) {
    Bytes b;
    b.push_back(0x08);  // FC0: type=Data(2), subtype=0
    b.push_back(0x42);  // FC1: FromDS(0x02) + Protected(0x40)
    b.push_back(0x00);
    b.push_back(0x00);   // duration
    put_addr(b, sta);    // addr1 = DA (STA)
    put_addr(b, bssid);  // addr2 = BSSID (AP, FromDS)
    put_addr(b, bssid);  // addr3 = SA
    b.push_back(0x00);
    b.push_back(0x00);  // seq ctrl
    b.push_back(static_cast<std::uint8_t>(iv & 0xFF));
    b.push_back(static_cast<std::uint8_t>((iv >> 8) & 0xFF));
    b.push_back(static_cast<std::uint8_t>((iv >> 16) & 0xFF));
    b.push_back(0x00);  // Key ID byte, Ext IV bit (0x20) clear -> classic WEP
    for (int i = 0; i < 16; ++i) b.push_back(0xAB);  // dummy ciphertext + ICV
    return b;
}

inline Bytes deauth(const std::uint8_t bssid[6], const std::uint8_t sta[6],
                    std::uint16_t reason = 7) {
    Bytes b = mgmt_header(0xC, sta, bssid, bssid);
    b.push_back(static_cast<std::uint8_t>(reason & 0xFF));
    b.push_back(static_cast<std::uint8_t>(reason >> 8));
    return b;
}

}  // namespace sentrytest

#endif  // SENTRY_TEST_FRAME_BUILDER_HPP
