// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
//
// Passive IEEE 802.11 management-frame parsing.
//
// Everything in this header *reads* bytes that were already captured by the
// radio in monitor (promiscuous) mode. Nothing here crafts, injects, or
// transmits a frame. There is deliberately no serialization path back out to
// the air — the project is receive-only by design.
#ifndef SENTRY_DOT11_HPP
#define SENTRY_DOT11_HPP

#include <cstddef>
#include <cstdint>

#include "sentry/mac.hpp"

namespace sentry {

/// 802.11 frame types (bits 2-3 of the Frame Control field).
enum class FrameType : std::uint8_t {
    Management = 0,
    Control = 1,
    Data = 2,
    Extension = 3,
};

/// Management-frame subtypes we care about for monitoring.
enum class MgmtSubtype : std::uint8_t {
    AssocRequest = 0x0,
    AssocResponse = 0x1,
    ReassocRequest = 0x2,
    ReassocResponse = 0x3,
    ProbeRequest = 0x4,
    ProbeResponse = 0x5,
    Beacon = 0x8,
    Atim = 0x9,
    Disassociation = 0xA,
    Authentication = 0xB,
    Deauthentication = 0xC,
    Action = 0xD,
    Unknown = 0xFF,
};

/// Coarse security classification derived from Beacon/Probe-Response contents.
enum class Security : std::uint8_t {
    Unknown = 0,
    Open,      ///< No Privacy bit, no RSN/WPA element.
    Wep,       ///< Privacy bit set but no RSN/WPA element.
    WpaTkip,   ///< Vendor-specific WPA (legacy) element present.
    Wpa2,      ///< RSN element present (CCMP / PSK).
    Wpa3,      ///< RSN with SAE AKM (00-0F-AC:8).
    Wpa2Wpa3,  ///< RSN advertising both PSK and SAE (transition mode).
};

const char* to_string(Security s);
const char* to_string(MgmtSubtype s);

/// Decoded view over a single 802.11 frame. All pointers/offsets reference the
/// caller-owned buffer passed to parse(); this struct copies out only the
/// small, fixed-size fields and the SSID.
struct ParsedFrame {
    bool valid = false;
    FrameType type = FrameType::Management;
    MgmtSubtype subtype = MgmtSubtype::Unknown;

    MacAddr addr1;         ///< Receiver / destination.
    MacAddr addr2;         ///< Transmitter / source (the station or AP sending).
    MacAddr addr3;         ///< BSSID in most management frames.
    bool to_ds = false;    ///< Frame Control ToDS bit.
    bool from_ds = false;  ///< Frame Control FromDS bit.

    /// The AP/BSSID, selected by the ToDS/FromDS bits.
    MacAddr bssid() const {
        if (from_ds) return addr2;
        if (to_ds) return addr1;
        return addr3;
    }

    // Management-body fields (valid only for Beacon / ProbeResp / ProbeReq).
    bool has_ssid = false;
    bool ssid_hidden = false;   ///< SSID element present but length 0.
    char ssid[33] = {0};        ///< NUL-terminated, max 32 octets + NUL.
    std::uint8_t ssid_len = 0;  ///< Raw length before NUL handling.
    std::uint8_t channel = 0;   ///< From DS Parameter Set, 0 if absent.
    Security security = Security::Unknown;
    bool privacy_bit = false;  ///< Capability Info Privacy flag.

    // Deauth / Disassoc reason code (valid only for those subtypes).
    std::uint16_t reason_code = 0;

    // Vulnerability-exposure indicators, all derived passively from received
    // bytes. These detect the *conditions* a known attack targets -- they do
    // not perform any attack and never extract key material.
    bool wps_present = false;  ///< WPS IE in a Beacon/ProbeResp (Reaver exposure).

    // 4-way handshake (EAPOL-Key) observation, for KRACK / PMKID indicators.
    bool is_eapol = false;       ///< An EAPOL-Key frame (type 802.1X / 0x888E).
    std::uint8_t eapol_msg = 0;  ///< Handshake message number 1..4, 0 if unknown.
    bool pmkid_present = false;  ///< RSN PMKID KDE present in msg1 (presence only).

    // WEP IV observation (cleartext field; no decryption, no key recovery).
    bool wep_encrypted = false;  ///< A WEP-encrypted data frame.
    std::uint32_t wep_iv = 0;    ///< The 24-bit IV, valid when wep_encrypted.

    bool is_management() const { return type == FrameType::Management; }
    bool is_beacon() const { return subtype == MgmtSubtype::Beacon; }
    bool is_probe_request() const { return subtype == MgmtSubtype::ProbeRequest; }
    bool is_deauth() const { return subtype == MgmtSubtype::Deauthentication; }
    bool is_disassoc() const { return subtype == MgmtSubtype::Disassociation; }
};

/// Parse a captured 802.11 frame.
///
/// @param data  Pointer to the first byte of the 802.11 MAC header.
/// @param len   Number of valid bytes at @p data.
/// @returns A ParsedFrame. On any malformed / truncated input the returned
///          frame has valid == false and callers must ignore its fields.
///
/// The parser is defensive: every element walk is bounds-checked against
/// @p len, so hostile or corrupt captures cannot read out of bounds.
ParsedFrame parse(const std::uint8_t* data, std::size_t len);

}  // namespace sentry

#endif  // SENTRY_DOT11_HPP
