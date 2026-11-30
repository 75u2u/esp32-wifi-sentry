// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
#include "sentry/dot11.hpp"

#include "sentry/wep.hpp"

namespace sentry {

const char* to_string(Security s) {
    switch (s) {
        case Security::Open:
            return "OPEN";
        case Security::Wep:
            return "WEP";
        case Security::WpaTkip:
            return "WPA";
        case Security::Wpa2:
            return "WPA2";
        case Security::Wpa3:
            return "WPA3";
        case Security::Wpa2Wpa3:
            return "WPA2/WPA3";
        default:
            return "UNKNOWN";
    }
}

const char* to_string(MgmtSubtype s) {
    switch (s) {
        case MgmtSubtype::AssocRequest:
            return "AssocReq";
        case MgmtSubtype::AssocResponse:
            return "AssocResp";
        case MgmtSubtype::ReassocRequest:
            return "ReassocReq";
        case MgmtSubtype::ReassocResponse:
            return "ReassocResp";
        case MgmtSubtype::ProbeRequest:
            return "ProbeReq";
        case MgmtSubtype::ProbeResponse:
            return "ProbeResp";
        case MgmtSubtype::Beacon:
            return "Beacon";
        case MgmtSubtype::Atim:
            return "ATIM";
        case MgmtSubtype::Disassociation:
            return "Disassoc";
        case MgmtSubtype::Authentication:
            return "Auth";
        case MgmtSubtype::Deauthentication:
            return "Deauth";
        case MgmtSubtype::Action:
            return "Action";
        default:
            return "Unknown";
    }
}

namespace {

constexpr std::size_t kMacHeaderLen = 24;  // Non-QoS management header.

// Information-element IDs.
constexpr std::uint8_t kEidSsid = 0;
constexpr std::uint8_t kEidDsParamSet = 3;
constexpr std::uint8_t kEidRsn = 48;
constexpr std::uint8_t kEidVendor = 221;

inline std::uint16_t rd16(const std::uint8_t* p) {
    return static_cast<std::uint16_t>(p[0] | (p[1] << 8));
}

// Classify the RSN element body to tell WPA2 (PSK) from WPA3 (SAE) and the
// transition mode that advertises both. `body` points just past the EID+len,
// `len` is the element length.
Security classify_rsn(const std::uint8_t* body, std::size_t len) {
    // RSN layout: version(2) group-cipher(4) pairwise-count(2) pairwise[n*4]
    //             akm-count(2) akm[m*4] ...
    std::size_t off = 2;  // skip version
    if (off + 4 > len) return Security::Wpa2;
    off += 4;  // group cipher suite
    if (off + 2 > len) return Security::Wpa2;
    std::uint16_t pcount = rd16(body + off);
    off += 2;
    if (off + static_cast<std::size_t>(pcount) * 4 > len) return Security::Wpa2;
    off += static_cast<std::size_t>(pcount) * 4;  // pairwise cipher suites
    if (off + 2 > len) return Security::Wpa2;
    std::uint16_t acount = rd16(body + off);
    off += 2;

    bool has_sae = false;
    bool has_psk = false;
    for (std::uint16_t i = 0; i < acount; ++i) {
        if (off + 4 > len) break;
        // AKM suite: OUI 00-0F-AC, type in byte 3.
        if (body[off] == 0x00 && body[off + 1] == 0x0F && body[off + 2] == 0xAC) {
            std::uint8_t akm = body[off + 3];
            if (akm == 8 || akm == 9) has_sae = true;  // SAE / FT-SAE
            if (akm == 2 || akm == 6) has_psk = true;  // PSK / PSK-SHA256
        }
        off += 4;
    }
    if (has_sae && has_psk) return Security::Wpa2Wpa3;
    if (has_sae) return Security::Wpa3;
    return Security::Wpa2;
}

bool is_wpa_vendor(const std::uint8_t* body, std::size_t len) {
    // Microsoft WPA IE: OUI 00-50-F2, OUI-type 1.
    return len >= 4 && body[0] == 0x00 && body[1] == 0x50 && body[2] == 0xF2 &&
           body[3] == 0x01;
}

bool is_wps_vendor(const std::uint8_t* body, std::size_t len) {
    // Wi-Fi Simple Config (WPS): OUI 00-50-F2, OUI-type 4.
    return len >= 4 && body[0] == 0x00 && body[1] == 0x50 && body[2] == 0xF2 &&
           body[3] == 0x04;
}

// Parse an 802.11 data frame as a possible EAPOL-Key (4-way handshake) frame.
// This only *reads* the handshake message number and whether a PMKID KDE is
// present; it never extracts nonces, MICs, or the PMKID value itself. All of
// this is receive-side detection of a condition, not an attack.
void parse_eapol(const std::uint8_t* data, std::size_t len, std::uint8_t subtype,
                 ParsedFrame& f) {
    const std::uint8_t fc1 = data[1];
    const bool to_ds = (fc1 & 0x01) != 0;
    const bool from_ds = (fc1 & 0x02) != 0;

    std::size_t hdr = 24;
    if (to_ds && from_ds) hdr += 6;       // 4-address frame
    if ((subtype & 0x08) != 0) hdr += 2;  // QoS data carries a QoS Control field

    // LLC/SNAP (AA AA 03 00 00 00) + EtherType, then the 802.1X header.
    if (hdr + 8 > len) return;
    const std::uint8_t* s = data + hdr;
    if (!(s[0] == 0xAA && s[1] == 0xAA && s[2] == 0x03 && s[3] == 0x00 && s[4] == 0x00 &&
          s[5] == 0x00))
        return;
    if (!(s[6] == 0x88 && s[7] == 0x8E)) return;  // EtherType != 802.1X

    const std::size_t x = hdr + 8;  // start of the 802.1X header
    if (x + 5 > len) return;
    if (data[x + 1] != 0x03) return;  // 802.1X type != Key

    // EAPOL-Key: descriptorType(1) keyInfo(2, big-endian) ...
    if (x + 7 > len) return;
    const std::uint16_t key_info =
        static_cast<std::uint16_t>((data[x + 5] << 8) | data[x + 6]);
    const bool mic = (key_info & 0x0100) != 0;
    const bool ack = (key_info & 0x0080) != 0;
    const bool install = (key_info & 0x0040) != 0;
    const bool secure = (key_info & 0x0200) != 0;

    f.is_eapol = true;
    if (ack && !mic)
        f.eapol_msg = 1;
    else if (mic && ack && install)
        f.eapol_msg = 3;
    else if (mic && !ack && secure)
        f.eapol_msg = 4;
    else if (mic && !ack)
        f.eapol_msg = 2;

    // PMKID KDE presence in message 1 only. Key Data Length is at offset 97,
    // Key Data at 99 (from the 802.1X header start). We scan for the KDE
    // selector 00-0F-AC-04; we do NOT read the 16-byte PMKID that follows.
    if (f.eapol_msg == 1) {
        const std::size_t kdl_off = x + 97;
        if (kdl_off + 2 <= len) {
            const std::uint16_t kdl =
                static_cast<std::uint16_t>((data[kdl_off] << 8) | data[kdl_off + 1]);
            const std::size_t kd = x + 99;
            std::size_t end = kd + kdl;
            if (end > len) end = len;
            for (std::size_t i = kd; i + 4 <= end; ++i) {
                if (data[i] == 0x00 && data[i + 1] == 0x0F && data[i + 2] == 0xAC &&
                    data[i + 3] == 0x04) {
                    f.pmkid_present = true;
                    break;
                }
            }
        }
    }
}

}  // namespace

ParsedFrame parse(const std::uint8_t* data, std::size_t len) {
    ParsedFrame f;
    if (data == nullptr || len < kMacHeaderLen) return f;  // too short for a mgmt header

    const std::uint8_t fc0 = data[0];
    const std::uint8_t version = fc0 & 0x03;
    if (version != 0) return f;  // only 802.11 protocol version 0 exists

    f.type = static_cast<FrameType>((fc0 >> 2) & 0x03);
    const std::uint8_t subtype = (fc0 >> 4) & 0x0F;

    f.addr1 = MacAddr::from_bytes(data + 4);
    f.addr2 = MacAddr::from_bytes(data + 10);
    f.addr3 = MacAddr::from_bytes(data + 16);
    f.to_ds = (data[1] & 0x01) != 0;
    f.from_ds = (data[1] & 0x02) != 0;

    if (f.type != FrameType::Management) {
        f.subtype = MgmtSubtype::Unknown;
        // For data frames, try to recognise an EAPOL-Key (4-way handshake)
        // frame, and read the cleartext WEP IV if present. Everything else is
        // left undecoded.
        if (f.type == FrameType::Data) {
            parse_eapol(data, len, subtype, f);
            std::uint32_t iv = 0;
            if (wep_extract_iv(data, len, &iv)) {
                f.wep_encrypted = true;
                f.wep_iv = iv;
            }
        }
        f.valid = true;  // valid control/data frame
        return f;
    }

    f.subtype = static_cast<MgmtSubtype>(subtype);

    // Deauth / Disassoc: 2-byte reason code right after the header.
    if (f.subtype == MgmtSubtype::Deauthentication ||
        f.subtype == MgmtSubtype::Disassociation) {
        if (len >= kMacHeaderLen + 2) f.reason_code = rd16(data + kMacHeaderLen);
        f.valid = true;
        return f;
    }

    std::size_t off = kMacHeaderLen;

    if (f.subtype == MgmtSubtype::Beacon || f.subtype == MgmtSubtype::ProbeResponse ||
        f.subtype == MgmtSubtype::AssocResponse) {
        // Fixed body: Timestamp(8) BeaconInterval(2) CapabilityInfo(2).
        if (off + 12 > len) {
            f.valid = true;  // header parsed, body truncated
            return f;
        }
        std::uint16_t caps = rd16(data + off + 10);
        f.privacy_bit = (caps & 0x0010) != 0;
        off += 12;
    } else if (f.subtype == MgmtSubtype::ProbeRequest) {
        // No fixed fields; elements start immediately.
    } else {
        f.valid = true;  // other mgmt subtype, no body decode
        return f;
    }

    // Default security guess before scanning elements.
    Security sec = f.privacy_bit ? Security::Wep : Security::Open;
    bool saw_rsn = false;

    // Walk tagged information elements: [id(1)][len(1)][body(len)].
    while (off + 2 <= len) {
        std::uint8_t eid = data[off];
        std::uint8_t elen = data[off + 1];
        std::size_t body = off + 2;
        if (body + elen > len) break;  // truncated element -> stop safely

        switch (eid) {
            case kEidSsid: {
                f.has_ssid = true;
                f.ssid_len = elen;
                if (elen == 0) {
                    f.ssid_hidden = true;
                    f.ssid[0] = '\0';
                } else {
                    std::uint8_t n = elen > 32 ? 32 : elen;
                    for (std::uint8_t i = 0; i < n; ++i)
                        f.ssid[i] = static_cast<char>(data[body + i]);
                    f.ssid[n] = '\0';
                    // An all-NUL SSID of nonzero length is also "hidden".
                    bool all_nul = true;
                    for (std::uint8_t i = 0; i < n; ++i)
                        if (f.ssid[i] != '\0') {
                            all_nul = false;
                            break;
                        }
                    f.ssid_hidden = all_nul;
                }
                break;
            }
            case kEidDsParamSet:
                if (elen >= 1) f.channel = data[body];
                break;
            case kEidRsn:
                saw_rsn = true;
                sec = classify_rsn(data + body, elen);
                break;
            case kEidVendor:
                if (!saw_rsn && is_wpa_vendor(data + body, elen)) sec = Security::WpaTkip;
                if (is_wps_vendor(data + body, elen)) f.wps_present = true;
                break;
            default:
                break;
        }
        off = body + elen;
    }

    f.security = sec;
    f.valid = true;
    return f;
}

}  // namespace sentry
