// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
#include "sentry/wep.hpp"

namespace sentry {

bool wep_extract_iv(const std::uint8_t* data, std::size_t len, std::uint32_t* iv) {
    if (data == nullptr || iv == nullptr) return false;
    if (len < 24) return false;  // shorter than a MAC header

    // Must be a Data frame (type bits 2-3 == 2).
    const std::uint8_t fc0 = data[0];
    if (((fc0 >> 2) & 0x03) != 0x02) return false;

    // Must have the Protected (WEP/privacy) bit set.
    const std::uint8_t fc1 = data[1];
    if ((fc1 & 0x40) == 0) return false;

    // Header length depends on the DS bits (4-address) and QoS subtype.
    std::size_t hdr = 24;
    if ((fc1 & 0x03) == 0x03) hdr += 6;  // ToDS && FromDS -> addr4 present
    if ((fc0 & 0x80) != 0) hdr += 2;     // QoS data subtype -> QoS Control

    // WEP parameters: IV(3) + Key ID(1). Bounds-check before reading.
    if (hdr + 4 > len) return false;

    // The Key ID byte's bit 0x20 is the Extended IV flag: set for TKIP/CCMP
    // (8-byte IV), clear for classic WEP. Only classic WEP has a 3-byte IV.
    if ((data[hdr + 3] & 0x20) != 0) return false;

    // 24-bit IV, little-endian. Unsigned throughout (CERT C INT30-C).
    *iv = static_cast<std::uint32_t>(data[hdr]) |
          (static_cast<std::uint32_t>(data[hdr + 1]) << 8) |
          (static_cast<std::uint32_t>(data[hdr + 2]) << 16);
    return true;
}

WepIvTracker::WepIvTracker(std::size_t capacity) : cap_(capacity == 0 ? 1 : capacity) {
    ring_.resize(cap_);
}

bool WepIvTracker::record(std::uint32_t iv) {
    for (std::size_t i = 0; i < count_; ++i) {
        if (ring_[i] == iv) return true;  // reuse within the retained window
    }
    ring_[head_] = iv;
    head_ = (head_ + 1) % cap_;
    if (count_ < cap_) ++count_;
    return false;
}

void WepIvTracker::reset() {
    head_ = 0;
    count_ = 0;
}

}  // namespace sentry
