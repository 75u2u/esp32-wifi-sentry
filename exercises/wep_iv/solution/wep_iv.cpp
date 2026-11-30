// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
//
// Reference solution for the WEP IV observation exercise. Mirrors
// lib/sentry_core/src/wep.cpp. Receive-only: reads the cleartext IV and counts
// reuse; no decryption, no key recovery. Build with -DUSE_SOLUTION=ON to check.
#include "wep_iv.hpp"

namespace lab {

bool extract_wep_iv(const std::uint8_t* data, std::size_t len, std::uint32_t* iv) {
    if (data == nullptr || iv == nullptr) return false;  // EXP34-C
    if (len < 24) return false;                          // ARR30-C

    const std::uint8_t fc0 = data[0];
    if (((fc0 >> 2) & 0x03) != 0x02) return false;  // not a Data frame

    const std::uint8_t fc1 = data[1];
    if ((fc1 & 0x40) == 0) return false;  // Protected bit not set

    std::size_t hdr = 24;
    if ((fc1 & 0x03) == 0x03) hdr += 6;  // 4-address frame
    if ((fc0 & 0x80) != 0) hdr += 2;     // QoS Control present

    if (hdr + 4 > len) return false;          // ARR30-C
    if ((data[hdr + 3] & 0x20) != 0) return false;  // Ext IV -> not classic WEP

    *iv = static_cast<std::uint32_t>(data[hdr]) |              // INT30-C: unsigned
          (static_cast<std::uint32_t>(data[hdr + 1]) << 8) |
          (static_cast<std::uint32_t>(data[hdr + 2]) << 16);
    return true;
}

IvTracker::IvTracker(std::size_t capacity) : cap_(capacity == 0 ? 1 : capacity) {
    ring_.resize(cap_);
}

bool IvTracker::record(std::uint32_t iv) {
    for (std::size_t i = 0; i < count_; ++i) {
        if (ring_[i] == iv) return true;
    }
    ring_[head_] = iv;
    head_ = (head_ + 1) % cap_;
    if (count_ < cap_) ++count_;
    return false;
}

}  // namespace lab
