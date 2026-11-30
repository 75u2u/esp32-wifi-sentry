// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
#include "sentry/dot11.hpp"
#include "sentry/wep.hpp"
#include "support/check.hpp"
#include "support/frame_builder.hpp"

using namespace sentry;
using namespace sentrytest;

static const std::uint8_t kBssid[6] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55};
static const std::uint8_t kSta[6] = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE};

TEST_CASE(wep_iv_extracted) {
    Bytes b = wep_data(kBssid, kSta, 0x2A7F1C);
    std::uint32_t iv = 0;
    CHECK(wep_extract_iv(b.data(), b.size(), &iv));
    CHECK_EQ(iv, 0x2A7F1Cu);
}

TEST_CASE(wep_iv_via_parse) {
    Bytes b = wep_data(kBssid, kSta, 0x010203);
    ParsedFrame f = parse(b.data(), b.size());
    CHECK(f.valid);
    CHECK(f.wep_encrypted);
    CHECK_EQ(f.wep_iv, 0x010203u);
}

TEST_CASE(wep_rejects_non_protected_and_short) {
    // A normal (unprotected) data frame must not be taken as WEP.
    Bytes b = wep_data(kBssid, kSta, 0x111111);
    b[1] &= ~0x40;  // clear Protected bit
    std::uint32_t iv = 0;
    CHECK(!wep_extract_iv(b.data(), b.size(), &iv));

    std::uint8_t tiny[10] = {0x08, 0x42, 0, 0, 0, 0, 0, 0, 0, 0};
    CHECK(!wep_extract_iv(tiny, sizeof(tiny), &iv));
}

TEST_CASE(wep_rejects_extended_iv) {
    // Ext IV bit set (TKIP/CCMP) -> not classic WEP, no 3-byte IV.
    Bytes b = wep_data(kBssid, kSta, 0x222222);
    // Key ID byte is right after the 3 IV bytes, past the 24-byte header.
    b[24 + 3] |= 0x20;
    std::uint32_t iv = 0;
    CHECK(!wep_extract_iv(b.data(), b.size(), &iv));
}

TEST_CASE(wep_tracker_detects_reuse) {
    WepIvTracker t(8);
    CHECK(!t.record(1));
    CHECK(!t.record(2));
    CHECK(!t.record(3));
    CHECK(t.record(2));  // reuse
    CHECK(!t.record(4));
}

TEST_CASE(wep_tracker_bounded_forgets_oldest) {
    WepIvTracker t(2);
    CHECK(!t.record(10));
    CHECK(!t.record(20));
    CHECK(!t.record(30));  // evicts 10
    CHECK(!t.record(10));  // 10 was forgotten -> not reuse
    CHECK(t.record(30));   // 30 still retained
    CHECK_EQ(t.capacity(), static_cast<std::size_t>(2));
}
