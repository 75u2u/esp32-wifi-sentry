// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
#include "sentry/mac.hpp"
#include "support/check.hpp"

using namespace sentry;

TEST_CASE(mac_format) {
    std::uint8_t raw[6] = {0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x0A};
    MacAddr m = MacAddr::from_bytes(raw);
    char buf[18];
    std::size_t n = m.to_string(buf);
    CHECK_EQ(n, static_cast<std::size_t>(17));
    CHECK_EQ(std::string(buf), std::string("de:ad:be:ef:01:0a"));
}

TEST_CASE(mac_flags) {
    std::uint8_t bcast[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    CHECK(MacAddr::from_bytes(bcast).is_broadcast());
    CHECK(MacAddr::from_bytes(bcast).is_multicast());

    std::uint8_t zero[6] = {0, 0, 0, 0, 0, 0};
    CHECK(MacAddr::from_bytes(zero).is_zero());

    std::uint8_t rnd[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
    CHECK(MacAddr::from_bytes(rnd).is_locally_administered());

    std::uint8_t global[6] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55};
    CHECK(!MacAddr::from_bytes(global).is_locally_administered());
}

TEST_CASE(mac_equality_and_order) {
    std::uint8_t a[6] = {1, 2, 3, 4, 5, 6};
    std::uint8_t b[6] = {1, 2, 3, 4, 5, 7};
    CHECK(MacAddr::from_bytes(a) == MacAddr::from_bytes(a));
    CHECK(MacAddr::from_bytes(a) != MacAddr::from_bytes(b));
    CHECK(MacAddr::from_bytes(a) < MacAddr::from_bytes(b));
}
