// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
#include "sentry/mac.hpp"

namespace sentry {

namespace {
inline char hex_nibble(std::uint8_t v) {
    return static_cast<char>(v < 10 ? '0' + v : 'a' + (v - 10));
}
}  // namespace

std::size_t MacAddr::to_string(char* out) const {
    std::size_t n = 0;
    for (std::size_t i = 0; i < 6; ++i) {
        out[n++] = hex_nibble(octets[i] >> 4);
        out[n++] = hex_nibble(octets[i] & 0x0F);
        if (i != 5) out[n++] = ':';
    }
    out[n] = '\0';
    return n;
}

}  // namespace sentry
