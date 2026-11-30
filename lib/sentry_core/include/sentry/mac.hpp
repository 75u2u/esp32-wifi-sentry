// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
#ifndef SENTRY_MAC_HPP
#define SENTRY_MAC_HPP

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>

namespace sentry {

/// A 48-bit IEEE 802 MAC address.
///
/// This type is intentionally free of any Arduino / ESP-IDF dependency so it
/// can be unit tested on a host compiler. It is a value type: cheap to copy,
/// comparable, and hashable for use as a map key.
struct MacAddr {
    std::array<std::uint8_t, 6> octets{};

    constexpr MacAddr() = default;

    constexpr explicit MacAddr(const std::array<std::uint8_t, 6>& o) : octets(o) {}

    /// Construct from a raw 6-byte buffer. The caller guarantees at least
    /// 6 readable bytes; no bounds checking is performed on purpose because
    /// this sits on the packet hot path.
    static MacAddr from_bytes(const std::uint8_t* p) {
        MacAddr m;
        for (std::size_t i = 0; i < 6; ++i) m.octets[i] = p[i];
        return m;
    }

    bool operator==(const MacAddr& o) const { return octets == o.octets; }
    bool operator!=(const MacAddr& o) const { return octets != o.octets; }
    bool operator<(const MacAddr& o) const { return octets < o.octets; }

    bool is_broadcast() const {
        for (auto b : octets)
            if (b != 0xFF) return false;
        return true;
    }

    bool is_zero() const {
        for (auto b : octets)
            if (b != 0x00) return false;
        return true;
    }

    /// The locally-administered bit (bit 1 of the first octet). Modern phones
    /// set this while probing because the MAC is randomised.
    bool is_locally_administered() const { return (octets[0] & 0x02) != 0; }

    bool is_multicast() const { return (octets[0] & 0x01) != 0; }

    /// Format as "aa:bb:cc:dd:ee:ff" into `out`. `out` must hold at least
    /// 18 bytes. Returns the number of characters written (always 17).
    std::size_t to_string(char* out) const;
};

static_assert(sizeof(MacAddr) == 6, "MacAddr must be exactly 6 bytes");

}  // namespace sentry

namespace std {
template <>
struct hash<sentry::MacAddr> {
    std::size_t operator()(const sentry::MacAddr& m) const noexcept {
        // FNV-1a over 6 octets.
        std::size_t h = 1469598103934665603ULL;
        for (auto b : m.octets) {
            h ^= b;
            h *= 1099511628211ULL;
        }
        return h;
    }
};
}  // namespace std

#endif  // SENTRY_MAC_HPP
