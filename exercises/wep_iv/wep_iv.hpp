// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
//
// Hands-on exercise interface. You implement these two things in wep_iv.cpp and
// make wep_iv_test pass. This is receive-only IV *observation*: you read the
// cleartext WEP IV and count reuse. You never decrypt a frame or recover a key.
#ifndef LAB_WEP_IV_HPP
#define LAB_WEP_IV_HPP

#include <cstddef>
#include <cstdint>
#include <vector>

namespace lab {

/// Read the 24-bit WEP IV from a received 802.11 data frame.
///
/// @param data  Frame bytes, MAC header first.
/// @param len   Number of valid bytes at @p data.
/// @param iv    Out: the 24-bit IV, set only on success.
/// @returns true only for a WEP-encrypted data frame whose IV fits in @p len.
bool extract_wep_iv(const std::uint8_t* data, std::size_t len, std::uint32_t* iv);

/// Bounded "have I seen this IV recently?" tracker. record() returns true when
/// the IV was already seen within the retained window (= IV reuse).
class IvTracker {
   public:
    explicit IvTracker(std::size_t capacity = 256);
    bool record(std::uint32_t iv);
    std::size_t size() const { return count_; }
    std::size_t capacity() const { return cap_; }

   private:
    std::vector<std::uint32_t> ring_;
    std::size_t head_ = 0;
    std::size_t count_ = 0;
    std::size_t cap_;
};

}  // namespace lab

#endif  // LAB_WEP_IV_HPP
