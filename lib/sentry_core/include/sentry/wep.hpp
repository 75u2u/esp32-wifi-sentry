// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
//
// WEP IV *observation* (not decryption, not key recovery).
//
// A WEP-encrypted data frame carries a 24-bit Initialization Vector in the
// CLEAR at the start of its frame body. Reading that cleartext field lets us
// show *why* WEP is weak: the 24-bit IV space is tiny, so IVs repeat, and a
// repeated IV means a reused RC4 keystream. We only read and count IVs; we
// never decrypt a frame or try to recover the WEP key.
#ifndef SENTRY_WEP_HPP
#define SENTRY_WEP_HPP

#include <cstddef>
#include <cstdint>
#include <vector>

namespace sentry {

/// Extract the 24-bit WEP IV from a received 802.11 data frame.
///
/// @param data  Frame bytes (MAC header first).
/// @param len   Number of valid bytes at @p data.
/// @param iv    Out: the 24-bit IV on success.
/// @returns true only if the frame is a WEP-encrypted data frame and the IV
///          was read within bounds; false otherwise.
///
/// Receive-only: this reads the cleartext IV field and performs no decryption.
bool wep_extract_iv(const std::uint8_t* data, std::size_t len, std::uint32_t* iv);

/// Bounded tracker of recently-seen IVs for one access point. `record()`
/// returns true when the IV was already seen within the retained window -- that
/// is IV reuse, the property that makes WEP breakable. Memory is capped: the
/// oldest IV is overwritten once capacity is reached.
class WepIvTracker {
   public:
    explicit WepIvTracker(std::size_t capacity = 256);

    /// Record an IV; returns true if it is a reuse of a retained IV.
    bool record(std::uint32_t iv);

    void reset();
    std::size_t size() const { return count_; }
    std::size_t capacity() const { return cap_; }

   private:
    std::vector<std::uint32_t> ring_;
    std::size_t head_ = 0;
    std::size_t count_ = 0;
    std::size_t cap_;
};

}  // namespace sentry

#endif  // SENTRY_WEP_HPP
