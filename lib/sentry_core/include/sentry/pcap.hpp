// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
//
// Minimal libpcap-format writer for captured 802.11 frames.
//
// The writer is agnostic to where bytes go: it pushes them to a ByteSink,
// which on the device is backed by a LittleFS file and in tests is backed by
// an in-memory vector. This keeps the on-wire format fully unit-testable
// without a filesystem.
#ifndef SENTRY_PCAP_HPP
#define SENTRY_PCAP_HPP

#include <cstddef>
#include <cstdint>

namespace sentry {

/// Abstract byte destination. Implementations must append `n` bytes from `p`.
/// Return false on write failure (e.g. storage full); the writer will stop.
class ByteSink {
   public:
    virtual ~ByteSink() = default;
    virtual bool write(const std::uint8_t* p, std::size_t n) = 0;
};

/// libpcap global-header link type for raw 802.11 with no radiotap.
constexpr std::uint32_t kLinkTypeIeee80211 = 105;
/// libpcap link type when each record is prefixed with a radiotap header.
constexpr std::uint32_t kLinkTypeIeee80211Radiotap = 127;

class PcapWriter {
   public:
    /// @param sink      Destination for all output; must outlive the writer.
    /// @param link_type One of the kLinkType* constants.
    /// @param snaplen   Max bytes stored per packet (longer frames are clipped).
    explicit PcapWriter(ByteSink& sink, std::uint32_t link_type = kLinkTypeIeee80211,
                        std::uint32_t snaplen = 2324);

    /// Emit the 24-byte global header. Call once before any packet.
    bool write_global_header();

    /// Append one captured frame.
    /// @param data      Frame bytes.
    /// @param len       Original on-air length (orig_len in the record header).
    /// @param ts_sec    Capture time, seconds.
    /// @param ts_usec   Capture time, microseconds part.
    bool write_packet(const std::uint8_t* data, std::size_t len, std::uint32_t ts_sec,
                      std::uint32_t ts_usec);

    std::size_t packets_written() const { return packets_; }
    std::size_t bytes_written() const { return bytes_; }

   private:
    bool put_u32(std::uint32_t v);
    bool put_u16(std::uint16_t v);

    ByteSink& sink_;
    std::uint32_t link_type_;
    std::uint32_t snaplen_;
    std::size_t packets_ = 0;
    std::size_t bytes_ = 0;
    bool failed_ = false;
};

}  // namespace sentry

#endif  // SENTRY_PCAP_HPP
