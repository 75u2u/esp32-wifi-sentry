// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
#include "sentry/pcap.hpp"

namespace sentry {

namespace {
constexpr std::uint32_t kPcapMagic = 0xA1B2C3D4;  // microsecond resolution
constexpr std::uint16_t kVersionMajor = 2;
constexpr std::uint16_t kVersionMinor = 4;
}  // namespace

PcapWriter::PcapWriter(ByteSink& sink, std::uint32_t link_type, std::uint32_t snaplen)
    : sink_(sink), link_type_(link_type), snaplen_(snaplen) {}

bool PcapWriter::put_u32(std::uint32_t v) {
    const std::uint8_t b[4] = {
        static_cast<std::uint8_t>(v & 0xFF),
        static_cast<std::uint8_t>((v >> 8) & 0xFF),
        static_cast<std::uint8_t>((v >> 16) & 0xFF),
        static_cast<std::uint8_t>((v >> 24) & 0xFF),
    };
    if (!sink_.write(b, 4)) {
        failed_ = true;
        return false;
    }
    bytes_ += 4;
    return true;
}

bool PcapWriter::put_u16(std::uint16_t v) {
    const std::uint8_t b[2] = {
        static_cast<std::uint8_t>(v & 0xFF),
        static_cast<std::uint8_t>((v >> 8) & 0xFF),
    };
    if (!sink_.write(b, 2)) {
        failed_ = true;
        return false;
    }
    bytes_ += 2;
    return true;
}

bool PcapWriter::write_global_header() {
    if (failed_) return false;
    // Classic pcap global header, little-endian.
    return put_u32(kPcapMagic) && put_u16(kVersionMajor) && put_u16(kVersionMinor) &&
           put_u32(0) /* thiszone */ && put_u32(0) /* sigfigs  */ && put_u32(snaplen_) &&
           put_u32(link_type_);
}

bool PcapWriter::write_packet(const std::uint8_t* data, std::size_t len,
                              std::uint32_t ts_sec, std::uint32_t ts_usec) {
    if (failed_ || data == nullptr) return false;

    std::uint32_t orig_len = static_cast<std::uint32_t>(len);
    std::uint32_t incl_len = orig_len < snaplen_ ? orig_len : snaplen_;

    if (!put_u32(ts_sec) || !put_u32(ts_usec) || !put_u32(incl_len) ||
        !put_u32(orig_len)) {
        return false;
    }
    if (incl_len > 0) {
        if (!sink_.write(data, incl_len)) {
            failed_ = true;
            return false;
        }
        bytes_ += incl_len;
    }
    ++packets_;
    return true;
}

}  // namespace sentry
