// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
#include <vector>

#include "sentry/pcap.hpp"
#include "support/check.hpp"

using namespace sentry;

namespace {
class MemSink : public ByteSink {
   public:
    std::vector<std::uint8_t> buf;
    bool fail_after = false;
    std::size_t budget = 0;

    bool write(const std::uint8_t* p, std::size_t n) override {
        if (fail_after) {
            if (budget == 0) return false;
            if (n > budget) return false;
            budget -= n;
        }
        buf.insert(buf.end(), p, p + n);
        return true;
    }
};

std::uint32_t rd32(const std::vector<std::uint8_t>& b, std::size_t off) {
    return b[off] | (b[off + 1] << 8) | (b[off + 2] << 16) |
           (static_cast<std::uint32_t>(b[off + 3]) << 24);
}
}  // namespace

TEST_CASE(pcap_global_header) {
    MemSink s;
    PcapWriter w(s, kLinkTypeIeee80211, 2324);
    CHECK(w.write_global_header());
    CHECK_EQ(s.buf.size(), static_cast<std::size_t>(24));
    CHECK_EQ(rd32(s.buf, 0), 0xA1B2C3D4u);             // magic
    CHECK_EQ(s.buf[4], static_cast<std::uint8_t>(2));  // major LSB
    CHECK_EQ(rd32(s.buf, 20), 105u);                   // link type
}

TEST_CASE(pcap_packet_record) {
    MemSink s;
    PcapWriter w(s);
    w.write_global_header();
    const std::uint8_t frame[5] = {0x80, 0x00, 0x11, 0x22, 0x33};
    CHECK(w.write_packet(frame, sizeof(frame), 0x01020304, 0x0A0B0C0D));
    CHECK_EQ(w.packets_written(), static_cast<std::size_t>(1));
    // Record header starts at offset 24: ts_sec, ts_usec, incl, orig.
    CHECK_EQ(rd32(s.buf, 24), 0x01020304u);
    CHECK_EQ(rd32(s.buf, 28), 0x0A0B0C0Du);
    CHECK_EQ(rd32(s.buf, 32), 5u);  // incl_len
    CHECK_EQ(rd32(s.buf, 36), 5u);  // orig_len
    CHECK_EQ(s.buf.size(), static_cast<std::size_t>(24 + 16 + 5));
    CHECK_EQ(s.buf[40], static_cast<std::uint8_t>(0x80));
}

TEST_CASE(pcap_snaplen_clips_incl_len_but_keeps_orig) {
    MemSink s;
    PcapWriter w(s, kLinkTypeIeee80211, /*snaplen=*/4);
    w.write_global_header();
    const std::uint8_t frame[10] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10};
    CHECK(w.write_packet(frame, sizeof(frame), 1, 2));
    CHECK_EQ(rd32(s.buf, 32), 4u);   // incl clipped to snaplen
    CHECK_EQ(rd32(s.buf, 36), 10u);  // orig preserved
    CHECK_EQ(s.buf.size(), static_cast<std::size_t>(24 + 16 + 4));
}

TEST_CASE(pcap_stops_on_sink_failure) {
    MemSink s;
    s.fail_after = true;
    s.budget = 10;  // enough for part of the global header only
    PcapWriter w(s);
    CHECK(!w.write_global_header());
    const std::uint8_t frame[2] = {1, 2};
    CHECK(!w.write_packet(frame, sizeof(frame), 0, 0));  // stays failed
}
