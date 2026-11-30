// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
//
// Run YOUR analyzer over a capture and watch WEP IV reuse appear. Reads a pcap
// (linktype 105, IEEE 802.11) with a tiny built-in parser -- no libpcap needed,
// so it builds the same on Windows/macOS/Linux. Receive-only observation: it
// reads the cleartext IV field and counts reuse; it never decrypts anything.
//
//   ./wep_iv_observe sample/wep_sample.pcap
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

#include "wep_iv.hpp"

namespace {

// Minimal pcap reader. Returns false on any malformed/short input rather than
// trusting the file -- the capture is untrusted input, same as a live frame.
bool read_u32(std::FILE* f, bool be, std::uint32_t* out) {
    std::uint8_t b[4];
    if (std::fread(b, 1, 4, f) != 4) return false;
    *out = be ? (static_cast<std::uint32_t>(b[0]) << 24 | b[1] << 16 | b[2] << 8 | b[3])
              : (static_cast<std::uint32_t>(b[3]) << 24 | b[2] << 16 | b[1] << 8 | b[0]);
    return true;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "usage: %s <capture.pcap>\n", argv[0]);
        return 2;
    }
    std::FILE* f = std::fopen(argv[1], "rb");
    if (f == nullptr) {
        std::fprintf(stderr, "cannot open %s\n", argv[1]);
        return 2;
    }

    std::uint8_t magic[4];
    if (std::fread(magic, 1, 4, f) != 4) {
        std::fprintf(stderr, "not a pcap file\n");
        std::fclose(f);
        return 2;
    }
    const bool be = (magic[0] == 0xA1 && magic[1] == 0xB2);
    const bool le = (magic[0] == 0xD4 && magic[1] == 0xC3);
    if (!be && !le) {
        std::fprintf(stderr, "unsupported pcap magic (need microsecond pcap)\n");
        std::fclose(f);
        return 2;
    }
    // Skip the rest of the 24-byte global header; check the link type (last u32).
    std::uint8_t rest[20];
    if (std::fread(rest, 1, 20, f) != 20) {
        std::fclose(f);
        return 2;
    }
    const std::uint32_t linktype = be ? (static_cast<std::uint32_t>(rest[16]) << 24 |
                                         rest[17] << 16 | rest[18] << 8 | rest[19])
                                      : (static_cast<std::uint32_t>(rest[19]) << 24 |
                                         rest[18] << 16 | rest[17] << 8 | rest[16]);
    if (linktype != 105) {
        std::fprintf(stderr,
                     "linktype %u is not IEEE 802.11 (105). Capture with a radiotap-free\n"
                     "802.11 link type, or strip the radiotap header first.\n",
                     linktype);
        std::fclose(f);
        return 2;
    }

    lab::IvTracker tracker(4096);
    std::uint32_t frames = 0, wep = 0, reuse = 0;
    std::vector<std::uint8_t> buf;

    std::uint32_t ts_sec, ts_usec, incl_len, orig_len;
    while (read_u32(f, be, &ts_sec) && read_u32(f, be, &ts_usec) &&
           read_u32(f, be, &incl_len) && read_u32(f, be, &orig_len)) {
        (void)ts_sec;
        (void)ts_usec;
        (void)orig_len;
        if (incl_len > 65535) break;  // sanity
        buf.resize(incl_len);
        if (incl_len != 0 && std::fread(buf.data(), 1, incl_len, f) != incl_len) break;
        ++frames;

        std::uint32_t iv = 0;
        if (lab::extract_wep_iv(buf.data(), buf.size(), &iv)) {
            ++wep;
            const bool seen = tracker.record(iv);
            if (seen) {
                ++reuse;
                std::printf("  frame %-4u  IV=0x%06X  <-- REUSE\n", frames, iv);
            } else {
                std::printf("  frame %-4u  IV=0x%06X\n", frames, iv);
            }
        }
    }
    std::fclose(f);

    std::printf("\n%u frames read, %u WEP frames, %u IV reuse events.\n", frames, wep, reuse);
    if (wep == 0) {
        std::printf("No WEP frames found. (A modern WPA2/WPA3 capture has none -- "
                    "that is the point: WEP is gone for a reason.)\n"
                    "If this was sample/wep_sample.pcap, your extract_wep_iv() is not "
                    "finished yet: run wep_iv_test.\n");
    } else if (reuse > 0) {
        std::printf("IV reuse observed: the same keystream is reused. This is why WEP is "
                    "breakable. Use WPA2-CCMP or WPA3.\n");
    }
    return 0;
}
