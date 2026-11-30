// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
#include "sentry/sanitize.hpp"

namespace sentry {

namespace {
// Length of the UTF-8 sequence that starts with lead byte `c`, or 1 if `c`
// is not a valid lead byte (we then treat it as a single opaque byte).
std::size_t utf8_seq_len(unsigned char c) {
    if (c < 0x80) return 1;
    if ((c & 0xE0) == 0xC0) return 2;
    if ((c & 0xF0) == 0xE0) return 3;
    if ((c & 0xF8) == 0xF0) return 4;
    return 1;
}
}  // namespace

std::string html_escape(const std::string& in) {
    std::string out;
    out.reserve(in.size() + 16);
    for (unsigned char c : in) {
        switch (c) {
            case '&':
                out += "&amp;";
                break;
            case '<':
                out += "&lt;";
                break;
            case '>':
                out += "&gt;";
                break;
            case '"':
                out += "&quot;";
                break;
            case '\'':
                out += "&#x27;";
                break;
            default:
                if (c < 0x20 || c == 0x7F) {
                    out += "\xEF\xBF\xBD";  // U+FFFD REPLACEMENT CHARACTER
                } else {
                    out += static_cast<char>(c);
                }
        }
    }
    return out;
}

std::string sanitize_for_log(const std::string& ssid, std::size_t max_len) {
    std::string out;
    out.reserve(ssid.size());
    std::size_t i = 0;
    while (i < ssid.size() && out.size() < max_len) {
        unsigned char c = static_cast<unsigned char>(ssid[i]);
        std::size_t seq = utf8_seq_len(c);
        if (seq == 1) {
            if (c < 0x20 || c == 0x7F) {
                out += '.';
            } else {
                out += static_cast<char>(c);
            }
            ++i;
        } else {
            // Multibyte: keep it whole only if it fully fits in both the input
            // and the remaining budget; otherwise stop on the boundary.
            if (i + seq > ssid.size()) break;
            if (out.size() + seq > max_len) break;
            for (std::size_t k = 0; k < seq; ++k) out += ssid[i + k];
            i += seq;
        }
    }
    return out;
}

}  // namespace sentry
