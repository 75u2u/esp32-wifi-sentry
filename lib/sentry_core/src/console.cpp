// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
#include "sentry/console.hpp"

#include <cstdio>
#include <vector>

#include "sentry/sanitize.hpp"

namespace sentry {

namespace {

char lower(char c) {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

std::vector<std::string> split(const std::string& line) {
    std::vector<std::string> words;
    std::string cur;
    for (char c : line) {
        if (c == ' ' || c == '\t') {
            if (!cur.empty()) words.push_back(cur);
            cur.clear();
        } else {
            cur += lower(c);
        }
    }
    if (!cur.empty()) words.push_back(cur);
    return words;
}

// Parse a small decimal number in [lo, hi]. Only digits are accepted and at
// most 3 of them, so the value can never overflow (no atoi/strtol pitfalls:
// CERT ERR34-C, INT31-C).
bool parse_small(const std::string& s, std::uint32_t lo, std::uint32_t hi,
                 std::uint32_t& out) {
    if (s.empty() || s.size() > 3) return false;
    std::uint32_t v = 0;
    for (char c : s) {
        if (c < '0' || c > '9') return false;
        v = v * 10 + static_cast<std::uint32_t>(c - '0');
    }
    if (v < lo || v > hi) return false;
    out = v;
    return true;
}

bool parse_on_off(const std::string& s, bool& out) {
    if (s == "on") {
        out = true;
        return true;
    }
    if (s == "off") {
        out = false;
        return true;
    }
    return false;
}

// Count with optional argument, e.g. "aps" or "aps 5".
Command count_cmd(CmdKind kind, const std::vector<std::string>& w, std::uint32_t dflt) {
    Command c;
    c.kind = kind;
    c.number = dflt;
    if (w.size() == 1) return c;
    if (w.size() == 2 && parse_small(w[1], 1, 64, c.number)) return c;
    c.kind = CmdKind::BadArg;
    return c;
}

Command switch_cmd(CmdKind kind, const std::vector<std::string>& w) {
    Command c;
    c.kind = kind;
    if (w.size() == 2 && parse_on_off(w[1], c.on)) return c;
    c.kind = CmdKind::BadArg;
    return c;
}

Command plain(CmdKind kind, const std::vector<std::string>& w) {
    Command c;
    c.kind = w.size() == 1 ? kind : CmdKind::BadArg;
    return c;
}

std::string printable_ssid(const char* ssid, bool hidden) {
    if (hidden || ssid[0] == '\0') return "<hidden>";
    return sanitize_for_log(std::string(ssid), 32);
}

}  // namespace

Command parse_command(const std::string& line) {
    const std::vector<std::string> w = split(line);
    if (w.empty()) return Command{};
    const std::string& v = w[0];

    if (v == "help" || v == "?") return plain(CmdKind::Help, w);
    if (v == "status") return plain(CmdKind::Status, w);
    if (v == "scan") {
        Command c;
        c.kind = CmdKind::Scan;
        if (w.size() == 1 || (w.size() == 2 && w[1] == "passive")) return c;
        if (w.size() == 2 && w[1] == "active") {
            c.on = true;
            return c;
        }
        c.kind = CmdKind::BadArg;
        return c;
    }
    if (v == "aps") return count_cmd(CmdKind::Aps, w, 20);
    if (v == "alerts") return count_cmd(CmdKind::Alerts, w, 10);
    if (v == "probes") return plain(CmdKind::Probes, w);
    if (v == "ble") return plain(CmdKind::Ble, w);
    if (v == "clear") return plain(CmdKind::Clear, w);
    if (v == "hop") return switch_cmd(CmdKind::Hop, w);
    if (v == "watch") return switch_cmd(CmdKind::Watch, w);
    if (v == "ch") {
        Command c;
        c.kind = CmdKind::Channel;
        if (w.size() == 2 && parse_small(w[1], 1, 13, c.number)) return c;
        c.kind = CmdKind::BadArg;
        return c;
    }
    Command c;
    c.kind = CmdKind::Unknown;
    return c;
}

LineReader::Result LineReader::feed(char c) {
    if (c == '\r' || c == '\n') {
        if (overflow_) {
            overflow_ = false;
            buf_.clear();
            return Result::TooLong;
        }
        if (buf_.empty()) return Result::None;  // CRLF: ignore the second byte
        line_ = buf_;
        buf_.clear();
        return Result::Line;
    }
    if (c == '\b' || c == 0x7F) {  // backspace / DEL
        if (!buf_.empty() && !overflow_) buf_.pop_back();
        return Result::None;
    }
    const unsigned char u = static_cast<unsigned char>(c);
    if (u < 0x20 || u > 0x7E) return Result::None;  // drop control / non-ASCII
    if (overflow_) return Result::None;
    if (buf_.size() >= kMaxLine) {
        overflow_ = true;  // discard the rest of this line
        buf_.clear();
        return Result::None;
    }
    buf_ += c;
    return Result::None;
}

const char* console_help() {
    return "Commands (no attack frames; only 'scan active' transmits):\n"
           "  help            this list\n"
           "  status          receiver status\n"
           "  scan            passive scan of all channels, then list (receive only)\n"
           "  scan active     active scan: sends Probe Requests like any phone\n"
           "  aps [n]         access points heard, strongest first (default 20)\n"
           "  alerts [n]      latest alerts (default 10)\n"
           "  probes          network names nearby devices are looking for\n"
           "  ble             Bluetooth LE devices heard\n"
           "  ch <1-13>       listen on one channel (stops hopping)\n"
           "  hop on|off      channel hopping 1 -> 6 -> 11\n"
           "  watch on|off    periodic [status] line\n"
           "  clear           forget APs, probes and alerts\n";
}

std::string format_ap_header() {
    return "BSSID              CH  RSSI  SECURITY   WPS  SSID";
}

std::string format_ap(const ApEntry& e) {
    char mac[18] = {0};
    e.bssid.to_string(mac);
    char head[64];
    std::snprintf(head, sizeof(head), "%-17s  %2u  %4d  %-9s  %-3s  ", mac,
                  static_cast<unsigned>(e.channel), static_cast<int>(e.rssi),
                  to_string(e.security), e.wps ? "yes" : "-");
    return std::string(head) + printable_ssid(e.ssid, e.hidden);
}

std::string format_probe(const ProbeEntry& e) {
    char head[16];
    std::snprintf(head, sizeof(head), "%5lu  ", static_cast<unsigned long>(e.count));
    return std::string(head) + printable_ssid(e.ssid, false);
}

std::string format_alert(const Alert& a) {
    char head[32];
    std::snprintf(head, sizeof(head), "#%-4lu [%s] ", static_cast<unsigned long>(a.id),
                  to_string(a.severity));
    // Alert messages are built by the detectors from sanitized parts; strip
    // control characters once more so nothing can reach the terminal raw.
    return std::string(head) + sanitize_for_log(a.message, 120);
}

}  // namespace sentry
