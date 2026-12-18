// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
#include <string>

#include "sentry/ap_table.hpp"
#include "sentry/console.hpp"
#include "sentry/dot11.hpp"
#include "support/check.hpp"
#include "support/frame_builder.hpp"

using namespace sentry;
using namespace sentrytest;

namespace {
const std::uint8_t BSS_A[6] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x0A};
const std::uint8_t BSS_B[6] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x0B};
const std::uint8_t STA1[6] = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01};

ParsedFrame pf(const Bytes& b) {
    return parse(b.data(), b.size());
}

LineReader::Result feed_all(LineReader& r, const std::string& s) {
    LineReader::Result last = LineReader::Result::None;
    for (char c : s) {
        LineReader::Result x = r.feed(c);
        if (x != LineReader::Result::None) last = x;
    }
    return last;
}
}  // namespace

// --- parse_command -----------------------------------------------------------

TEST_CASE(console_parses_basic_commands) {
    CHECK(parse_command("help").kind == CmdKind::Help);
    CHECK(parse_command("?").kind == CmdKind::Help);
    CHECK(parse_command("  STATUS ").kind == CmdKind::Status);
    CHECK(parse_command("").kind == CmdKind::Empty);
    CHECK(parse_command("deauth").kind == CmdKind::Unknown);
}

TEST_CASE(console_count_argument) {
    Command c = parse_command("aps");
    CHECK(c.kind == CmdKind::Aps);
    CHECK_EQ(c.number, 20u);
    c = parse_command("aps 5");
    CHECK(c.kind == CmdKind::Aps);
    CHECK_EQ(c.number, 5u);
    CHECK(parse_command("aps 0").kind == CmdKind::BadArg);
    CHECK(parse_command("aps 65").kind == CmdKind::BadArg);
    CHECK(parse_command("aps -1").kind == CmdKind::BadArg);
    CHECK(parse_command("aps 5x").kind == CmdKind::BadArg);
}

TEST_CASE(console_channel_range_and_overflow) {
    Command c = parse_command("ch 11");
    CHECK(c.kind == CmdKind::Channel);
    CHECK_EQ(c.number, 11u);
    CHECK(parse_command("ch 0").kind == CmdKind::BadArg);
    CHECK(parse_command("ch 14").kind == CmdKind::BadArg);
    CHECK(parse_command("ch").kind == CmdKind::BadArg);
    // Would wrap a 32-bit integer if parsed naively; must be rejected.
    CHECK(parse_command("ch 4294967302").kind == CmdKind::BadArg);
}

TEST_CASE(console_on_off) {
    Command c = parse_command("hop off");
    CHECK(c.kind == CmdKind::Hop);
    CHECK(!c.on);
    CHECK(parse_command("watch ON").on);
    CHECK(parse_command("watch maybe").kind == CmdKind::BadArg);
}

// --- LineReader ---------------------------------------------------------------

TEST_CASE(line_reader_crlf_and_backspace) {
    LineReader r;
    CHECK(feed_all(r, "apx\bs\r\n") == LineReader::Result::Line);
    CHECK_EQ(r.line(), std::string("aps"));
}

TEST_CASE(line_reader_drops_control_chars) {
    LineReader r;
    CHECK(feed_all(r, "st\x1b[2Jatus\n") == LineReader::Result::Line);
    // ESC is dropped; the printable rest of the sequence stays as typed.
    CHECK_EQ(r.line(), std::string("st[2Jatus"));
}

TEST_CASE(line_reader_rejects_overlong_line_whole) {
    LineReader r;
    std::string longline(LineReader::kMaxLine + 10, 'a');
    CHECK(feed_all(r, longline + "\n") == LineReader::Result::TooLong);
    // The next line is read normally; nothing from the long line leaks in.
    CHECK(feed_all(r, "help\n") == LineReader::Result::Line);
    CHECK_EQ(r.line(), std::string("help"));
}

// --- ApTable / ProbeLog -------------------------------------------------------

TEST_CASE(ap_table_records_and_sorts) {
    ApTable t;
    BeaconOpts a;
    a.ssid = "home";
    a.channel = 1;
    a.rsn = true;
    a.akms = {8};
    BeaconOpts b;
    b.ssid = "cafe";
    b.channel = 6;
    t.observe(pf(beacon(BSS_A, a)), -70, 1, 100);
    t.observe(pf(beacon(BSS_B, b)), -40, 6, 110);
    t.observe(pf(beacon(BSS_A, a)), -65, 1, 120);  // same AP again
    CHECK_EQ(t.size(), static_cast<std::size_t>(2));
    auto v = t.sorted_by_rssi();
    CHECK_EQ(std::string(v[0].ssid), std::string("cafe"));
    CHECK(v[0].security == Security::Open);
    CHECK_EQ(std::string(v[1].ssid), std::string("home"));
    CHECK(v[1].security == Security::Wpa3);
    CHECK_EQ(static_cast<int>(v[1].rssi), -65);
    CHECK_EQ(v[1].frames, 2u);
}

TEST_CASE(ap_table_capacity_replaces_oldest) {
    ApTable t(2);
    BeaconOpts o;
    std::uint8_t mac[6] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x00};
    for (std::uint8_t i = 1; i <= 5; ++i) {
        mac[5] = i;
        t.observe(pf(beacon(mac, o)), -50, 6, i * 10u);
    }
    CHECK_EQ(t.size(), static_cast<std::size_t>(2));  // bounded under a beacon flood
}

TEST_CASE(probe_log_counts_without_station_mac) {
    ProbeLog p;
    p.observe(pf(probe_request(STA1, "office")), 10);
    p.observe(pf(probe_request(STA1, "office")), 20);
    p.observe(pf(probe_request(STA1, "")), 30);  // wildcard: ignored
    CHECK_EQ(p.size(), static_cast<std::size_t>(1));
    auto v = p.sorted_by_count();
    CHECK_EQ(v[0].count, 2u);
    CHECK_EQ(std::string(v[0].ssid), std::string("office"));
}

// --- Output escaping ----------------------------------------------------------

TEST_CASE(format_ap_neutralises_terminal_escapes) {
    ApTable t;
    BeaconOpts o;
    o.ssid = "evil\x1b[2Jnet";  // ESC [ 2 J would clear the terminal
    t.observe(pf(beacon(BSS_A, o)), -50, 6, 1);
    std::string line = format_ap(t.sorted_by_rssi()[0]);
    CHECK(line.find('\x1b') == std::string::npos);
    CHECK(line.find("evil.[2Jnet") != std::string::npos);
}

TEST_CASE(format_ap_hidden_network) {
    ApTable t;
    BeaconOpts o;
    o.hidden = true;
    t.observe(pf(beacon(BSS_A, o)), -50, 6, 1);
    CHECK(format_ap(t.sorted_by_rssi()[0]).find("<hidden>") != std::string::npos);
}

TEST_CASE(console_scan_modes) {
    Command c = parse_command("scan");
    CHECK(c.kind == CmdKind::Scan);
    CHECK(!c.on);
    CHECK(parse_command("scan passive").kind == CmdKind::Scan);
    c = parse_command("SCAN Active");
    CHECK(c.kind == CmdKind::Scan);
    CHECK(c.on);
    CHECK(parse_command("scan deauth").kind == CmdKind::BadArg);
}

TEST_CASE(ap_table_merges_scan_results) {
    ApTable t;
    BeaconOpts o;
    o.ssid = "home";
    t.observe(pf(beacon(BSS_A, o)), -60, 6, 10);
    // The same AP reported by a scan updates the entry instead of adding one.
    t.observe_scan(MacAddr::from_bytes(BSS_A), "home", 6, -50, Security::Wpa2, 20);
    t.observe_scan(MacAddr::from_bytes(BSS_B), "", 11, -70, Security::Wpa3, 20);
    CHECK_EQ(t.size(), static_cast<std::size_t>(2));
    auto v = t.sorted_by_rssi();
    CHECK_EQ(static_cast<int>(v[0].rssi), -50);
    CHECK(v[0].security == Security::Wpa2);
    CHECK(v[1].hidden);
    std::string long_name(40, 'x');  // longer than an SSID can be
    t.observe_scan(MacAddr::from_bytes(BSS_B), long_name.c_str(), 11, -70, Security::Wpa3,
                   30);
    CHECK_EQ(std::string(t.sorted_by_rssi()[1].ssid).size(),
             static_cast<std::size_t>(32));
}
