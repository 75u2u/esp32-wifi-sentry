// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
//
// Serial console: reading command lines and formatting the replies.
//
// Everything here is hardware-independent so it can be unit tested on a PC.
// The firmware (firmware/src/serial_console.cpp) only moves bytes between the
// UART and these functions.
//
// Two rules from the secure-coding part of the workshop apply here too:
//   * Input is untrusted, even over USB: lines have a fixed maximum length,
//     only printable ASCII is accepted, and numbers are range checked.
//   * Output is escaped for where it goes: SSIDs come from the air, so they
//     are passed through sanitize_for_log() before reaching the terminal
//     (an SSID containing ESC could otherwise send terminal control codes).
//
// No command sends attack frames. Only `scan active` transmits anything: the
// same Probe Requests every phone and laptop sends while looking for Wi-Fi.
// Everything else reads tables or picks the channel the receiver listens on.
#ifndef SENTRY_CONSOLE_HPP
#define SENTRY_CONSOLE_HPP

#include <cstddef>
#include <cstdint>
#include <string>

#include "sentry/alerts.hpp"
#include "sentry/ap_table.hpp"

namespace sentry {

enum class CmdKind : std::uint8_t {
    Empty,    ///< Blank line.
    Help,     ///< help, ?
    Status,   ///< status
    Scan,     ///< scan [active]
    Aps,      ///< aps [n]
    Alerts,   ///< alerts [n]
    Probes,   ///< probes
    Ble,      ///< ble
    Channel,  ///< ch <1-13>
    Hop,      ///< hop on|off
    Watch,    ///< watch on|off
    Clear,    ///< clear
    Unknown,  ///< Not a command.
    BadArg,   ///< Known command, invalid argument.
};

struct Command {
    CmdKind kind = CmdKind::Empty;
    std::uint32_t number = 0;  ///< aps / alerts count, ch channel.
    bool on = false;           ///< hop / watch; scan: true = active.
};

/// Parse one line (already stripped of CR/LF). Case-insensitive.
Command parse_command(const std::string& line);

/// Collects characters into lines. Accepts printable ASCII only; a line longer
/// than kMaxLine is discarded whole instead of being cut and executed.
class LineReader {
   public:
    static constexpr std::size_t kMaxLine = 48;

    enum class Result : std::uint8_t {
        None,     ///< Keep reading.
        Line,     ///< `line()` holds a complete line.
        TooLong,  ///< The line exceeded kMaxLine and was discarded.
    };

    Result feed(char c);
    const std::string& line() const { return line_; }

   private:
    std::string buf_;
    std::string line_;
    bool overflow_ = false;
};

/// Help text (multiple lines, each ending in '\n').
const char* console_help();

std::string format_ap_header();
std::string format_ap(const ApEntry& e);
std::string format_probe(const ProbeEntry& e);
std::string format_alert(const Alert& a);

}  // namespace sentry

#endif  // SENTRY_CONSOLE_HPP
