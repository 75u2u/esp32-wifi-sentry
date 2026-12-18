// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
#include "serial_console.hpp"

#include <Arduino.h>

#include "sentry/sanitize.hpp"

namespace sentry {

SerialConsole::SerialConsole(ApTable& aps, ProbeLog& probes, AlertEngine& alerts,
                             WifiSniffer& sniffer, BleScanner& ble)
    : aps_(aps), probes_(probes), alerts_(alerts), sniffer_(sniffer), ble_(ble) {}

void SerialConsole::begin() {
    Serial.println("Serial console ready. Type `help` and press Enter.");
    prompt();
}

void SerialConsole::prompt() const {
    Serial.print("> ");
}

void SerialConsole::poll() {
    // Bound the work per loop() so a burst of input cannot starve the receiver.
    for (int budget = 64; budget > 0 && Serial.available() > 0; --budget) {
        const int ch = Serial.read();
        if (ch < 0) break;
        const char c = static_cast<char>(ch);
        // Echo what was typed, so `pio device monitor` shows it too.
        if (c >= 0x20 && c <= 0x7E) Serial.print(c);

        switch (reader_.feed(c)) {
            case LineReader::Result::Line:
                Serial.println();
                run(parse_command(reader_.line()));
                prompt();
                break;
            case LineReader::Result::TooLong:
                Serial.println();
                Serial.println("Line too long; ignored.");
                prompt();
                break;
            case LineReader::Result::None:
                break;
        }
    }
}

void SerialConsole::print_status() const {
    const SnifferStats& s = sniffer_.stats();
    Serial.printf("[status] ch=%u%s frames=%lu mgmt=%lu aps=%u alerts=%lu ble=%u%s\n",
                  s.channel, hopping_ ? "(hop)" : "", (unsigned long)s.frames_seen,
                  (unsigned long)s.mgmt_parsed, (unsigned)aps_.size(),
                  (unsigned long)alerts_.total_raised(), (unsigned)ble_.count(),
                  sniffer_.capturing() ? " [capturing]" : "");
}

void SerialConsole::run(const Command& c) {
    switch (c.kind) {
        case CmdKind::Empty:
            break;
        case CmdKind::Help:
            Serial.print(console_help());
            break;
        case CmdKind::Status:
            print_status();
            break;
        case CmdKind::Scan: {
            Serial.println(c.on ? "Active scan: sending Probe Requests on each channel..."
                                : "Passive scan: listening on each channel...");
            const int n = sniffer_.scan(c.on, aps_);
            if (n < 0) {
                Serial.println("Scan failed (the dashboard SoftAP mode cannot scan).");
                break;
            }
            Serial.printf("%d access points found. Listening again.\n", n);
            run(Command{CmdKind::Aps, 20, false});
            break;
        }
        case CmdKind::Aps: {
            const auto v = aps_.sorted_by_rssi();
            Serial.println(format_ap_header().c_str());
            std::size_t shown = 0;
            for (const auto& e : v) {
                if (shown >= c.number) break;
                Serial.println(format_ap(e).c_str());
                ++shown;
            }
            Serial.printf("(%u of %u access points)\n", (unsigned)shown,
                          (unsigned)v.size());
            break;
        }
        case CmdKind::Alerts: {
            if (alerts_.size() == 0) {
                Serial.println("No alerts yet.");
                break;
            }
            for (std::size_t i = 0; i < alerts_.size() && i < c.number; ++i) {
                const Alert* a = alerts_.at(i);
                if (a != nullptr) Serial.println(format_alert(*a).c_str());
            }
            break;
        }
        case CmdKind::Probes: {
            const auto v = probes_.sorted_by_count();
            if (v.empty()) {
                Serial.println("No named probe requests yet.");
                break;
            }
            Serial.println("COUNT  SSID requested by nearby devices");
            for (const auto& e : v) Serial.println(format_probe(e).c_str());
            break;
        }
        case CmdKind::Ble: {
            Serial.println("RSSI  ADDRESS            NAME");
            std::size_t shown = 0;
            for (const auto& d : ble_.table()) {
                if (!d.used) continue;
                // Names were sanitized when recorded; sanitize again for the
                // terminal, the same way SSIDs are.
                Serial.printf("%4d  %-17s  %s\n", d.rssi, d.addr,
                              sanitize_for_log(std::string(d.name), 20).c_str());
                ++shown;
            }
            if (shown == 0) Serial.println("(none yet; a BLE scan runs every 30 s)");
            break;
        }
        case CmdKind::Channel:
            hopping_ = false;
            sniffer_.set_channel(static_cast<std::uint8_t>(c.number));
            Serial.printf("Listening on channel %u (hopping off).\n", (unsigned)c.number);
            break;
        case CmdKind::Hop:
            hopping_ = c.on;
            Serial.println(hopping_ ? "Channel hopping on (1 -> 6 -> 11)."
                                    : "Channel hopping off.");
            break;
        case CmdKind::Watch:
            watching_ = c.on;
            Serial.println(watching_ ? "Periodic status on." : "Periodic status off.");
            break;
        case CmdKind::Clear:
            aps_.clear();
            probes_.clear();
            alerts_.clear();
            Serial.println("Cleared.");
            break;
        case CmdKind::BadArg:
            Serial.println("Bad argument. Type `help`.");
            break;
        case CmdKind::Unknown:
            Serial.println("Unknown command. Type `help`.");
            break;
    }
}

}  // namespace sentry
