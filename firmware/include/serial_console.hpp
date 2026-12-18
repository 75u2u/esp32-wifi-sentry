// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
//
// Operate the monitor from a serial terminal (Arduino IDE serial monitor or
// `pio device monitor`). Type `help` and press Enter.
//
// Parsing and formatting live in sentry_core (sentry/console.hpp) and are unit
// tested on the PC; this file only moves bytes between the UART and them.
// Commands read the tables or pick the listening channel. None transmits.
#ifndef SENTRY_SERIAL_CONSOLE_HPP
#define SENTRY_SERIAL_CONSOLE_HPP

#include <cstdint>

#include "ble_scanner.hpp"
#include "sentry/alerts.hpp"
#include "sentry/ap_table.hpp"
#include "sentry/console.hpp"
#include "wifi_sniffer.hpp"

namespace sentry {

class SerialConsole {
   public:
    SerialConsole(ApTable& aps, ProbeLog& probes, AlertEngine& alerts,
                  WifiSniffer& sniffer, BleScanner& ble);

    void begin();
    /// Read any pending input and run complete commands. Call from loop().
    void poll();

    bool hopping() const { return hopping_; }
    bool watching() const { return watching_; }

    /// One-line status, shared by the `status` command and the periodic line.
    void print_status() const;

   private:
    void run(const Command& c);
    void prompt() const;

    ApTable& aps_;
    ProbeLog& probes_;
    AlertEngine& alerts_;
    WifiSniffer& sniffer_;
    BleScanner& ble_;
    LineReader reader_;
    bool hopping_ = true;
    bool watching_ = true;
};

}  // namespace sentry

#endif  // SENTRY_SERIAL_CONSOLE_HPP
