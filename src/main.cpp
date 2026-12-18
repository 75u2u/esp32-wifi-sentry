// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
//
// WiFi Sentry -- an 802.11 / BLE airspace monitor for ESP32.
//
// The device joins no network and hosts none; it is operated from a serial
// terminal over USB. It enables promiscuous RX, classifies management frames,
// raises alerts on textbook attack signatures (deauth floods, rogue twins,
// open/weak networks) and scans BLE advertisements passively. The only
// transmission is the standard active scan, when the operator types
// `scan active`. There is no deauth injection, no beacon spam, no evil-twin AP.
//
// Build: PlatformIO, env `esp32dev`.

#include <Arduino.h>
#include <WiFi.h>

#include "app_config.hpp"
#include "ble_scanner.hpp"
#include "led_indicator.hpp"
#include "sentry/alerts.hpp"
#include "sentry/ap_table.hpp"
#include "sentry/boot.hpp"
#include "sentry/detectors.hpp"
#include "sentry/version.hpp"
#include "serial_console.hpp"
#include "wifi_sniffer.hpp"

using namespace sentry;

namespace {
AlertEngine g_alerts;
DetectorEngine g_detectors(g_alerts);
WifiSniffer g_sniffer(g_alerts, g_detectors);
BleScanner g_ble;
ApTable g_aps;
ProbeLog g_probes;
SerialConsole g_console(g_aps, g_probes, g_alerts, g_sniffer, g_ble);
LedIndicator g_led(cfg::kStatusLedPin);

std::uint32_t g_last_hop = 0;
std::uint32_t g_last_ble = 0;
std::uint32_t g_last_status = 0;
std::size_t g_hop_idx = 0;

// Boot screen bookkeeping: every step prints one line and is counted.
unsigned g_boot_ok = 0;
unsigned g_boot_total = 0;

void boot_step(bool ok, const String& what) {
    ++g_boot_total;
    if (ok) ++g_boot_ok;
    Serial.println(
        boot_line(millis(), ok ? BootStatus::Ok : BootStatus::Failed, what.c_str())
            .c_str());
}

void boot_info(const String& what) {
    Serial.println(boot_line(millis(), BootStatus::Info, what.c_str()).c_str());
}

void log_alert(const Alert& a, bool is_new) {
    if (is_new) {
        Serial.printf("[%s] %s\n", to_string(a.severity), a.message.c_str());
    }
    g_led.notify(a.severity);
}

}  // namespace

void setup() {
    Serial.begin(115200);
    delay(300);
    Serial.print(boot_banner());
    Serial.printf("   WiFi Sentry v%s\n\n", sentry::version());

    boot_step(true, "Started serial port (115200 baud)");
    boot_info(String("CPU: ") + ESP.getChipModel() + " rev " + ESP.getChipRevision() +
              ", " + ESP.getChipCores() + " cores @ " + ESP.getCpuFreqMHz() + " MHz");
    boot_info(String("Memory: ") + (ESP.getFreeHeap() / 1024) + " KB free heap, " +
              (ESP.getFlashChipSize() / (1024 * 1024)) + " MB flash");

    g_led.begin();
    boot_step(true, String("Initialized status LED (GPIO ") + cfg::kStatusLedPin + ")");

    // Station mode only powers up the radio for promiscuous RX. WiFi.begin()
    // is never called, so the device joins nothing and hosts nothing.
    WiFi.persistent(false);
    const bool radio_ok = WiFi.mode(WIFI_STA);
    boot_step(radio_ok, "Initialized Wi-Fi radio (not connected to any network)");
    boot_info(String("Wi-Fi MAC ") + WiFi.macAddress());

    g_alerts.set_observer(log_alert);
    boot_step(true,
              "Loaded detectors: deauth flood, evil twin, open/weak crypto, WPS, "
              "KRACK, PMKID, WEP IV");

    g_sniffer.set_tables(&g_aps, &g_probes);
    const bool rx_ok = g_sniffer.begin(cfg::kDefaultChannel);
    boot_step(rx_ok,
              String("Started promiscuous receiver on channel ") + cfg::kDefaultChannel);
    if (cfg::kChannelHopping) {
        boot_info(String("Channel hopping 1 -> 6 -> 11 every ") +
                  (cfg::kHopIntervalMs / 1000) + " s");
    }

    if (cfg::kBleEnabled) {
        boot_step(g_ble.begin(), String("Started BLE scanner (passive, every ") +
                                     (cfg::kBleScanIntervalMs / 1000) + " s)");
    }

    boot_step(true, "Started serial console");
    Serial.println();
    Serial.println(boot_summary(g_boot_ok, g_boot_total).c_str());
    Serial.println("Monitoring.");
    g_console.begin();
}

void loop() {
    std::uint32_t now = millis();

    g_sniffer.poll();
    g_console.poll();
    g_led.update(now);

    if (cfg::kChannelHopping && g_console.hopping() &&
        now - g_last_hop >= cfg::kHopIntervalMs) {
        g_last_hop = now;
        constexpr std::size_t n =
            sizeof(cfg::kHopChannels) / sizeof(cfg::kHopChannels[0]);
        g_hop_idx = (g_hop_idx + 1) % n;
        g_sniffer.set_channel(cfg::kHopChannels[g_hop_idx]);
    }

    // Periodic passive BLE scan. scan() blocks briefly, so RX frames may queue;
    // they are drained on the next poll().
    if (cfg::kBleEnabled && now - g_last_ble >= cfg::kBleScanIntervalMs) {
        g_last_ble = now;
        g_ble.scan(cfg::kBleScanSeconds);
    }

    // One-line status to Serial. `watch off` silences it.
    if (g_console.watching() && now - g_last_status >= cfg::kSerialStatusIntervalMs) {
        g_last_status = now;
        g_console.print_status();
    }
}
