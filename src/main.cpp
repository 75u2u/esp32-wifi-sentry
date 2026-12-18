// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
//
// WiFi Sentry -- a listening 802.11 / BLE airspace monitor for ESP32.
//
// This firmware LISTENS. The one exception is the console command
// `scan active`, which sends ordinary Probe Requests (as any phone does). It enables
// promiscuous RX, classifies management frames, raises alerts on textbook attack
// signatures (deauth floods, rogue twins, open/weak networks), optionally saves the
// operator's OWN traffic to a pcap, and scans BLE advertisements passively. It never
// transmits attack frames: there is no deauth injection, no beacon spam, no evil-twin AP.
//
// Build: PlatformIO, env `esp32dev`. Provisioning: env `provision`.
#if !defined(SENTRY_PROVISION)

#include <Arduino.h>
#include <esp_wifi.h>
#include <LittleFS.h>
#include <WiFi.h>

#include "app_config.hpp"
#include "ble_scanner.hpp"
#include "credential_store.hpp"
#include "led_indicator.hpp"
#include "sentry/alerts.hpp"
#include "sentry/ap_table.hpp"
#include "sentry/detectors.hpp"
#include "sentry/version.hpp"
#include "serial_console.hpp"
#include "web_portal.hpp"
#include "wifi_sniffer.hpp"

using namespace sentry;

namespace {
CredentialStore g_creds;
AlertEngine g_alerts;
DetectorEngine g_detectors(g_alerts);
WifiSniffer g_sniffer(g_alerts, g_detectors);
BleScanner g_ble;
WebPortal g_web(g_creds, g_alerts, g_sniffer, g_ble);
ApTable g_aps;
ProbeLog g_probes;
SerialConsole g_console(g_aps, g_probes, g_alerts, g_sniffer, g_ble);
LedIndicator g_led(cfg::kStatusLedPin);

std::uint32_t g_last_hop = 0;
std::uint32_t g_last_ble = 0;
std::uint32_t g_last_status = 0;
std::size_t g_hop_idx = 0;

MacAddr mac_from(const std::uint8_t* p) {
    return MacAddr::from_bytes(p);
}

void log_alert(const Alert& a, bool is_new) {
    if (is_new) {
        Serial.printf("[%s] %s\n", to_string(a.severity), a.message.c_str());
    }
    g_led.notify(a.severity);
}

// Bring up Wi-Fi in the configured mode and return the operator's own BSSID
// (the AP they connected to in Station mode, or this device's SoftAP in SoftAP
// mode). promiscuous RX is layered on top afterwards.
MacAddr setup_wifi() {
    std::uint8_t bssid[6] = {0};

    if (cfg::kNetMode == cfg::NetMode::SerialOnly) {
        // Station mode is only needed to power up the radio for promiscuous
        // RX. WiFi.begin() is never called, so the device joins nothing, hosts
        // nothing and has no own BSSID (pcap capture is therefore unavailable).
        WiFi.persistent(false);
        WiFi.mode(WIFI_STA);
        Serial.println("Serial-only mode: no network is joined or hosted.");
        return mac_from(bssid);
    }

    if (cfg::kNetMode == cfg::NetMode::Station) {
        String ssid = g_creds.sta_ssid();
        String pass = g_creds.sta_password();
        if (ssid.length() == 0) {
            Serial.println("No station SSID provisioned; falling back to SoftAP.");
        } else {
            WiFi.mode(WIFI_STA);
            WiFi.begin(ssid.c_str(), pass.c_str());
            Serial.printf("Connecting to \"%s\"", ssid.c_str());
            std::uint32_t start = millis();
            while (WiFi.status() != WL_CONNECTED && millis() - start < 15000) {
                delay(250);
                Serial.print('.');
            }
            Serial.println();
            if (WiFi.status() == WL_CONNECTED) {
                Serial.print("Dashboard: http://");
                Serial.println(WiFi.localIP());
                const std::uint8_t* b = WiFi.BSSID();  // connected AP BSSID
                if (b) memcpy(bssid, b, 6);
                return mac_from(bssid);
            }
            Serial.println("Station connect failed; falling back to SoftAP.");
        }
    }

    // SoftAP (default, or fallback): host our own clearly-named network.
    WiFi.mode(WIFI_AP);
    String suffix = WiFi.macAddress();
    suffix.replace(":", "");
    String ap_ssid = String(cfg::kApSsidPrefix) + suffix.substring(6);
    String ap_pass = g_creds.ap_password();
    if (ap_pass.length() < 8) ap_pass = "sentry-setup";  // WPA2 min length
    WiFi.softAP(ap_ssid.c_str(), ap_pass.c_str(), cfg::kDefaultChannel);
    Serial.printf("SoftAP \"%s\"  pass \"%s\"\n", ap_ssid.c_str(), ap_pass.c_str());
    Serial.print("Dashboard: http://");
    Serial.println(WiFi.softAPIP());
    WiFi.softAPmacAddress(bssid);
    return mac_from(bssid);
}

}  // namespace

void setup() {
    Serial.begin(115200);
    delay(200);
    Serial.printf("\nWiFi Sentry v%s (listening monitor)\n", sentry::version());

    g_led.begin();

    if (!LittleFS.begin(true)) {
        Serial.println("LittleFS mount failed.");
    }
    if (!g_creds.begin()) {
        Serial.println("NVS init failed.");
    }
    if (cfg::kWebEnabled && !g_creds.has_admin_password()) {
        Serial.println("!! No admin password set. The dashboard will refuse all");
        Serial.println("!! requests until you run the `provision` sketch.");
    }

    g_alerts.set_observer(log_alert);

    MacAddr own = setup_wifi();
    if (cfg::kWebEnabled) g_web.set_own_bssid(own);
    g_sniffer.set_tables(&g_aps, &g_probes);

    if (!g_sniffer.begin(cfg::kDefaultChannel)) {
        Serial.println("Failed to start promiscuous RX.");
    }

    if (cfg::kBleEnabled) {
        g_ble.begin();
    }

    if (cfg::kWebEnabled) g_web.begin();
    Serial.println(
        "Monitoring. Listening only; `scan active` is the only command that transmits.");
    g_console.begin();
}

void loop() {
    std::uint32_t now = millis();

    g_sniffer.poll();
    g_console.poll();
    if (cfg::kWebEnabled) g_web.handle();
    g_led.update(now);

    // Channel hopping (paused while capturing so the pcap stays coherent).
    if (cfg::kChannelHopping && g_console.hopping() && !g_sniffer.capturing() &&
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

    // One-line status to Serial, so the device is fully observable over USB
    // alone -- no Wi-Fi or dashboard needed. `watch off` silences it.
    if (g_console.watching() && now - g_last_status >= cfg::kSerialStatusIntervalMs) {
        g_last_status = now;
        g_console.print_status();
    }
}

#endif  // !SENTRY_PROVISION
