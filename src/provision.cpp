// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
//
// One-time provisioning sketch.
//
// Secrets are never compiled into the firmware (CERT C MSC41-C / CWE-798).
// Instead you flash this sketch once, type your Wi-Fi and admin credentials
// over the serial monitor, and they are written to NVS. Then flash the main
// firmware, which reads them back. Build with env `provision`.
#if defined(SENTRY_PROVISION)

#include <Arduino.h>

#include "app_config.hpp"
#include "credential_store.hpp"

using namespace sentry;

namespace {
CredentialStore g_creds;

String prompt(const char* label, bool secret) {
    Serial.printf("%s: ", label);
    while (!Serial.available()) delay(20);
    String s = Serial.readStringUntil('\n');
    s.trim();
    if (secret) {
        Serial.println("********");
    } else {
        Serial.println(s);
    }
    return s;
}
}  // namespace

void setup() {
    Serial.begin(115200);
    delay(500);
    Serial.println("\n== WiFi Sentry provisioning ==");
    Serial.println("Enter values and press Enter. Leave blank to keep existing.\n");

    if (!g_creds.begin()) {
        Serial.println("NVS init failed. Halting.");
        return;
    }

    String sta_ssid = prompt("Station Wi-Fi SSID (blank for SoftAP-only)", false);
    String sta_pass;
    if (sta_ssid.length() > 0) {
        sta_pass = prompt("Station Wi-Fi password", true);
        g_creds.set_sta(sta_ssid, sta_pass);
    }

    String admin_pass = prompt("Dashboard admin password (min 8 chars)", true);
    while (admin_pass.length() > 0 && admin_pass.length() < 8) {
        Serial.println("Too short. Minimum 8 characters.");
        admin_pass = prompt("Dashboard admin password (min 8 chars)", true);
    }
    if (admin_pass.length() >= 8) {
        g_creds.set_admin_password(admin_pass);
    }

    String ap_pass = prompt("SoftAP password (min 8 chars, blank to skip)", true);
    if (ap_pass.length() >= 8) {
        g_creds.set_ap_password(ap_pass);
    }

    Serial.println("\nSaved to NVS. Now flash the main firmware (env esp32dev).");
}

void loop() {
    delay(1000);
}

#endif  // SENTRY_PROVISION
