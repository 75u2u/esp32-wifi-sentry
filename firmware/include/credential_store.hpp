// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
//
// Thin wrapper over ESP32 NVS (Preferences) for secrets. Keeping credentials
// in NVS -- never in source -- is the whole point of the secure-coding lesson
// this project teaches (CERT C MSC41-C, CWE-798).
#ifndef SENTRY_CREDENTIAL_STORE_HPP
#define SENTRY_CREDENTIAL_STORE_HPP

#include <Arduino.h>

namespace sentry {

class CredentialStore {
   public:
    bool begin();

    bool has_admin_password() const;

    String sta_ssid() const;
    String sta_password() const;
    String admin_password() const;
    String ap_password() const;

    void set_sta(const String& ssid, const String& pass);
    void set_admin_password(const String& pass);
    void set_ap_password(const String& pass);
    void wipe();

   private:
    String get(const char* key) const;
    void put(const char* key, const String& value);
};

}  // namespace sentry

#endif  // SENTRY_CREDENTIAL_STORE_HPP
