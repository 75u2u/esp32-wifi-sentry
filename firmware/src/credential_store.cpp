// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
#include "credential_store.hpp"

#include <Preferences.h>

#include "app_config.hpp"

namespace sentry {

namespace {
Preferences g_prefs;
}

bool CredentialStore::begin() {
    // Read/write namespace.
    return g_prefs.begin(cfg::kNvsNamespace, /*readOnly=*/false);
}

String CredentialStore::get(const char* key) const {
    return g_prefs.getString(key, "");
}

void CredentialStore::put(const char* key, const String& value) {
    g_prefs.putString(key, value);
}

bool CredentialStore::has_admin_password() const {
    return g_prefs.isKey(cfg::kNvsKeyAdminPass) &&
           g_prefs.getString(cfg::kNvsKeyAdminPass, "").length() > 0;
}

String CredentialStore::sta_ssid() const {
    return get(cfg::kNvsKeyStaSsid);
}
String CredentialStore::sta_password() const {
    return get(cfg::kNvsKeyStaPass);
}
String CredentialStore::admin_password() const {
    return get(cfg::kNvsKeyAdminPass);
}
String CredentialStore::ap_password() const {
    return get(cfg::kNvsKeyApPass);
}

void CredentialStore::set_sta(const String& ssid, const String& pass) {
    put(cfg::kNvsKeyStaSsid, ssid);
    put(cfg::kNvsKeyStaPass, pass);
}

void CredentialStore::set_admin_password(const String& pass) {
    put(cfg::kNvsKeyAdminPass, pass);
}

void CredentialStore::set_ap_password(const String& pass) {
    put(cfg::kNvsKeyApPass, pass);
}

void CredentialStore::wipe() {
    g_prefs.clear();
}

}  // namespace sentry
