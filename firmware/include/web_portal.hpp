// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
//
// HTTP dashboard. Every endpoint requires HTTP Basic auth against the admin
// password stored in NVS (CERT C MSC41-C: no hard-coded secret). All dynamic
// strings that originate from the air (SSIDs, BLE names) are JSON-escaped
// before they are emitted, so a hostile SSID cannot inject into the dashboard
// (CWE-79 / CWE-116).
#ifndef SENTRY_WEB_PORTAL_HPP
#define SENTRY_WEB_PORTAL_HPP

#include <WebServer.h>

#include "ble_scanner.hpp"
#include "credential_store.hpp"
#include "pcap_file.hpp"
#include "sentry/alerts.hpp"
#include "sentry/detectors.hpp"
#include "sentry/pcap.hpp"
#include "wifi_sniffer.hpp"

namespace sentry {

class WebPortal {
   public:
    WebPortal(CredentialStore& creds, AlertEngine& alerts, WifiSniffer& sniffer,
              BleScanner& ble);

    void begin();
    void handle();  ///< call from loop()

    /// Operator's own BSSID, used as the pcap capture filter. Set from main
    /// once connectivity is established.
    void set_own_bssid(const MacAddr& bssid) { own_bssid_ = bssid; }

   private:
    bool require_auth();  ///< returns false and sends 401 if unauthorized

    void handle_root();
    void handle_status();
    void handle_alerts();
    void handle_ble();
    void handle_capture_start();
    void handle_capture_stop();
    void handle_pcap_download();
    void handle_channel();
    void handle_not_found();

    WebServer server_;
    CredentialStore& creds_;
    AlertEngine& alerts_;
    WifiSniffer& sniffer_;
    BleScanner& ble_;
    MacAddr own_bssid_;

    LittleFsSink pcap_sink_;
    PcapWriter* pcap_writer_ = nullptr;
};

}  // namespace sentry

#endif  // SENTRY_WEB_PORTAL_HPP
