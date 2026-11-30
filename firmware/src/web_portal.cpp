// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
#include "web_portal.hpp"

#include <LittleFS.h>

#include "app_config.hpp"
#include "sentry/version.hpp"

namespace sentry {

namespace {

// Minimal JSON string escaper: quotes, backslash, and control chars. Input may
// be an attacker-controlled SSID or BLE name, so this must be airtight.
String json_escape(const char* s) {
    String out;
    for (const char* p = s; p && *p; ++p) {
        unsigned char c = static_cast<unsigned char>(*p);
        switch (c) {
            case '"':
                out += "\\\"";
                break;
            case '\\':
                out += "\\\\";
                break;
            case '\n':
                out += "\\n";
                break;
            case '\r':
                out += "\\r";
                break;
            case '\t':
                out += "\\t";
                break;
            default:
                if (c < 0x20) {
                    char buf[7];
                    snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out += static_cast<char>(c);
                }
        }
    }
    return out;
}

}  // namespace

WebPortal::WebPortal(CredentialStore& creds, AlertEngine& alerts, WifiSniffer& sniffer,
                     BleScanner& ble)
    : server_(cfg::kHttpPort),
      creds_(creds),
      alerts_(alerts),
      sniffer_(sniffer),
      ble_(ble) {}

void WebPortal::begin() {
    server_.on("/", HTTP_GET, [this] { handle_root(); });
    server_.on("/api/status", HTTP_GET, [this] { handle_status(); });
    server_.on("/api/alerts", HTTP_GET, [this] { handle_alerts(); });
    server_.on("/api/ble", HTTP_GET, [this] { handle_ble(); });
    server_.on("/api/capture/start", HTTP_POST, [this] { handle_capture_start(); });
    server_.on("/api/capture/stop", HTTP_POST, [this] { handle_capture_stop(); });
    server_.on("/api/channel", HTTP_POST, [this] { handle_channel(); });
    server_.on("/capture.pcap", HTTP_GET, [this] { handle_pcap_download(); });
    server_.onNotFound([this] { handle_not_found(); });
    server_.begin();
}

void WebPortal::handle() {
    server_.handleClient();
}

bool WebPortal::require_auth() {
    String pass = creds_.admin_password();
    if (pass.length() == 0) {
        // Fail closed: if no password was provisioned, deny everything.
        server_.send(503, "text/plain",
                     "Admin password not provisioned. Run the provisioning "
                     "sketch first.");
        return false;
    }
    if (!server_.authenticate(cfg::kAdminUser, pass.c_str())) {
        server_.requestAuthentication(BASIC_AUTH, "WiFi Sentry",
                                      "Authentication required");
        return false;
    }
    return true;
}

void WebPortal::handle_root() {
    if (!require_auth()) return;
    File f = LittleFS.open("/index.html", "r");
    if (!f) {
        server_.send(500, "text/plain",
                     "Dashboard asset missing. Upload the LittleFS image "
                     "(pio run -t uploadfs).");
        return;
    }
    server_.streamFile(f, "text/html");
    f.close();
}

void WebPortal::handle_status() {
    if (!require_auth()) return;
    const SnifferStats& s = sniffer_.stats();
    String j = "{";
    j += "\"version\":\"" SENTRY_VERSION_STRING "\",";
    j += "\"uptime_ms\":" + String(millis()) + ",";
    j += "\"channel\":" + String(s.channel) + ",";
    j += "\"frames_seen\":" + String(s.frames_seen) + ",";
    j += "\"mgmt_parsed\":" + String(s.mgmt_parsed) + ",";
    j += "\"pcap_packets\":" + String(s.pcap_packets) + ",";
    j += "\"capturing\":" + String(sniffer_.capturing() ? "true" : "false") + ",";
    j += "\"alerts_total\":" + String(alerts_.total_raised()) + ",";
    j += "\"ble_devices\":" + String(ble_.count());
    j += "}";
    server_.send(200, "application/json", j);
}

void WebPortal::handle_alerts() {
    if (!require_auth()) return;
    String j = "[";
    for (std::size_t i = 0; i < alerts_.size(); ++i) {
        const Alert* a = alerts_.at(i);
        if (!a) break;
        if (i) j += ",";
        j += "{";
        j += "\"id\":" + String(a->id) + ",";
        j += "\"kind\":\"" + String(to_string(a->kind)) + "\",";
        j += "\"severity\":\"" + String(to_string(a->severity)) + "\",";
        j += "\"count\":" + String(a->count) + ",";
        j += "\"first_ms\":" + String(a->first_ms) + ",";
        j += "\"last_ms\":" + String(a->last_ms) + ",";
        j += "\"message\":\"" + json_escape(a->message.c_str()) + "\"";
        j += "}";
    }
    j += "]";
    server_.send(200, "application/json", j);
}

void WebPortal::handle_ble() {
    if (!require_auth()) return;
    String j = "[";
    bool first = true;
    for (const auto& d : ble_.table()) {
        if (!d.used) continue;
        if (!first) j += ",";
        first = false;
        j += "{";
        j += "\"addr\":\"" + json_escape(d.addr) + "\",";
        j += "\"name\":\"" + json_escape(d.name) + "\",";
        j += "\"rssi\":" + String(d.rssi) + ",";
        j += "\"random\":" + String(d.random_addr ? "true" : "false") + ",";
        j += "\"last_seen_ms\":" + String(d.last_seen_ms);
        j += "}";
    }
    j += "]";
    server_.send(200, "application/json", j);
}

void WebPortal::handle_capture_start() {
    if (!require_auth()) return;
    if (sniffer_.capturing()) {
        server_.send(409, "application/json", "{\"error\":\"already capturing\"}");
        return;
    }
    // Clean up any writer left over from an auto-stopped capture (sink full).
    if (pcap_writer_) {
        delete pcap_writer_;
        pcap_writer_ = nullptr;
        pcap_sink_.close();
    }
    if (!pcap_sink_.open(cfg::kPcapPath, cfg::kPcapMaxBytes)) {
        server_.send(500, "application/json", "{\"error\":\"cannot open file\"}");
        return;
    }
    pcap_writer_ = new PcapWriter(pcap_sink_, kLinkTypeIeee80211);
    if (!pcap_writer_->write_global_header()) {
        delete pcap_writer_;
        pcap_writer_ = nullptr;
        pcap_sink_.close();
        server_.send(500, "application/json", "{\"error\":\"write failed\"}");
        return;
    }
    // Always filter to the operator's own BSSID: we never persist third-party
    // traffic. If no BSSID is known (e.g. SoftAP-only), capture is refused.
    if (own_bssid_.is_zero()) {
        delete pcap_writer_;
        pcap_writer_ = nullptr;
        pcap_sink_.close();
        server_.send(400, "application/json",
                     "{\"error\":\"own BSSID unknown; capture blocked\"}");
        return;
    }
    sniffer_.start_capture(pcap_writer_, own_bssid_, /*filter_to_own=*/true);
    server_.send(200, "application/json", "{\"status\":\"capturing\"}");
}

void WebPortal::handle_capture_stop() {
    if (!require_auth()) return;
    sniffer_.stop_capture();
    pcap_sink_.close();
    if (pcap_writer_) {
        delete pcap_writer_;
        pcap_writer_ = nullptr;
    }
    server_.send(200, "application/json", "{\"status\":\"stopped\"}");
}

void WebPortal::handle_pcap_download() {
    if (!require_auth()) return;
    if (sniffer_.capturing()) {
        server_.send(409, "text/plain", "Stop the capture before downloading.");
        return;
    }
    File f = LittleFS.open(cfg::kPcapPath, "r");
    if (!f) {
        server_.send(404, "text/plain", "No capture file.");
        return;
    }
    server_.sendHeader("Content-Disposition", "attachment; filename=\"capture.pcap\"");
    server_.streamFile(f, "application/vnd.tcpdump.pcap");
    f.close();
}

void WebPortal::handle_channel() {
    if (!require_auth()) return;
    if (!server_.hasArg("ch")) {
        server_.send(400, "application/json", "{\"error\":\"missing ch\"}");
        return;
    }
    int ch = server_.arg("ch").toInt();
    if (ch < 1 || ch > 14) {
        server_.send(400, "application/json", "{\"error\":\"channel 1-14\"}");
        return;
    }
    sniffer_.set_channel(static_cast<std::uint8_t>(ch));
    server_.send(200, "application/json", "{\"channel\":" + String(ch) + "}");
}

void WebPortal::handle_not_found() {
    server_.send(404, "text/plain", "Not found");
}

}  // namespace sentry
