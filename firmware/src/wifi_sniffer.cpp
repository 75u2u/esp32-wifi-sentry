// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
#include "wifi_sniffer.hpp"

#include <Arduino.h>
#include <esp_wifi.h>
#include <freertos/FreeRTOS.h>
#include <freertos/queue.h>
#include <WiFi.h>

#include "app_config.hpp"

namespace sentry {

namespace {

// True if an 802.11 data frame carries an EAPOL (802.1X, EtherType 0x888E)
// payload. Used to admit ONLY handshake data frames into the queue, so a busy
// network's data traffic does not flood it. Receive-side inspection only.
bool is_eapol_data(const std::uint8_t* p, std::uint16_t len) {
    const std::uint8_t fc1 = p[1];
    std::size_t hdr = 24;
    if ((fc1 & 0x03) == 0x03) hdr += 6;  // ToDS&FromDS -> 4-address
    if ((p[0] & 0x80) != 0) hdr += 2;    // QoS data subtype -> QoS Control
    if (hdr + 8 > len) return false;
    const std::uint8_t* s = p + hdr;
    return s[0] == 0xAA && s[1] == 0xAA && s[2] == 0x03 && s[6] == 0x88 && s[7] == 0x8E;
}

// A captured frame copied out of the Wi-Fi task. Management frames of interest
// are small; 256 bytes covers beacons/probe/deauth with room to spare.
constexpr std::size_t kMaxFrameBytes = 256;
constexpr std::size_t kQueueDepth = 24;

struct RawFrame {
    std::uint16_t len;
    std::int8_t rssi;
    std::uint8_t channel;
    std::uint8_t data[kMaxFrameBytes];
};

QueueHandle_t g_queue = nullptr;

// Set true only while an explicit pcap capture with data-frame capture enabled
// is running (for the WEP IV-reuse observation experiment on your own network).
// When false, data frames other than EAPOL are dropped. Still receive-only.
volatile bool g_capture_data = false;

// Promiscuous RX callback. This runs in the Wi-Fi task (not an ISR), so we use
// the ordinary xQueueSend with a zero timeout. It does the minimum possible:
// copy the frame into the queue and return. No transmission, no parsing here.
void promiscuous_cb(void* buf, wifi_promiscuous_pkt_type_t type) {
    if (g_queue == nullptr) return;

    const wifi_promiscuous_pkt_t* pkt =
        reinterpret_cast<const wifi_promiscuous_pkt_t*>(buf);
    std::uint16_t len = pkt->rx_ctrl.sig_len;
    if (len < 24) return;  // shorter than a MAC header

    if (type == WIFI_PKT_MGMT) {
        // accepted
    } else if (type == WIFI_PKT_DATA && g_capture_data) {
        // accepted: data frames while an own-network capture is running. The
        // pcap writer still keeps only the operator's own BSSID (see poll()).
    } else if (type == WIFI_PKT_DATA && cfg::kCaptureEapol &&
               is_eapol_data(pkt->payload, len)) {
        // accepted: only EAPOL-Key handshake data frames, nothing else
    } else {
        return;
    }

    RawFrame rf;
    rf.len = len > kMaxFrameBytes ? kMaxFrameBytes : len;
    rf.rssi = pkt->rx_ctrl.rssi;
    rf.channel = pkt->rx_ctrl.channel;
    memcpy(rf.data, pkt->payload, rf.len);

    // Non-blocking: if the queue is full we drop the frame rather than stall
    // the Wi-Fi task.
    xQueueSend(g_queue, &rf, 0);
}

}  // namespace

WifiSniffer::WifiSniffer(AlertEngine& alerts, DetectorEngine& detectors)
    : alerts_(alerts), detectors_(detectors) {}

bool WifiSniffer::begin(std::uint8_t channel) {
    if (g_queue == nullptr) {
        g_queue = xQueueCreate(kQueueDepth, sizeof(RawFrame));
        if (g_queue == nullptr) return false;
    }
    wifi_promiscuous_filter_t filter = {};
    // Management always; data too when EAPOL capture is on (the callback then
    // admits only EAPOL-Key frames, so the queue is not flooded).
    filter.filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT;
    if (cfg::kCaptureEapol || cfg::kCaptureDataFrames)
        filter.filter_mask |= WIFI_PROMIS_FILTER_MASK_DATA;
    esp_wifi_set_promiscuous_filter(&filter);
    esp_wifi_set_promiscuous_rx_cb(&promiscuous_cb);
    if (esp_wifi_set_promiscuous(true) != ESP_OK) return false;
    set_channel(channel);
    return true;
}

void WifiSniffer::set_channel(std::uint8_t channel) {
    esp_wifi_set_channel(channel, WIFI_SECOND_CHAN_NONE);
    stats_.channel = channel;
}

namespace {
Security security_from(wifi_auth_mode_t a) {
    switch (a) {
        case WIFI_AUTH_OPEN:
            return Security::Open;
        case WIFI_AUTH_WEP:
            return Security::Wep;
        case WIFI_AUTH_WPA_PSK:
        case WIFI_AUTH_WPA_WPA2_PSK:  // still allows WPA (TKIP)
            return Security::WpaTkip;
        case WIFI_AUTH_WPA2_PSK:
        case WIFI_AUTH_WPA2_ENTERPRISE:
            return Security::Wpa2;
        case WIFI_AUTH_WPA3_PSK:
            return Security::Wpa3;
        case WIFI_AUTH_WPA2_WPA3_PSK:
            return Security::Wpa2Wpa3;
        default:
            return Security::Unknown;
    }
}
}  // namespace

int WifiSniffer::scan(bool active, ApTable& table) {
    const std::uint8_t channel = stats_.channel;
    esp_wifi_set_promiscuous(false);  // the driver cannot scan while sniffing
    // async=false, show_hidden=true, passive=!active, time per channel (ms)
    const int n = WiFi.scanNetworks(false, true, !active, active ? 120 : 300);
    const std::uint32_t now = millis();
    for (int i = 0; i < n; ++i) {
        const std::uint8_t* b = WiFi.BSSID(i);
        if (b == nullptr) continue;
        table.observe_scan(MacAddr::from_bytes(b), WiFi.SSID(i).c_str(),
                           static_cast<std::uint8_t>(WiFi.channel(i)),
                           static_cast<std::int8_t>(WiFi.RSSI(i)),
                           security_from(WiFi.encryptionType(i)), now);
    }
    WiFi.scanDelete();
    esp_wifi_set_promiscuous(true);
    set_channel(channel);
    return n < 0 ? -1 : n;
}

void WifiSniffer::start_capture(PcapWriter* writer, const MacAddr& own_bssid,
                                bool filter_to_own) {
    own_bssid_ = own_bssid;
    filter_to_own_ = filter_to_own;
    writer_ = writer;  // caller already wrote the global header
    // Admit data frames only while this own-network capture runs, and only if
    // enabled at build time (for the WEP IV-reuse observation experiment).
    g_capture_data = cfg::kCaptureDataFrames;
}

void WifiSniffer::stop_capture() {
    writer_ = nullptr;
    g_capture_data = false;
}

void WifiSniffer::poll() {
    if (g_queue == nullptr) return;
    RawFrame rf;
    // Drain whatever is queued this loop iteration.
    while (xQueueReceive(g_queue, &rf, 0) == pdTRUE) {
        stats_.frames_seen++;
        std::uint32_t now = millis();

        ParsedFrame f = parse(rf.data, rf.len);
        if (f.valid && f.is_management()) {
            stats_.mgmt_parsed++;
            detectors_.observe(f, now);
            if (aps_ != nullptr) aps_->observe(f, rf.rssi, rf.channel, now);
            if (probes_ != nullptr) probes_->observe(f, now);

            if (writer_ != nullptr) {
                bool keep = true;
                if (filter_to_own_) {
                    // Only persist frames involving the operator's own BSSID.
                    keep = (f.addr1 == own_bssid_) || (f.addr2 == own_bssid_) ||
                           (f.addr3 == own_bssid_);
                }
                if (keep) {
                    std::uint32_t sec = now / 1000;
                    std::uint32_t usec = (now % 1000) * 1000;
                    if (writer_->write_packet(rf.data, rf.len, sec, usec)) {
                        stats_.pcap_packets++;
                    } else {
                        stop_capture();  // sink full or failed
                    }
                }
            }
        }
    }
}

}  // namespace sentry
