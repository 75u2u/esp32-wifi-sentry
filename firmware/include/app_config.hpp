// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
//
// Compile-time defaults for the firmware. Secrets (Wi-Fi password, admin
// password) are NOT stored here -- they live in NVS and are set at runtime via
// the provisioning sketch, so no credential is ever committed to git.
// (CERT C MSC41-C / CWE-798: never hard-code credentials.)
#ifndef SENTRY_APP_CONFIG_HPP
#define SENTRY_APP_CONFIG_HPP

#include <cstdint>

namespace sentry {
namespace cfg {

// --- Connectivity -----------------------------------------------------------
// How the dashboard is reached.
//   SoftAP : the device hosts its own management network; connect your phone
//            to it. Fully standalone; needs no existing Wi-Fi.
//   Station: the device joins the Wi-Fi whose credentials you provisioned and
//            serves the dashboard on that LAN.
// Either way the radio only ever runs its own management network / association;
// it never impersonates another AP or injects frames.
enum class NetMode { SoftAP, Station };

#ifndef SENTRY_NET_MODE
#define SENTRY_NET_MODE ::sentry::cfg::NetMode::SoftAP
#endif
constexpr NetMode kNetMode = SENTRY_NET_MODE;

// Default SoftAP SSID prefix; a per-chip suffix is appended at runtime so two
// devices in the same room do not clash. Deliberately self-identifying -- it
// must never look like someone else's network.
constexpr const char* kApSsidPrefix = "WiFiSentry-";

// --- Capture ----------------------------------------------------------------
// Channel the promiscuous receiver listens on at boot. The dashboard can hop.
constexpr std::uint8_t kDefaultChannel = 6;

// When true, the receiver channel-hops across this list on a timer.
constexpr bool kChannelHopping = true;
constexpr std::uint8_t kHopChannels[] = {1, 6, 11};
constexpr std::uint32_t kHopIntervalMs = 2000;

// pcap capture is OFF until explicitly started from the dashboard, and only
// frames belonging to the operator's own BSSID are written (see web_portal).
constexpr const char* kPcapPath = "/capture.pcap";
constexpr std::uint32_t kPcapMaxBytes = 512 * 1024;  // safety cap on flash use

// Also receive EAPOL (4-way handshake) data frames, for the receive-only
// vulnerability-exposure indicators (PMKID / KRACK; see docs/CVE_LAB.md). The
// RX callback admits ONLY EAPOL-Key frames, never general data traffic, and
// nothing is ever transmitted. Set false to stay management-only.
constexpr bool kCaptureEapol = true;

// Capture your own network's DATA frames to pcap while a capture is running,
// for the WEP IV-reuse *observation* experiment (docs/EXERCISES.md): you look
// at the IVs in Wireshark to understand why WEP is weak. This is receive-only
// and still restricted to your own BSSID by the pcap filter; it performs no
// key recovery and transmits nothing. Default off (data frames are noisier);
// turn on only for that experiment on a quiet network you own.
constexpr bool kCaptureDataFrames = false;

// --- BLE --------------------------------------------------------------------
constexpr bool kBleEnabled = true;
constexpr std::uint32_t kBleScanSeconds = 5;
constexpr std::uint32_t kBleScanIntervalMs = 30000;

// --- Indicators -------------------------------------------------------------
constexpr int kStatusLedPin = 2;  // onboard LED on most dev boards

// --- Serial console ---------------------------------------------------------
// Alerts are always printed to Serial as they fire. In addition, a one-line
// status summary is printed every kSerialStatusIntervalMs. This makes the
// device fully observable over USB alone -- no Wi-Fi or dashboard required,
// which matters for participants whose PC cannot use Wi-Fi.
constexpr std::uint32_t kSerialStatusIntervalMs = 5000;

// --- Web --------------------------------------------------------------------
constexpr std::uint16_t kHttpPort = 80;
constexpr const char* kAdminUser = "admin";  // password comes from NVS only

// NVS namespace / keys.
constexpr const char* kNvsNamespace = "sentry";
constexpr const char* kNvsKeyStaSsid = "sta_ssid";
constexpr const char* kNvsKeyStaPass = "sta_pass";
constexpr const char* kNvsKeyAdminPass = "admin_pass";
constexpr const char* kNvsKeyApPass = "ap_pass";

}  // namespace cfg
}  // namespace sentry

#endif  // SENTRY_APP_CONFIG_HPP
