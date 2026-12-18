// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
#include "sentry/ap_table.hpp"

#include <algorithm>
#include <cstring>

namespace sentry {

namespace {

// Copy a NUL-terminated SSID of at most 32 bytes into a 33-byte buffer.
// The source comes from ParsedFrame::ssid, which the parser already bounds,
// but we bound it again here rather than trust the caller (CERT STR31-C).
void copy_ssid(char (&dst)[33], const char* src) {
    std::size_t n = 0;
    while (n < sizeof(dst) - 1 && src[n] != '\0') ++n;
    std::memcpy(dst, src, n);
    dst[n] = '\0';
}

// Index of the least recently seen entry; `v` must not be empty.
template <typename T>
std::size_t oldest(const std::vector<T>& v) {
    std::size_t idx = 0;
    for (std::size_t i = 1; i < v.size(); ++i) {
        if (v[i].last_ms < v[idx].last_ms) idx = i;
    }
    return idx;
}

}  // namespace

ApTable::ApTable(std::size_t capacity) : capacity_(capacity == 0 ? 1 : capacity) {
    entries_.reserve(capacity_);
}

void ApTable::observe(const ParsedFrame& f, std::int8_t rssi, std::uint8_t rx_channel,
                      std::uint32_t now_ms) {
    if (!f.valid || !f.is_management()) return;
    if (f.subtype != MgmtSubtype::Beacon && f.subtype != MgmtSubtype::ProbeResponse)
        return;
    const MacAddr bssid = f.bssid();
    if (bssid.is_zero() || bssid.is_broadcast() || bssid.is_multicast()) return;

    ApEntry* e = find_or_add(bssid);

    // A hidden network may reveal its name in a probe response; keep the name
    // once known, but do not let a later empty beacon erase it.
    if (f.has_ssid && !f.ssid_hidden) {
        copy_ssid(e->ssid, f.ssid);
        e->hidden = false;
    } else if (f.ssid_hidden && e->ssid[0] == '\0') {
        e->hidden = true;
    }
    e->channel = f.channel != 0 ? f.channel : rx_channel;
    e->rssi = rssi;
    if (f.security != Security::Unknown) e->security = f.security;
    e->wps = e->wps || f.wps_present;
    if (e->frames < UINT32_MAX) ++e->frames;
    e->last_ms = now_ms;
}

ApEntry* ApTable::find_or_add(const MacAddr& bssid) {
    for (auto& x : entries_) {
        if (x.bssid == bssid) return &x;
    }
    ApEntry* e = nullptr;
    if (entries_.size() >= capacity_) {
        e = &entries_[oldest(entries_)];
        *e = ApEntry{};
    } else {
        entries_.push_back(ApEntry{});
        e = &entries_.back();
    }
    e->bssid = bssid;
    return e;
}

void ApTable::observe_scan(const MacAddr& bssid, const char* ssid, std::uint8_t channel,
                           std::int8_t rssi, Security security, std::uint32_t now_ms) {
    if (bssid.is_zero() || bssid.is_broadcast() || bssid.is_multicast()) return;
    ApEntry* e = find_or_add(bssid);
    if (ssid != nullptr && ssid[0] != '\0') {
        copy_ssid(e->ssid, ssid);
        e->hidden = false;
    } else if (e->ssid[0] == '\0') {
        e->hidden = true;
    }
    if (channel != 0) e->channel = channel;
    e->rssi = rssi;
    if (security != Security::Unknown) e->security = security;
    if (e->frames < UINT32_MAX) ++e->frames;
    e->last_ms = now_ms;
}

std::vector<ApEntry> ApTable::sorted_by_rssi() const {
    std::vector<ApEntry> v = entries_;
    std::stable_sort(v.begin(), v.end(),
                     [](const ApEntry& a, const ApEntry& b) { return a.rssi > b.rssi; });
    return v;
}

ProbeLog::ProbeLog(std::size_t capacity) : capacity_(capacity == 0 ? 1 : capacity) {
    entries_.reserve(capacity_);
}

void ProbeLog::observe(const ParsedFrame& f, std::uint32_t now_ms) {
    if (!f.valid || !f.is_probe_request()) return;
    if (!f.has_ssid || f.ssid_hidden || f.ssid[0] == '\0') return;  // wildcard probe

    for (auto& x : entries_) {
        if (std::strncmp(x.ssid, f.ssid, sizeof(x.ssid)) == 0) {
            if (x.count < UINT32_MAX) ++x.count;
            x.last_ms = now_ms;
            return;
        }
    }
    ProbeEntry* e = nullptr;
    if (entries_.size() >= capacity_) {
        e = &entries_[oldest(entries_)];
        *e = ProbeEntry{};
    } else {
        entries_.push_back(ProbeEntry{});
        e = &entries_.back();
    }
    copy_ssid(e->ssid, f.ssid);
    e->count = 1;
    e->last_ms = now_ms;
}

std::vector<ProbeEntry> ProbeLog::sorted_by_count() const {
    std::vector<ProbeEntry> v = entries_;
    std::stable_sort(v.begin(), v.end(), [](const ProbeEntry& a, const ProbeEntry& b) {
        return a.count > b.count;
    });
    return v;
}

}  // namespace sentry
