// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
#include "ble_scanner.hpp"

#include <BLEAdvertisedDevice.h>
#include <BLEDevice.h>
#include <BLEScan.h>

#include <cstring>

namespace sentry {

namespace {
BleScanner* g_active = nullptr;

// Bounded, always-NUL-terminated copy that also neutralises control bytes in
// an attacker-controlled BLE name. Copies at most n-1 bytes (CERT C STR31-C:
// size a destination for the data plus the null terminator; CWE-120).
void safe_copy(char* dst, std::size_t n, const char* src) {
    std::size_t i = 0;
    for (; src && src[i] && i < n - 1; ++i) {
        unsigned char c = static_cast<unsigned char>(src[i]);
        dst[i] = (c < 0x20 || c == 0x7F) ? '.' : static_cast<char>(c);
    }
    dst[i] = '\0';
}

class AdvCallback : public BLEAdvertisedDeviceCallbacks {
    void onResult(BLEAdvertisedDevice dev) override {
        if (g_active == nullptr) return;
        BLEAddress a = dev.getAddress();
        // The address type tells us whether it is randomised.
        bool random = dev.getAddressType() == BLE_ADDR_TYPE_RANDOM;
        const char* name = dev.haveName() ? dev.getName().c_str() : "";
        g_active->record(a.toString().c_str(), random, name, dev.getRSSI());
    }
};

AdvCallback g_cb;
}  // namespace

bool BleScanner::begin() {
    if (initialized_) return true;
    BLEDevice::init("");  // empty device name: we do not advertise ourselves
    initialized_ = true;
    return true;
}

void BleScanner::record(const char* addr, bool random_addr, const char* name,
                        std::int8_t rssi) {
    std::uint32_t now = millis();
    // Update existing entry if the address matches.
    for (auto& d : table_) {
        if (d.used && std::strncmp(d.addr, addr, sizeof(d.addr)) == 0) {
            d.rssi = rssi;
            d.last_seen_ms = now;
            if (name && name[0]) safe_copy(d.name, sizeof(d.name), name);
            return;
        }
    }
    // Otherwise take a free slot, or evict the least-recently-seen.
    BleDevice* slot = nullptr;
    for (auto& d : table_) {
        if (!d.used) {
            slot = &d;
            break;
        }
    }
    if (slot == nullptr) {
        slot = &table_[0];
        for (auto& d : table_)
            if (d.last_seen_ms < slot->last_seen_ms) slot = &d;
    }
    slot->used = true;
    slot->rssi = rssi;
    slot->random_addr = random_addr;
    slot->last_seen_ms = now;
    safe_copy(slot->addr, sizeof(slot->addr), addr);
    safe_copy(slot->name, sizeof(slot->name), (name && name[0]) ? name : "");
}

void BleScanner::scan(std::uint32_t seconds) {
    if (!initialized_) return;
    g_active = this;
    BLEScan* s = BLEDevice::getScan();
    s->setAdvertisedDeviceCallbacks(&g_cb, /*wantDuplicates=*/false);
    s->setActiveScan(false);  // PASSIVE: never send scan requests
    s->setInterval(100);
    s->setWindow(99);
    s->start(seconds, false);
    s->clearResults();
    s->stop();
    g_active = nullptr;
}

std::size_t BleScanner::count() const {
    std::size_t n = 0;
    for (const auto& d : table_)
        if (d.used) ++n;
    return n;
}

}  // namespace sentry
