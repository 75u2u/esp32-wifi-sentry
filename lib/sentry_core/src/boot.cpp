// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
#include "sentry/boot.hpp"

#include <cstdio>

#include "sentry/sanitize.hpp"

namespace sentry {

const char* boot_banner() {
    return "\n"
           " _       ___ _______    _____            __\n"
           "| |     / (_) ____(_)  / ___/___  ____  / /________  __\n"
           "| | /| / / / /_  / /   \\__ \\/ _ \\/ __ \\/ __/ ___/ / / /\n"
           "| |/ |/ / / __/ / /   ___/ /  __/ / / / /_/ /  / /_/ /\n"
           "|__/|__/_/_/   /_/   /____/\\___/_/ /_/\\__/_/   \\__, /\n"
           "                                              /____/\n"
           "\n"
           "   ~~ ((( o ))) ~~   Wi-Fi / BLE airspace monitor for ESP32\n"
           "=================================================================\n";
}

std::string boot_line(std::uint32_t uptime_ms, BootStatus status,
                      const std::string& what) {
    const char* tag = "[  OK  ]";
    switch (status) {
        case BootStatus::Ok:
            tag = "[  OK  ]";
            break;
        case BootStatus::Failed:
            tag = "[FAILED]";
            break;
        case BootStatus::Info:
            tag = "[ INFO ]";
            break;
        case BootStatus::Skipped:
            tag = "[ SKIP ]";
            break;
    }
    char head[32];
    std::snprintf(head, sizeof(head), "[%5lu.%03lu] %s ",
                  static_cast<unsigned long>(uptime_ms / 1000),
                  static_cast<unsigned long>(uptime_ms % 1000), tag);
    return std::string(head) + sanitize_for_log(what, 60);
}

std::string boot_summary(unsigned ok, unsigned total) {
    char buf[64];
    if (ok == total) {
        std::snprintf(buf, sizeof(buf), "Boot finished: %u/%u OK", ok, total);
    } else {
        std::snprintf(buf, sizeof(buf), "Boot finished with %u failure(s): %u/%u OK",
                      total - ok, ok, total);
    }
    return std::string(buf);
}

}  // namespace sentry
