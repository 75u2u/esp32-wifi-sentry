// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
#include "pcap_file.hpp"

namespace sentry {

bool LittleFsSink::open(const char* path, std::uint32_t max_bytes) {
    close();
    file_ = LittleFS.open(path, "w");
    if (!file_) return false;
    written_ = 0;
    max_bytes_ = max_bytes;
    return true;
}

void LittleFsSink::close() {
    if (file_) {
        file_.flush();
        file_.close();
    }
    written_ = 0;
}

bool LittleFsSink::write(const std::uint8_t* p, std::size_t n) {
    if (!file_) return false;
    if (written_ + n > max_bytes_) return false;  // enforce the flash cap
    std::size_t w = file_.write(p, n);
    if (w != n) return false;
    written_ += static_cast<std::uint32_t>(n);
    return true;
}

}  // namespace sentry
