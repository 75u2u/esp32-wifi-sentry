// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
//
// A sentry::ByteSink backed by a LittleFS file, with a hard byte cap so a busy
// airspace can never fill the flash. This is the on-device glue for the
// host-tested PcapWriter in sentry_core.
#ifndef SENTRY_PCAP_FILE_HPP
#define SENTRY_PCAP_FILE_HPP

#include <FS.h>
#include <LittleFS.h>

#include "sentry/pcap.hpp"

namespace sentry {

class LittleFsSink : public ByteSink {
   public:
    /// Open `path` for writing (truncating any previous capture).
    bool open(const char* path, std::uint32_t max_bytes);
    void close();
    bool is_open() const { return file_; }
    std::uint32_t written() const { return written_; }
    bool at_cap() const { return written_ >= max_bytes_; }

    bool write(const std::uint8_t* p, std::size_t n) override;

   private:
    File file_;
    std::uint32_t written_ = 0;
    std::uint32_t max_bytes_ = 0;
};

}  // namespace sentry

#endif  // SENTRY_PCAP_FILE_HPP
