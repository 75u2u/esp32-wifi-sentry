// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
#include <string>

#include "sentry/boot.hpp"
#include "support/check.hpp"

using namespace sentry;

TEST_CASE(boot_line_format) {
    CHECK_EQ(boot_line(214, BootStatus::Ok, "Started serial console"),
             std::string("[    0.214] [  OK  ] Started serial console"));
    CHECK_EQ(boot_line(12345, BootStatus::Failed, "Started BLE scanner"),
             std::string("[   12.345] [FAILED] Started BLE scanner"));
}

TEST_CASE(boot_line_is_terminal_safe) {
    std::string line = boot_line(0, BootStatus::Info, "x\x1b[2Jy");
    CHECK(line.find('\x1b') == std::string::npos);
}

TEST_CASE(boot_summary_counts) {
    CHECK_EQ(boot_summary(6, 6), std::string("Boot finished: 6/6 OK"));
    CHECK_EQ(boot_summary(5, 6), std::string("Boot finished with 1 failure(s): 5/6 OK"));
}
