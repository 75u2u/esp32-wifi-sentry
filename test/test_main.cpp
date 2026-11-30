// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
#include "support/check.hpp"

int main() {
    std::printf("WiFi Sentry core test suite\n\n");
    return sentrytest::run_all();
}
