// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
#ifndef SENTRY_VERSION_HPP
#define SENTRY_VERSION_HPP

#define SENTRY_VERSION_MAJOR 0
#define SENTRY_VERSION_MINOR 1
#define SENTRY_VERSION_PATCH 0
#define SENTRY_VERSION_STRING "0.1.0"

namespace sentry {
inline const char* version() {
    return SENTRY_VERSION_STRING;
}
}  // namespace sentry

#endif  // SENTRY_VERSION_HPP
