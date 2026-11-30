// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
//
// Output-encoding helpers. SSIDs are attacker-controlled: a rogue AP can
// advertise an SSID containing HTML, quotes, ANSI escapes or control bytes.
// Every path that renders an SSID into HTML or a log line must encode it
// first. (CERT C STR02-C / CWE-79, CWE-117.)
#ifndef SENTRY_SANITIZE_HPP
#define SENTRY_SANITIZE_HPP

#include <string>

namespace sentry {

/// HTML-escape `in` for safe insertion into element text or a quoted
/// attribute. Escapes & < > " ' and replaces control characters (except none
/// are allowed through) with U+FFFD so terminal/markup injection is impossible.
std::string html_escape(const std::string& in);

/// Make an SSID safe for a single-line log record: control characters and
/// newlines become '.', and the result is truncated to `max_len` bytes on a
/// UTF-8 boundary so a multibyte sequence is never cut in half.
std::string sanitize_for_log(const std::string& ssid, std::size_t max_len = 32);

}  // namespace sentry

#endif  // SENTRY_SANITIZE_HPP
