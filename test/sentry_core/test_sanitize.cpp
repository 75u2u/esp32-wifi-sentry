// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
#include "sentry/sanitize.hpp"
#include "support/check.hpp"

using namespace sentry;

TEST_CASE(html_escape_markup) {
    CHECK_EQ(html_escape("<script>alert('x')</script>"),
             std::string("&lt;script&gt;alert(&#x27;x&#x27;)&lt;/script&gt;"));
    CHECK_EQ(html_escape("a&b\"c"), std::string("a&amp;b&quot;c"));
}

TEST_CASE(html_escape_control_chars) {
    // A rogue SSID with an embedded ESC and newline must not survive.
    std::string in = "net\x1b[31m\n";
    std::string out = html_escape(in);
    CHECK(out.find('\x1b') == std::string::npos);
    CHECK(out.find('\n') == std::string::npos);
}

TEST_CASE(log_sanitize_strips_controls) {
    // Build "ab\0cd" explicitly; a "\x00cd" literal would be parsed as the
    // single code unit 0x00CD because \x consumes all following hex digits.
    const char raw[5] = {'a', 'b', '\0', 'c', 'd'};
    std::string out = sanitize_for_log(std::string(raw, 5));
    CHECK_EQ(out, std::string("ab.cd"));
    std::string nl = sanitize_for_log("line1\nline2");
    CHECK(nl.find('\n') == std::string::npos);
}

TEST_CASE(log_sanitize_truncates_on_utf8_boundary) {
    // "あ" is 3 bytes (E3 81 82). With a 4-byte budget only one full char fits.
    std::string s = "\xE3\x81\x82\xE3\x81\x82";  // "ああ"
    std::string out = sanitize_for_log(s, 4);
    CHECK_EQ(out.size(), static_cast<std::size_t>(3));  // one whole char, no split
    CHECK_EQ(out, std::string("\xE3\x81\x82"));
}

TEST_CASE(log_sanitize_respects_max_len) {
    std::string out = sanitize_for_log(std::string(100, 'A'), 32);
    CHECK_EQ(out.size(), static_cast<std::size_t>(32));
}
