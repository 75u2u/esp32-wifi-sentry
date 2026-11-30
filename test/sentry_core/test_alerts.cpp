// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
#include "sentry/alerts.hpp"
#include "support/check.hpp"

using namespace sentry;

TEST_CASE(alert_new_and_history_order) {
    AlertEngine e;
    e.raise(AlertKind::OpenNetwork, Severity::Warning, "a", "k1", 0);
    e.raise(AlertKind::HiddenSsid, Severity::Info, "b", "k2", 1);
    CHECK_EQ(e.size(), static_cast<std::size_t>(2));
    CHECK(e.at(0) != nullptr);
    CHECK_EQ(e.at(0)->message, std::string("b"));  // newest first
    CHECK_EQ(e.at(1)->message, std::string("a"));
}

TEST_CASE(alert_coalesces_within_window) {
    AlertConfig c;
    c.coalesce_window_ms = 1000;
    AlertEngine e(c);
    int new_count = 0, repeat_count = 0;
    e.set_observer([&](const Alert&, bool is_new) {
        if (is_new)
            ++new_count;
        else
            ++repeat_count;
    });
    e.raise(AlertKind::DeauthFlood, Severity::Critical, "flood", "d:AA", 0);
    e.raise(AlertKind::DeauthFlood, Severity::Critical, "flood", "d:AA", 500);
    e.raise(AlertKind::DeauthFlood, Severity::Critical, "flood", "d:AA", 900);
    CHECK_EQ(e.size(), static_cast<std::size_t>(1));
    CHECK_EQ(e.at(0)->count, 3u);
    CHECK_EQ(new_count, 1);
    CHECK_EQ(repeat_count, 2);
}

TEST_CASE(alert_separates_after_window) {
    AlertConfig c;
    c.coalesce_window_ms = 1000;
    AlertEngine e(c);
    e.raise(AlertKind::DeauthFlood, Severity::Critical, "x", "d:AA", 0);
    e.raise(AlertKind::DeauthFlood, Severity::Critical, "x", "d:AA", 2000);
    CHECK_EQ(e.size(), static_cast<std::size_t>(2));
}

TEST_CASE(alert_severity_escalates_on_repeat) {
    AlertEngine e;
    e.raise(AlertKind::WeakCrypto, Severity::Info, "x", "k", 0);
    e.raise(AlertKind::WeakCrypto, Severity::Critical, "x", "k", 10);
    CHECK(e.at(0)->severity == Severity::Critical);
}

TEST_CASE(alert_ring_evicts_oldest) {
    AlertConfig c;
    c.history_capacity = 3;
    c.coalesce_window_ms = 0;  // never coalesce
    AlertEngine e(c);
    for (int i = 0; i < 5; ++i)
        e.raise(AlertKind::NewAccessPoint, Severity::Info, "ap" + std::to_string(i),
                "k" + std::to_string(i), i);
    CHECK_EQ(e.size(), static_cast<std::size_t>(3));
    CHECK_EQ(e.at(0)->message, std::string("ap4"));
    CHECK_EQ(e.at(2)->message, std::string("ap2"));
    CHECK_EQ(e.total_raised(), 5u);
}

TEST_CASE(alert_ids_unique_across_clear) {
    AlertEngine e;
    std::uint32_t id1 = e.raise(AlertKind::OpenNetwork, Severity::Info, "a", "k", 0);
    e.clear();
    std::uint32_t id2 = e.raise(AlertKind::OpenNetwork, Severity::Info, "b", "k", 0);
    CHECK(id1 != id2);
    CHECK_EQ(e.size(), static_cast<std::size_t>(1));
}
