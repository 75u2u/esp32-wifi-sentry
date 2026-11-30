// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
//
// Non-blocking LED alert indicator. The detector pipeline runs inside the
// Wi-Fi RX path, so the indicator must never call delay(): raise() only queues
// a blink pattern that update() drives from the main loop.
#ifndef SENTRY_LED_INDICATOR_HPP
#define SENTRY_LED_INDICATOR_HPP

#include <cstdint>

#include "sentry/alerts.hpp"

namespace sentry {

class LedIndicator {
   public:
    explicit LedIndicator(int pin);
    void begin();

    /// Queue a blink burst sized by severity (1=Info .. 3=Critical).
    void notify(Severity sev);

    /// Call frequently from loop(); advances the blink state machine.
    void update(std::uint32_t now_ms);

   private:
    void set(bool on);

    int pin_;
    std::uint8_t blinks_left_ = 0;
    bool led_on_ = false;
    std::uint32_t next_toggle_ms_ = 0;
    static constexpr std::uint32_t kHalfPeriodMs = 150;
};

}  // namespace sentry

#endif  // SENTRY_LED_INDICATOR_HPP
