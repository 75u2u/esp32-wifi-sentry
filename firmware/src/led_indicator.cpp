// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
#include "led_indicator.hpp"

#include <Arduino.h>

namespace sentry {

LedIndicator::LedIndicator(int pin) : pin_(pin) {}

void LedIndicator::begin() {
    pinMode(pin_, OUTPUT);
    set(false);
}

void LedIndicator::set(bool on) {
    led_on_ = on;
    digitalWrite(pin_, on ? HIGH : LOW);
}

void LedIndicator::notify(Severity sev) {
    std::uint8_t n = static_cast<std::uint8_t>(sev);  // 1..3
    if (n > blinks_left_) blinks_left_ = n;           // escalate, don't stack
}

void LedIndicator::update(std::uint32_t now_ms) {
    if (blinks_left_ == 0 && !led_on_) return;
    if (static_cast<std::int32_t>(now_ms - next_toggle_ms_) < 0) return;

    if (led_on_) {
        set(false);
        if (blinks_left_ > 0) --blinks_left_;
        next_toggle_ms_ = now_ms + kHalfPeriodMs;
    } else if (blinks_left_ > 0) {
        set(true);
        next_toggle_ms_ = now_ms + kHalfPeriodMs;
    }
}

}  // namespace sentry
