// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
//
// A tiny, dependency-free test harness. We avoid pulling an external framework
// so the host test build needs nothing but a C++17 compiler -- handy in CI and
// for contributors on locked-down machines.
#ifndef SENTRY_TEST_CHECK_HPP
#define SENTRY_TEST_CHECK_HPP

#include <cstdio>
#include <functional>
#include <string>
#include <vector>

namespace sentrytest {

struct Case {
    std::string name;
    std::function<void()> fn;
};

inline std::vector<Case>& registry() {
    static std::vector<Case> cases;
    return cases;
}

inline int& failures() {
    static int f = 0;
    return f;
}

inline const char*& current() {
    static const char* c = "";
    return c;
}

struct Registrar {
    Registrar(const char* name, std::function<void()> fn) {
        registry().push_back({name, std::move(fn)});
    }
};

inline void report_fail(const char* file, int line, const std::string& expr) {
    ++failures();
    std::fprintf(stderr, "  [FAIL] %s\n    at %s:%d\n    %s\n", current(), file, line,
                 expr.c_str());
}

inline int run_all() {
    int passed = 0;
    for (auto& c : registry()) {
        current() = c.name.c_str();
        int before = failures();
        c.fn();
        if (failures() == before) {
            ++passed;
            std::printf("  [ ok ] %s\n", c.name.c_str());
        }
    }
    std::printf("\n%d/%zu test cases passed, %d check failure(s)\n", passed,
                registry().size(), failures());
    return failures() == 0 ? 0 : 1;
}

}  // namespace sentrytest

#define TEST_CASE(name)                                     \
    static void name();                                     \
    static ::sentrytest::Registrar reg_##name(#name, name); \
    static void name()

#define CHECK(cond)                                                        \
    do {                                                                   \
        if (!(cond)) ::sentrytest::report_fail(__FILE__, __LINE__, #cond); \
    } while (0)

#define CHECK_EQ(a, b)                                                                \
    do {                                                                              \
        auto _va = (a);                                                               \
        auto _vb = (b);                                                               \
        if (!(_va == _vb))                                                            \
            ::sentrytest::report_fail(__FILE__, __LINE__, std::string(#a " == " #b)); \
    } while (0)

#endif  // SENTRY_TEST_CHECK_HPP
