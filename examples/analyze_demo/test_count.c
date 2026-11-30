// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
//
// 静的解析が見つけない3つ目のバグを、テストで見つける。
//   gcc -Wall -Wextra ie_parse.c test_count.c -o test_count && ./test_count
// 直す前は FAIL、count_ies() を直すと PASS になる。
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

int count_ies(const uint8_t *buf, size_t len);

int main(void) {
    // 正しい要素が2つ: [ID=0, 長さ=1, 値1個] [ID=1, 長さ=2, 値2個]
    const uint8_t good[] = {0x00, 0x01, 0xAA, 0x01, 0x02, 0xBB, 0xCC};
    // 長さは「200」と名乗るが、実際の値は2バイトしか届いていない
    const uint8_t cut[] = {0x00, 0xC8, 0x01, 0x02};

    int a = count_ies(good, sizeof good);
    int b = count_ies(cut, sizeof cut);
    printf("good: %d (expect 2)\n", a);
    printf("cut : %d (expect 0)\n", b);
    if (a == 2 && b == 0) {
        puts("PASS");
        return 0;
    }
    puts("FAIL: 中身が届いていない要素を数えている");
    return 1;
}
