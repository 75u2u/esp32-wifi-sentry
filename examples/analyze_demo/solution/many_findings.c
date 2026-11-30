// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
//
// many_findings.c の修正版(模範解答)。各関数のコメントに、直した指摘と
// 対応する CERT C のルールを書いてある。
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_AP 8
#define STATS_COUNT 16
static int g_rssi[MAX_AP];

// arrayIndexOutOfBounds: 添字は 0 〜 MAX_AP-1。<= を < に。(ARR30-C)
void clear_table(void) {
    for (int i = 0; i < MAX_AP; i++) {
        g_rssi[i] = 0;
    }
}

// zerodivcond: 割る前に0でないことを確かめる。(INT33-C)
int average_rssi(const int *rssi, int count) {
    if (rssi == NULL || count <= 0) {
        return 0;
    }
    int sum = 0;
    for (int i = 0; i < count; i++) {
        sum += rssi[i];
    }
    return sum / count;
}

// memleak: 確保の前に検査する。確保の失敗も確かめる。(MEM31-C / ERR33-C)
uint8_t *copy_frame(const uint8_t *data, size_t len) {
    if (data == NULL || len == 0 || len > 2346) {
        return NULL;
    }
    uint8_t *copy = malloc(len);
    if (copy == NULL) {
        return NULL;
    }
    memcpy(copy, data, len);
    return copy;                       // 呼び出し側が free する
}

// nullPointerRedundantCheck: 使う前に検査する。(EXP34-C)
int first_channel(const uint8_t *ie, size_t len) {
    if (ie == NULL || len < 3) {
        return -1;
    }
    return ie[2];
}

// doubleFree / 解放後の使用: 読んでから1回だけ解放する。(MEM30-C)
void drop_frame(uint8_t *frame) {
    if (frame == NULL) {
        return;
    }
    if (frame[0] == 0x80) {
        puts("dropped a beacon");
    }
    free(frame);
}

// resourceLeak: 開く前に検査し、開いたら必ず閉じる。(FIO42-C)
int save_log(const char *path, const char *line) {
    if (path == NULL || line == NULL) {
        return -1;
    }
    FILE *fp = fopen(path, "a");
    if (fp == NULL) {
        return -1;
    }
    int rc = (fputs(line, fp) == EOF) ? -1 : 0;
    if (fclose(fp) != 0) {
        rc = -1;
    }
    return rc;
}

// returnDanglingLifetime: 入れ物は呼び出し側が用意する。(DCL30-C)
int mac_to_text(const uint8_t *mac, char *out, size_t out_sz) {
    if (mac == NULL || out == NULL || out_sz < 18) {
        return -1;
    }
    snprintf(out, out_sz, "%02x:%02x:%02x:%02x:%02x:%02x",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    return 0;
}

// wrongPrintfScanfArgNum / invalidPrintfArgType: 書式と引数を合わせる。(FIO47-C)
void print_summary(const char *ssid, size_t frames, int channel) {
    printf("ssid=%s frames=%zu channel=%d\n", ssid, frames, channel);
}

// unsignedLessThanZero: 符号なしは負にならない。意味のない検査を消す。(INT02-C)
int is_weak_signal(unsigned int rssi_abs) {
    return rssi_abs > 80;
}

// shiftTooManyBits: ずらす量は型の幅より小さく。範囲を確かめる。(INT34-C)
uint32_t flag_bit(unsigned int n) {
    if (n >= 32) {
        return 0;
    }
    return (uint32_t)1 << n;
}

// knownConditionTrueFalse: 条件の中の = は代入。比べるだけにする。(EXP45-C)
int security_level(int has_rsn, int has_wpa) {
    int level = 0;
    if (has_rsn) {
        level = 2;
    } else if (has_wpa) {
        level = 1;
    }
    return level;
}

// pointerSize: sizeof(ポインタ) は中身の大きさではない。(ARR01-C)
void reset_stats(int *stats) {
    if (stats == NULL) {
        return;
    }
    memset(stats, 0, sizeof(stats[0]) * STATS_COUNT);
}

// duplicateExpression: 写し間違い。2バイト目も比べる。(MSC12-C)
int same_vendor(const uint8_t *a, const uint8_t *b) {
    if (a == NULL || b == NULL) {
        return 0;
    }
    return a[0] == b[0] && a[1] == b[1];
}
