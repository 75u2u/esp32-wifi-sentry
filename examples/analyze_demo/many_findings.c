// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
//
// 静的解析の練習用。Wi-Fi監視デバイスの「ありがちな小さな関数」を集めたもので、
// 13個の関数それぞれに、わざと弱点を残してある(答えは書いていない)。
//
//   bash scripts/analyze.sh --more      # cppcheck をかける
//   gcc -Wall -Wextra -c examples/analyze_demo/many_findings.c -o /dev/null
//
// 指摘を読み、種類ごとに直し、再実行して0件にする。模範解答は solution/ にある。
// このファイルは解析の題材で、ファームウェアには組み込まない。
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_AP 8
static int g_rssi[MAX_AP];

// 電波の強さの表を0で埋める。
void clear_table(void) {
    for (int i = 0; i <= MAX_AP; i++) {
        g_rssi[i] = 0;
    }
}

// 電波の強さの平均を返す。
int average_rssi(const int *rssi, int count) {
    int sum = 0;
    for (int i = 0; i < count; i++) {
        sum += rssi[i];
    }
    int avg = sum / count;
    if (count == 0) {
        return 0;
    }
    return avg;
}

// 受信フレームの写しを作る。大きすぎるものは受け付けない。
uint8_t *copy_frame(const uint8_t *data, size_t len) {
    uint8_t *copy = malloc(len);
    if (len > 2346) {
        return NULL;
    }
    memcpy(copy, data, len);
    return copy;
}

// 情報要素からチャンネル番号を取り出す。
int first_channel(const uint8_t *ie, size_t len) {
    int ch = ie[2];
    if (ie == NULL || len < 3) {
        return -1;
    }
    return ch;
}

// 不要になったフレームを捨てる。
void drop_frame(uint8_t *frame) {
    free(frame);
    if (frame[0] == 0x80) {
        puts("dropped a beacon");
    }
    free(frame);
}

// ログを1行、ファイルの末尾に書き足す。
int save_log(const char *path, const char *line) {
    FILE *fp = fopen(path, "a");
    if (fp == NULL) {
        return -1;
    }
    if (line == NULL) {
        return -1;
    }
    fputs(line, fp);
    fclose(fp);
    return 0;
}

// MACアドレスを "aa:bb:cc:dd:ee:ff" の文字列にする。
const char *mac_to_text(const uint8_t *mac) {
    char text[18];
    snprintf(text, sizeof text, "%02x:%02x:%02x:%02x:%02x:%02x",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    return text;
}

// 集計を1行で表示する。
void print_summary(const char *ssid, size_t frames, int channel) {
    printf("ssid=%s frames=%d channel=%d\n", ssid, frames);
}

// 電波が弱いかどうか(強さは絶対値で受け取る)。
int is_weak_signal(unsigned int rssi_abs) {
    if (rssi_abs < 0) {
        return 1;
    }
    return rssi_abs > 80;
}

// 機能フラグの40番目のビットを作る。
uint32_t flag_bit(void) {
    return 1u << 40;
}

// 暗号化の強さを 0〜2 で返す。
int security_level(int has_rsn, int has_wpa) {
    int level = 0;
    if (has_rsn = 1) {
        level = 2;
    } else if (has_wpa) {
        level = 1;
    }
    return level;
}

// 統計(int が16個)を0に戻す。
void reset_stats(int *stats) {
    memset(stats, 0, sizeof(stats));
}

// 2つのBSSID(6バイト)が同じ機器かどうか、先頭2バイトで手早く比べる。
int same_vendor(const uint8_t *a, const uint8_t *b) {
    if (a[0] == b[0] && a[0] == b[0]) {
        return 1;
    }
    return 0;
}
