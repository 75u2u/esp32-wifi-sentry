// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
//
// 静的解析ハンズオン用の題材(受信データのパース)。3つのバグを含む。
// cppcheck を実行して指摘を読み、直してから再実行する流れを体験する。
#include <stdint.h>
#include <string.h>

// 受信フレームの先頭4バイトを合計する。
int sum_header(const uint8_t *buf) {
    int total;                       // BUG1: 未初期化のまま加算に使う
    for (int i = 0; i < 4; i++) {
        total += buf[i];
    }
    return total;
}

// SSID(最大32バイト)を固定長ラベルへ写す。
void copy_label(const uint8_t *ssid) {
    char label[8];
    memcpy(label, ssid, 32);         // BUG2: 8バイトの領域に32バイト書く
}

// 情報要素の個数を数える。
int count_ies(const uint8_t *buf, size_t len) {
    int count = 0;
    size_t off = 0;
    while (off + 2 <= len) {
        uint8_t elen = buf[off + 1];
        off += 2 + elen;             // BUG3: len を超えても進む(境界未確認)
        count++;
    }
    return count;
}
