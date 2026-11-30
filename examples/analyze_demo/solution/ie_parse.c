// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
//
// ie_parse.c の修正版(模範解答)。関数は元のファイルと同じ3つ。
//   指摘1 未初期化の変数        → 初期値を入れる            (CERT EXP33-C)
//   指摘2 範囲外への書き込み    → 入れ物の大きさを受け取る  (CERT ARR30-C / STR31-C)
//   見逃された3つ目(長さの確認) → 読む前に残りを確かめる    (CERT ARR30-C)
#include <stddef.h>
#include <stdint.h>
#include <string.h>

// 受信フレームの先頭4バイトを合計する。4バイト無ければ -1。
int sum_header(const uint8_t *buf, size_t len) {
    if (buf == NULL || len < 4) return -1;      // EXP34-C / ARR30-C
    int total = 0;                              // 指摘1: 初期値を入れる
    for (int i = 0; i < 4; i++) {
        total += buf[i];
    }
    return total;
}

// SSID(ssid_len バイト)を label(label_sz バイト)へ写す。写した文字数を返す。
size_t copy_label(const uint8_t *ssid, size_t ssid_len, char *label, size_t label_sz) {
    if (ssid == NULL || label == NULL || label_sz == 0) return 0;
    size_t n = ssid_len;
    if (n > label_sz - 1) n = label_sz - 1;     // 指摘2: 入る分だけ
    memcpy(label, ssid, n);
    label[n] = '\0';                            // 必ず終わりの印を付ける
    return n;
}

// 情報要素の個数を数える。中身が最後まで届いていない要素は数えない。
int count_ies(const uint8_t *buf, size_t len) {
    if (buf == NULL) return 0;
    int count = 0;
    size_t off = 0;
    while (off + 2 <= len) {
        uint8_t elen = buf[off + 1];
        if (elen > len - (off + 2)) break;      // 3つ目: 読む前に残りを確かめる
        off += (size_t)2 + elen;
        count++;
    }
    return count;
}
