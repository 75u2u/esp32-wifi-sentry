// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WiFi Sentry contributors
//
// ====================  あなたが書くファイル  ====================
// WEP の IV(初期化ベクトル)を受信フレームから読み取り、再利用を数える関数を
// 実装します。目的は「WEP がなぜ割れるのか」を観察で理解すること。
// 復号も鍵回復も行いません(IV は平文フィールドです)。
//
// 下の TODO を埋めて、`wep_iv_test` が全部 pass すればゴール。
// 各ステップには、守るべき CERT C / MISRA C のルールを書いています。
// =================================================================
#include "wep_iv.hpp"

namespace lab {

// 背景:WEP データフレームの構造(受信したバイト列)
//   [MACヘッダ 24B(QoS なら +2、4アドレスなら +6)]
//   [IV 3B][Key ID 1B]        ← ここまで平文。IV はこの先頭 3 バイト(リトルエンディアン)
//   [暗号化データ ...][ICV 4B] ← ここから先は暗号化。読まない・触らない
//
// WEP かどうかの判定:
//   - Frame Control のタイプが Data (bits2-3 == 2)
//   - Frame Control の Protected ビット(2バイト目 0x40)が 1
//   - Key ID バイトの Ext IV ビット(0x20)が 0(1 なら TKIP/CCMP で WEP ではない)

bool extract_wep_iv(const std::uint8_t* data, std::size_t len, std::uint32_t* iv) {
    // CERT C EXP34-C:ポインタを使う前に NULL でないことを確かめる。
    // TODO: data か iv が nullptr なら false を返す。

    // CERT C ARR30-C / CWE-125:読む前に長さを確かめる。
    // TODO: len が MAC ヘッダ(24)未満なら false。

    // TODO: Data フレームか?(data[0] のビット2-3 が 2)でなければ false。

    // TODO: Protected ビット(data[1] & 0x40)が立っていなければ false。

    // ヘッダ長を求める(MISRA:マジックナンバーは意味のある形で)。
    // TODO: hdr = 24; ToDS&&FromDS(data[1] の下位2ビットが both 1)なら +6;
    //       QoS データ(data[0] & 0x80)なら +2。

    // CERT C ARR30-C:IV(3)+KeyID(1)=4 バイトを読む前に境界チェック。
    // TODO: hdr + 4 > len なら false。

    // TODO: Ext IV ビット(data[hdr + 3] & 0x20)が立っていれば WEP ではない → false。

    // CERT C INT30-C:符号なしで 24bit を組み立てる(符号付きの左シフトは避ける)。
    // TODO: *iv = data[hdr] | (data[hdr+1] << 8) | (data[hdr+2] << 16) を
    //       uint32_t にキャストしながら組み立て、true を返す。

    (void)data;
    (void)len;
    (void)iv;
    return false;  // ← 実装したらこの行は不要
}

IvTracker::IvTracker(std::size_t capacity) : cap_(capacity == 0 ? 1 : capacity) {
    ring_.resize(cap_);
}

bool IvTracker::record(std::uint32_t iv) {
    // TODO: 既に保持している IV(先頭 count_ 個)に iv があれば true(=再利用)。
    // TODO: なければ ring_[head_] に書き、head_ を (head_+1) % cap_ に進め、
    //       count_ を cap_ まで増やして、false を返す。
    // MISRA:ループ境界に count_ を使い、配列外参照をしない(ARR30-C)。
    (void)iv;
    return false;  // ← 実装したらこの行は不要
}

}  // namespace lab
