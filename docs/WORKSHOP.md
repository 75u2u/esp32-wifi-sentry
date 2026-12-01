<!-- SPDX-License-Identifier: MIT -->
# ワークショップガイド / Workshop Guide

ESP32 1台で「自作Wi-Fiセキュリティ監査デバイス」を作りながら、セキュアコーディング
(CERT C/C++・MISRA C/C++)を体験する180分オンラインワークショップの教材です。
各参加者は**自分が管理する/隔離されたネットワーク**でのみ作業します。

## 到達目標

1. Wi-Fi(802.11)の管理フレームと暗号化方式の基礎を理解する
2. 「受信・検知」だけでどこまでできるかを手を動かして確かめる
3. ありがちな脆弱性(認証情報のハードコード・入力の未サニタイズ・認証なし
   エンドポイント)を**作って・気づいて・直す**
4. 対応するCERT C/C++ルールを根拠として説明できる

## 事前準備

- ESP32開発ボード1枚、USBケーブル、Arduino IDE もしくは PlatformIO
- 本リポジトリを clone
- ホスト側のユニットテストが通ることを確認(実機不要):
  ```bash
  cmake -S . -B build && cmake --build build -j && ctest --test-dir build -C Debug
  ```
- **接続レーンを決めておく**:検知結果はシリアル(USB)とLEDで観察できるため、
  Wi-Fiが使えないPCでも参加できます。USBのみ(レーン A)/ 有線+Station(B)/
  SoftAP+スマホ(C)の選び方は [docs/SETUP.md](SETUP.md) の「接続の3パターン」を参照。

## タイムテーブル(目安)

| 時間 | 内容 | 対応セクション |
|---|---|---|
| 0–18 | イントロ・法律・受信でできることの全体像 | [`docs/LEGAL.md`](LEGAL.md), README |
| 18–23 | アイスブレイク(C言語クイズ) | 下記 STEP0 |
| 23–33 | Wi-Fiの仕組み・暗号方式・脅威と攻撃事例・守り方 | [`docs/WIFI_PRIMER.md`](WIFI_PRIMER.md), `lib/sentry_core/src/dot11.cpp` |
| 33–58 | 環境構築・ホストテスト | Quick start 1 |
| 58–98 | 脆弱版を書く → 気づく | STEP1–3 |
| 113–123 | 休憩 | — |
| 123–148 | セキュア版へ直す | STEP4 |
| 148–161 | 実機で動作確認 | Quick start 2–3 |
| 161–175 | 発展:検知・pcap・アラート・BLE | `firmware/` |
| 175–180 | 振り返り・Q&A | — |

## STEP0 — アイスブレイク:C言語クイズ

```c
int x = 1;
if (x = 0) {   // ← バグ:代入と比較の取り違え
    x = 2;
}
// 4行目実行後の x は? (答: 0)
```

選択文の条件式での代入は **CERT C EXP45-C**(代入を真偽値の文脈で使わない)違反。
`-Wall`(本プロジェクトの CI で有効)はこれを警告します。

## Wi-Fi の基礎(座学)

手を動かす前に、Wi-Fi の仕組み・脅威・守り方を押さえます。詳細は
[`docs/WIFI_PRIMER.md`](WIFI_PRIMER.md)。要点だけ:

- **接続の前半(スキャン→認証→アソシエーション)は暗号化前の管理フレーム**なので、
  受信するだけで AP 一覧・暗号化方式・隠し SSID がわかる(本ツールの原理)。
- **脅威と攻撃事例(公知)**:WEP の鍵回復、Evil Twin/不正 AP、deauth 乱発、
  KRACK(2017)、WPS/Reaver(2011)、Dragonblood(2019)。手順ではなく影響を扱う。
- **「隠す・MAC フィルタ」は防御にならない**(露見・詐称が容易)。
- **守り方は多層**:強い暗号(WPA2-CCMP 以上、可能なら WPA3)、管理フレーム保護
  (PMF/802.11w)、上位レイヤの HTTPS/VPN、機器更新、WPS 無効化、そして**監視で
  気づく**(= 本ツールの役割)。

「作る側はセキュアコーディング(STEP4)、運用側は監視(STEP6)」という本講義の
二本柱は、この Wi-Fi の脅威像から導かれます。

## STEP1–3 — 脆弱版を書いて、攻撃者視点で気づく

学習用に、あえて次の脆弱性を含む「最初の版」を書きます(リポジトリの安全な実装と
対比するための題材):

1. **認証情報のハードコード** — `const char* ssid/password` をソースに直書き
2. **認証のないWeb管理エンドポイント** — 誰でも設定を読めてしまう
3. **SSIDの未サニタイズ表示** — 悪意あるSSIDのHTML/制御文字がそのまま画面に出る

自分のPCから自分のデバイスに対して確認します:

```bash
curl http://<device-ip>/            # 認証なしで見えてしまう
nmap -sV <device-ip>                # 開いているサービスの確認
# Wireshark で ip.addr == <device-ip> を観察
```

## STEP4 — セキュアコーディングで直す

まず **信頼境界**(どこからが信頼できない入力か)を押さえます。このデバイスでは
電波とHTTPから来るものはすべて不信として扱い、境界で検証・無害化します。
全体像と完全な対応表は [docs/SECURE_CODING.md](SECURE_CODING.md) にあります。

本リポジトリの実装が「直した後」の姿です。対応関係:

| 脆弱性 | 直し方 | 実装箇所 | ルール |
|---|---|---|---|
| 認証情報のハードコード | NVS(Preferences)に分離、プロビジョニングで投入 | `firmware/src/credential_store.cpp`, `src/provision.cpp` | CERT C **MSC41-C** / CWE-798 |
| 認証なしエンドポイント | HTTP Basic認証、未設定なら fail-closed | `firmware/src/web_portal.cpp` `require_auth()` | CWE-287 |
| SSIDの未サニタイズ | HTML/JSON/ログで出力エンコード | `lib/sentry_core/src/sanitize.cpp` | CERT C **STR02-C** / CWE-79, CWE-117 |
| BLE名の無制限コピー | 上限付きコピー+制御文字除去 | `firmware/src/ble_scanner.cpp` `safe_copy()` | CERT C **STR31-C** / CWE-120 |
| 時間窓の符号なし演算 | 折り返しに強い符号なし減算 | `lib/sentry_core/src/detectors.cpp` | CERT C **INT30-C** |
| 選択文での代入 | `-Wall`/`-Werror` を CI で有効化 | `CMakeLists.txt`, `.github/workflows/ci.yml` | CERT C **EXP45-C** |
| 境界チェックのないパース | 要素長を毎回 `len` と照合 | `lib/sentry_core/src/dot11.cpp` | CERT C **ARR30-C** |
| 送信経路(攻撃面) | 送信APIを持たない=受信専用 | `scripts/check_receive_only.sh` | 攻撃面の最小化 |

直したことは**テストで証明**します:

```bash
ctest --test-dir build -C Debug --output-on-failure
# 例: parse_truncated_ie_is_safe, html_escape_control_chars, ...
```

## STEP5 — 実機で動作確認

[README の Quick start](../README.md#quick-start) の手順でプロビジョニング →
本体ファーム → LittleFS を書き込み、ダッシュボードにログイン。認証が効いている
こと(未ログインで 401)を確認します。

## STEP6 — 発展

- **プロミスキャス受信**:`firmware/src/wifi_sniffer.cpp`
- **pcap保存**(自分のBSSID宛のみ):ダッシュボードの Start capture → Download
- **リアルタイムアラート**:`firmware/src/led_indicator.cpp`(深刻度で点滅回数が変化)
- **BLEパッシブスキャン**:`firmware/src/ble_scanner.cpp`

いずれも**受信専用**です。送信系APIを追加しないこと(CIの
`scripts/check_receive_only.sh` が拒否します)。

## 講師向けメモ

- 検知閾値は `sentry::DetectorConfig` で実行時に変更可。デモでは `deauth_threshold`
  を下げると発火を見せやすい。
- 検知ロジックは `lib/sentry_core` にあり、実機なしでテスト上で挙動を説明できます
  (`test/sentry_core/test_detectors.cpp`)。
