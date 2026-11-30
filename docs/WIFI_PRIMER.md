<!-- SPDX-License-Identifier: MIT -->
# Wi-Fi の仕組みとセキュリティ 入門 / Wi-Fi Primer

このツールを理解し、自己学習を続けるための Wi-Fi(IEEE 802.11)入門です。
攻撃の手順は扱いません。**仕組み・脅威の種類・守り方**を、本リポジトリのコードと
結びつけて説明します。

## 1. フレームの種類

802.11 のフレームは大きく3種類:**管理**・**制御**・**データ**。接続前のやりとりを
担う管理フレームは**暗号化されず**、受信するだけで多くの情報が得られます。本ツールは
管理フレームのみを観測します(`lib/sentry_core/src/dot11.cpp`)。

- Beacon(`0x8`):AP が定期送信。SSID・チャネル・暗号化方式(RSN要素)を含む。
- Probe Request(`0x4`):端末が SSID を探す。
- Deauthentication(`0xC`)/ Disassociation(`0xA`):切断通知。

## 2. 接続の流れ

1. **スキャン** — Beacon を聞く / Probe で探す。
2. **認証(Authentication)** — Open System 認証。WPA2/3 では形骸化。
3. **アソシエーション(Association)** — AP に端末を紐付け(=「接続」の実体)。
4. **4-way handshake** — WPA2/3 で暗号鍵(PTK)を確立。以降のデータは暗号化。

① 〜 ③ は暗号化前の管理フレームなので観測可能です。これが「受信だけで AP 一覧・
暗号化方式・隠し SSID がわかる」理由です。deauth/disassoc は ③ の紐付けを壊すフレーム
で、短時間の乱発は切断攻撃の兆候です(`detectors.cpp` の deauth フラッド検知)。

## 3. 暗号化方式

| 方式 | 見分け方(Beacon) | 安全性 |
|---|---|---|
| OPEN | Privacy ビットなし・RSN なし | 暗号化なし |
| WEP | Privacy ビットあり・RSN なし | 鍵回復が確立。危険 |
| WPA (TKIP) | ベンダー要素 00-50-F2-01 | 現実的な攻撃あり。非推奨 |
| WPA2 (CCMP) | RSN・AKM=PSK(2) | 弱いパスフレーズに注意 |
| WPA3 (SAE) | RSN・AKM=SAE(8) | オフライン辞書攻撃に耐性 |
| WPA2/WPA3 | PSK と SAE が同居 | 移行モード。ダウングレード注意 |

判定は `dot11.cpp` の `classify_rsn()` が RSN 要素の AKM スイート(00-0F-AC:n)を
読んで行います(接続せずに分類)。

### RSN 要素のバイト構造(TLV)

Beacon を 1 枚受信し、RSN 情報要素(EID=48)を読むだけで方式が判ります:

```
30 14              ; EID=48(RSN), 長さ=20
01 00              ; version = 1
00 0F AC 04        ; group cipher = CCMP
01 00  00 0F AC 04 ; pairwise count=1, suite=CCMP
01 00  00 0F AC 08 ; AKM count=1, suite = 00-0F-AC:8 = SAE
00 00              ; RSN capabilities
```

AKM スイートの最後の 1 バイトが方式を決めます:`2`=PSK(WPA2)、`8`=SAE(WPA3)、
両方が並べば移行モード。`classify_rsn()` はこのバイトを読んで分類します。情報要素は
TLV(型・長さ・値)なので、**長さを信用せず残りバッファと照合**するのが安全
([docs/SECURE_CODING.md](SECURE_CODING.md) の ARR30-C)。

## 4. 脅威と攻撃事例(公知)

手順ではなく、実在する攻撃の分類と影響です。

| 脅威 | 代表的な事例 | 影響 |
|---|---|---|
| 盗聴(暗号の弱さ) | WEP の鍵回復 | 通信内容が復元される |
| なりすまし AP | Evil Twin / 不正 AP | 中間者・認証情報の窃取 |
| 強制切断 | deauth/disassoc の乱発 | 通信妨害・再接続誘発 |
| 鍵の再インストール | KRACK(2017, WPA/WPA2) | 実装次第で盗聴可能に |
| 簡易接続の穴 | WPS PIN 総当り(Reaver, 2011) | ネットワークへ侵入 |
| 新方式の穴 | Dragonblood(2019, WPA3) | ダウングレード等の糸口 |

**「隠す・フィルタする」は防御になりません。** SSID ステルスは接続要求で露見し、
MAC アドレスフィルタは詐称が容易です。隠蔽・識別は暗号化や認証の代わりにはなりません。

## 5. どう守るか(多層防御)

1. **強い暗号**:WPA2-CCMP 以上、可能なら WPA3(SAE)。OPEN/WEP/TKIP を避ける。
2. **管理フレーム保護(PMF, 802.11w)**:deauth 偽装を防ぐ。WPA3 では必須。
3. **上位レイヤで二重化**:HTTPS / VPN。Wi-Fi の暗号を信用しすぎない(認証≠暗号化)。
4. **機器を最新に**:KRACK・Dragonblood は更新で対策済み。
5. **不要機能を切る**:WPS 無効化、自動接続 SSID の整理。
6. **見える化(監視)**:オープン AP・隠し SSID・deauth 乱発・なりすましを検知する
   ← 本ツールの役割。

作る側は**セキュアコーディング**で脆弱性を作り込まない([docs/SECURE_CODING.md](SECURE_CODING.md))、
運用側は**監視**で早く気づく。本ツールは後者を、受信専用・自分のネットワーク向けに
体験するための教材です。
