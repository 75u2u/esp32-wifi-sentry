<!-- SPDX-License-Identifier: MIT -->
# WiFi Sentry

ESP32 1台で作る、電波を聞いて調べる Wi-Fi / BLE セキュリティ監視デバイスです。
セキュアコーディング(CERT C/C++・MISRA C/C++)を手を動かして学ぶための教材として作っています。

*A listening Wi-Fi and BLE monitor for the ESP32 (no attack frames), built as a teaching project for secure embedded C/C++.*

> **攻撃用の電波は送りません。** 切断フレームの送信、偽のアクセスポイント、ビーコンの偽装、
> フレームの注入などの機能はありません。送信するのは、アクティブスキャン(`scan active`)で
> 送る Probe Request だけです(スマートフォンなどが Wi-Fi を探すときと同じもの)。
> 任意のフレームを送る API が入っていないことは、CIで自動的に検査しています
> ([`scripts/check_receive_only.sh`](scripts/check_receive_only.sh))。
> 使用するのは、自分が管理するネットワーク、または許可されたネットワークだけにしてください。
> 法律上の注意は [`docs/LEGAL.md`](docs/LEGAL.md) を読んでください。

## できること

| 機能 | 内容 |
|---|---|
| アクセスポイントの一覧 | SSID、BSSID、チャンネル、暗号化方式(OPEN / WEP / WPA / WPA2 / WPA3) |
| 弱い設定の警告 | 暗号化なし、WEP、WPA-TKIP のネットワークを警告する |
| Deauth フラッドの検知 | 切断フレームが短時間に多数届いたら警告する |
| ステルスSSIDの検知 | SSIDを空にしたビーコンを見つける |
| Evil Twin の検知 | 同じSSIDを複数のBSSIDが使っていたら警告する |
| Probe Request の観測 | ランダム化されたMACアドレスも見分ける |
| パケットキャプチャ | 自分のネットワークの通信だけを `.pcap` に保存し、Wireshark で開ける |
| BLE スキャン | 周りの機器の信号を受信するだけで、接続はしない |
| 操作と表示 | シリアルのコマンドで操作する。警告はシリアル出力とLEDの点滅で知らせる |

## はじめかた

PCだけで、ESP32なしでも試せます。

```bash
cmake -S . -B build
cmake --build build
ctest --test-dir build -C Debug
```

最後に `100% tests passed` と表示されれば成功です。ツールのインストール方法は
[`docs/SETUP.md`](docs/SETUP.md) を見てください。

ESP32 に書き込んで、シリアルから操作します([PlatformIO](https://platformio.org/) を使います)。

```bash
pio run -e esp32dev -t upload     # 監視デバイス本体を書き込む
pio device monitor                # シリアルを開き、help と入力して Enter
```

ESP32 はどのネットワークにも接続せず、自分のネットワークも作りません。ふだんは電波を受信する
だけで、`scan active` を打ったときだけ Probe Request を送ります。操作はすべてUSBのシリアルで行います。Arduino IDE のシリアルモニタを使う場合は、速度を
115200 baud、改行を「LFのみ」または「CRおよびLF」にします。

| コマンド | 内容 |
|---|---|
| `help` | コマンドの一覧 |
| `status` | 受信の状態(チャネル、受信数、AP数、警告数) |
| `scan` / `scan active` | 全チャネルをスキャンして AP の一覧を更新する。`scan` は受信だけ(パッシブ)、`scan active` は Probe Request を送る |
| `aps [n]` | 周りのAPを電波の強い順に表示(SSID、BSSID、チャネル、RSSI、暗号化方式、WPS) |
| `alerts [n]` | 最近の警告 |
| `probes` | 周りの端末が探しているネットワーク名(端末のMACアドレスは記録しない) |
| `ble` | 周りのBLE機器 |
| `ch <1-13>` | 1つのチャネルだけを受信する(切り替えを止める) |
| `hop on` / `hop off` | チャネル 1 → 6 → 11 の自動切り替え |
| `watch on` / `watch off` | 5秒ごとの `[status]` 行の表示 |
| `clear` | 記録したAP、Probe、警告を消す |

`scan active` 以外のコマンドは電波を送信しません。コマンドの読み取りと表示の整形は `lib/sentry_core`
(`console.cpp`、`ap_table.cpp`)にあり、PCのテストで確かめられます。

起動すると、ロゴのあとに Linux の起動画面のような行が並び、各部品が正常に起動したかが分かります。

```
[    0.312] [  OK  ] Started serial port (115200 baud)
[    0.318] [  OK  ] Initialized Wi-Fi radio (not connected to any network)
[    0.402] [  OK  ] Started promiscuous receiver on channel 6
[    0.655] [  OK  ] Started BLE scanner (passive, every 30 s)
Boot finished: 6/6 OK
```

## 教材の構成

| フォルダ | 中身 |
|---|---|
| `lib/sentry_core/` | 解析・検知の中心部分。ESP32 に依存せず、PCでテストできる |
| `firmware/`, `src/` | ESP32 用のコード(受信、BLE、シリアルのコマンド、LED) |
| `test/` | PCで動く単体テスト |
| `examples/arduino/` | Arduino IDE でそのまま開けるスケッチ。Wi-Fi スキャナーの脆弱版と修正版(講義の STEP 2–4 で使用) |
| `examples/analyze_demo/` | 静的解析(cppcheck)の練習用コード |
| `exercises/` | 自分でコードを書く演習 |
| `ctf/` | CTF(仮想マシンの中で CTFd を動かす) |
| `docs/` | 解説ドキュメント |

## ドキュメント

| ファイル | 内容 |
|---|---|
| [`docs/SETUP.md`](docs/SETUP.md) | 環境構築 |
| [`docs/EXERCISES.md`](docs/EXERCISES.md) | 手を動かす実験と課題 |
| [`docs/SECURE_CODING.md`](docs/SECURE_CODING.md) | 信頼境界の考え方と、CERT C / MISRA のルールとコード・テストの対応 |
| [`docs/WIFI_PRIMER.md`](docs/WIFI_PRIMER.md) | Wi-Fi(802.11)の仕組み、脅威、守り方 |
| [`docs/CVE_LAB.md`](docs/CVE_LAB.md) | 既知の脆弱性が成り立つ「条件」を、受信だけで見つける方法 |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | 全体の設計 |
| [`docs/LEGAL.md`](docs/LEGAL.md) | 電波法・不正アクセス禁止法などの注意 |
| [`ctf/README.md`](ctf/README.md) | CTF の始め方(初級・中級・上級の12問) |

## 設定を変える

チャンネル、BLE スキャンの間隔、検知のしきい値、pcap の上限サイズ、接続方式は
[`firmware/include/app_config.hpp`](firmware/include/app_config.hpp) で変更できます。
既存のWi-Fiに接続させる場合は、`-DSENTRY_NET_MODE=::sentry::cfg::NetMode::Station` を付けてビルドします。

## 改良の提案・脆弱性の報告

Issue と Pull Request を歓迎します。[`CONTRIBUTING.md`](CONTRIBUTING.md) を読んでください。
新しい検知ルールは `lib/sentry_core` に、テストと一緒に追加します。電波を送信する機能は受け付けません。
この教材の脆弱性を見つけた場合は [`SECURITY.md`](SECURITY.md) の手順で報告してください。

## ライセンス

MIT([`LICENSE`](LICENSE))
