<!-- SPDX-License-Identifier: MIT -->
# 実験と自己学習ガイド / Experiments & Self-study

講義中に手を動かす「実験」と、講義後に一人で続けられる「発展課題」をまとめます。
すべて **ESP32開発ボード1枚 + 自分のPC** で完結し、**自分が管理するネットワーク**でのみ
行ってください。実機がなくてもホスト側(普通のPC)だけでできるものに 🖥 を付けています。

対応プラットフォーム:**Windows / macOS / Linux**。必要なのは Git・CMake・C++17 コンパイラ・
PlatformIO(実機書き込み時)だけです。詳細は [docs/SETUP.md](SETUP.md) を参照。

---

## 講義中にやる実験

### 実験1 🖥 まず全部のテストを通す
```
cmake -S . -B build && cmake --build build && ctest --test-dir build -C Debug
```
`100% tests passed, 0 tests failed out of 1` が出れば、検知ロジックはもう手元で動いています。実機の
準備が間に合わなくても、ここから先の実験の多くはPCだけで進められます。

### 実験2 🖥 境界チェックを外すと何が起きるか
`lib/sentry_core/src/dot11.cpp` の情報要素ループにある境界チェック
`if (body + elen > len) break;` を一時的にコメントアウトし、サニタイザ付きで
ビルドして実行します。
```
cmake -S . -B build-san -DSENTRY_SANITIZERS=ON
cmake --build build-san && ./build-san/sentry_tests
```
壊れた(長さを偽った)フレームを食わせるテストで、AddressSanitizer が
`heap-buffer-overflow ... dot11.cpp` を報告します。**「人が気をつける」ではなく
「仕組みが気づく」** を体験する実験です。確認したら必ず元に戻してください。

### 実験3 🖥 新しい検知器を1つ足す
`DetectorConfig` のしきい値を変えると挙動が変わります。たとえば
`deauth_threshold` を 2 に下げ、`test/sentry_core/test_detectors.cpp` の
`detect_deauth_flood` を参考に、少ないフレーム数で発火することをテストで確かめます。

### 実験4 自分のPCから自分のデバイスを観察する
実機を書き込んだら、STEP3と同じコマンド(`curl` / `nmap` / Wireshark)を
**自分のデバイスのIPに対してだけ**実行し、修正の前後で応答がどう変わるかを比べます。

### 実験5 自分のネットワークで鳴らしてみる
自分の検証用APのSSIDを一時的に `<b>test</b>` のようなHTMLっぽい文字列にして、
ダッシュボードが文字どおり安全に表示する(崩れない)ことを確認します。また、
オープン(暗号化なし)の検証用APを立てると「弱点アラート」が出ます。

### 実験6 🖥 受信だけで試すCVE指標
脆弱性の「条件・痕跡」を受信だけで検知します(攻撃の実行はしません)。実機なしで、
合成フレームをテストに流して挙動を確認できます:
```bash
ctest --test-dir build -C Debug -R "wps_exposure|downgrade|handshake_exposure|krack"
```
実機では、自分のAPで端末を再接続させると 4-way handshake が観測され
`HandshakeExposure` が出ます。WPS を一時有効にすると `WpsExposure`、WPA2/WPA3 併用で
`DowngradeExposure` が出ます。背景と守り方は [docs/CVE_LAB.md](CVE_LAB.md)。

### 実験7 WEP はなぜ割れるのか — IV 再利用を自分の目で見る

鍵を割る(クラック)のではなく、**なぜ割れるのか**を観察で理解します。鍵回復は
行いません。

> **ハードウェアの前提**:いまの市販ルーターは WEP 非対応(WPA2/WPA3)です。
> 受講者が自分で WEP AP を立てることは基本的にできないので、この実験は
> **同梱のサンプルキャプチャ**で行います。実機 AP は不要です。

**サンプルキャプチャで観察する(推奨・全員可)**

1. §7b のコーディング演習で `wep_iv_observe` をビルドする。
2. 同梱の `exercises/wep_iv/sample/wep_sample.pcap` を自作の解析器に通す:
   `./build/wep_iv_observe sample/wep_sample.pcap`。
3. **同じ IV が繰り返し現れる**(REUSE)のが並ぶ。Wireshark で開いて IEEE 802.11 の
   IV 列を見ても同じことが確認できる。
4. 参考までに**自分の WPA2/WPA3 ネットワーク**のキャプチャを通すと「WEP フレーム 0 件」。
   それが結論 — 現代の暗号方式にこの弱点はない。

**(任意・レガシー AP がある場合のみ)実機で受信する**

古い検証用 AP を WEP に設定できる環境が手元にある場合に限り、`app_config.hpp` の
`kCaptureDataFrames` を `true` にして**自分の管理下の AP**のデータフレームを受信し、
ダッシュボードで Start → Stop → `capture.pcap` を取得(保存は**自分の BSSID 宛のみ**)、
同じく `wep_iv_observe` に通します。

#### 7b. IV 解析器を自分で書く(コーディング演習)

Wireshark で見るだけでなく、**IV を取り出して再利用を数えるコードを自分で実装**します。
受信バッファを安全にパースしながら、CERT C / MISRA C のセキュアコーディングを身につける
のが狙いです。鍵回復は行いません(IV は平文フィールド)。

```bash
cd exercises/wep_iv
cmake -S . -B build && cmake --build build
ctest --test-dir build -C Debug --output-on-failure   # 最初は失敗する
# wep_iv.cpp の TODO を実装 → 全部 pass すればゴール
# 実装できたら、自作の解析器をサンプルキャプチャに通して観察する:
./build/wep_iv_observe sample/wep_sample.pcap  # IV 再利用が並ぶ(WEPルーター不要)
```

`exercises/wep_iv/README.md` に、埋めるべき TODO と対応するルール
(EXP34-C の NULL チェック、ARR30-C の境界チェック、INT30-C の符号なし合成、
EXP45-C の条件式内代入禁止)のチェックリストがあります。ビルドは ASan/UBSan 有効なので、
境界外読み取りや符号付きシフトの未定義動作はその場で検出されます。`solution/` が参照解答。

**学び**:WEP の IV は 24bit しかなく使い回される。IV が再利用されると同じ鍵ストリーム
が再利用され、ここが鍵回復攻撃の入口になる——だから WEP は安全でない。**守り方**は
WEP/TKIP を使わず WPA2-CCMP 以上(可能なら WPA3)にすること。そして受信データの
パースでは常に信頼境界を意識し、長さとポインタを検証してから触れること。

> このツールは IV の**観察**までです。鍵の回復(aircrack-ng 相当)は、本プロジェクトの
> 受信専用・防御の方針により実装していません。

---

## 講義後の発展課題(自己学習)

難易度順。どれも受信専用の範囲で、自分のネットワーク向けです。

1. **チャネル別の統計** — ダッシュボードにチャネルごとのフレーム数を表示する。
2. **アラートのCSV書き出し** — `/api/alerts` の内容をLittleFSにCSVで保存し、
   ダウンロードできるようにする。
3. **検知器の追加** — 「同一BSSIDが短時間に暗号化方式を変える」などの新しい
   シグネチャを `sentry_core` に実装し、テストを書く。
4. **pcapの解析を深める** — 保存したpcapをWiresharkで開き、Beaconの
   情報要素(RSN)を自分の目で読んでみる。コードの `classify_rsn()` と突き合わせる。
5. **HTTPS化** — Basic認証は平文。自己署名証明書でダッシュボードをTLS化し、
   「認証 ≠ 暗号化」を自分で埋める。
6. **別ボードへの移植** — ESP32-S3 / ESP32-C3 で `pio run -e esp32-s3`(または
   `-e esp32-c3`)をビルドし、違いを確かめる。

各課題の進め方に迷ったら、[CONTRIBUTING.md](../CONTRIBUTING.md) の
「Adding a detector」を参考にしてください。Pull Request も歓迎します
(送信を伴う機能は対象外)。
