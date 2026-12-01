<!-- SPDX-License-Identifier: MIT -->
# 受信だけで試す脆弱性ラボ / Receive-only Vulnerability Lab

> **大前提:これらの CVE の「攻撃」そのものは受信専用では実行できません。**
> KRACK・Dragonblood・Reaver・FragAttacks などはいずれも**フレームの送信や
> 能動的な中間者**を必要とします。本ツールは送信を一切行いません。
>
> 代わりにできるのは、**その脆弱性が成立する条件や痕跡を受信だけで検知する**
> ことです。これは IDS(侵入検知)的な防御実験で、鍵・PMKID の値の抽出や
> クラック補助は一切行いません(存在の検知=エクスポージャ指標まで)。
> 必ず**自分が管理する/許可されたネットワーク**で行ってください。

## 何を「実験」できるか

| 指標(受信のみ) | 対応する脆弱性 / CVE | 検知の根拠 | 実装 |
|---|---|---|---|
| WPS 有効 | WPS PIN 総当り(Reaver) | Beacon の WPS IE(OUI 00-50-F2 type 4) | `dot11.cpp` / `WpsExposure` |
| WPA2/WPA3 移行モード | ダウングレード(Dragonblood 系, CVE-2019-9494 ほか) | RSN の AKM に PSK と SAE が同居 | `classify_rsn()` / `DowngradeExposure` |
| ハンドシェイク/PMKID 捕捉可 | オフライン解読(hashcat 16800 の前提) | EAPOL-Key msg1 と PMKID KDE の**存在** | `parse_eapol()` / `HandshakeExposure` |
| 鍵再インストールの痕跡 | KRACK(CVE-2017-13077 ほか) | 同一クライアントへの msg3 の異常な再送 | `handle_eapol()` / `KeyReinstall` |

いずれも「攻撃の実行」ではなく「**条件・痕跡の観測**」です。値(ノンス・MIC・
PMKID)は取り出しません。

## なぜ送信なしで検知できるのか

- **WPS / 移行モード**:AP が Beacon で**自ら広告**している情報なので、1 枚
  受信するだけでわかる。
- **PMKID / ハンドシェイク**:4-way handshake の EAPOL-Key フレームは平文で
  飛ぶ。msg1 に PMKID が載ることがあり、**存在**は受信で確認できる(値の利用は
  しない)。
- **KRACK**:鍵再インストール攻撃は msg3 を繰り返させる。その**再送の多さ**は
  受信側から異常として観測できる(症状であって断定ではない)。

## ホストで実験する(実機不要)

検知ロジックはハードウェア非依存なので、PC だけで合成フレームを食わせて挙動を
確認できます。

```bash
cmake -S . -B build && cmake --build build -j
ctest --test-dir build -C Debug --output-on-failure
# 例: detect_wps_exposure, detect_downgrade_exposure,
#     detect_handshake_exposure_pmkid, detect_krack_repeated_msg3
```

合成フレームの作り方は `test/support/frame_builder.hpp` の `eapol_key()` /
`beacon()`(`wps` オプション)にあります。しきい値は `DetectorConfig`
(`krack_msg3_threshold` など)で変えられます。

## 実機で実験する(自分のネットワーク)

- EAPOL の受信は `app_config.hpp` の `kCaptureEapol`(既定 on)で有効。RX
  コールバックは **EAPOL-Key フレームだけ**をキューに入れ、一般のデータ通信は
  通しません。送信は一切しません。
- 自分の AP で端末を再接続させる(自分で Wi-Fi を切って繋ぎ直す)と 4-way
  handshake が発生し、`HandshakeExposure` が出ます。WPS を一時的に有効にすると
  `WpsExposure` が、WPA2/WPA3 併用にすると `DowngradeExposure` が出ます。
- アラートはシリアル・LED・ダッシュボードに出ます(`docs/SETUP.md` のレーン参照)。

## それぞれの守り方

| 指標 | 守り方 |
|---|---|
| WPS 有効 | WPS を無効化する |
| 移行モード | 可能なら WPA3 専用に。移行は過渡期のみ |
| PMKID/ハンドシェイク捕捉可 | 強いパスフレーズ、可能なら WPA3(SAE) |
| KRACK 痕跡 | 端末・AP のファームを更新(修正済み) |

詳細な背景は [docs/WIFI_PRIMER.md](WIFI_PRIMER.md)、セキュアコーディングとの対応は
[docs/SECURE_CODING.md](SECURE_CODING.md) を参照。
