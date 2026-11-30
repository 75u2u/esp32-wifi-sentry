<!-- SPDX-License-Identifier: MIT -->
# セキュアコーディング対応表 / Secure Coding Map

この教材は、**セキュアコーディングを「作りながら身につける」**ための題材です。
ここでは、採用している各対策が **どの規格ルールに対応し**、**どのコードにあり**、
**どのテストで守られているか** を一枚にまとめます。CERT C/C++ と MISRA C/C++ は
自動車・組込み業界で広く使われるコーディング標準で、その多くは静的解析で
機械的に検査できます。

## 信頼境界(トラストバウンダリ)

セキュアコーディングの出発点は「**どこからが信頼できない入力か**」を決めることです。
このデバイスの信頼境界は明快で、**電波とUSB経由で外から入ってくるものはすべて不信**
として扱います。

```
  信頼できない入力                    境界での防御                 信頼できる内部
  ─────────────────                  ───────────                 ───────────────
  802.11フレーム(空中)   ──▶  境界チェック付きパーサ    ──▶  ParsedFrame(検証済み)
    SSID / IE / 長さ              (dot11.cpp, ARR30-C)
  BLEアドバタイズ名       ──▶  bounded copy + 制御文字除去 ──▶  表示用の安全な文字列
                                 (ble_scanner.cpp, STR31-C)
  HTTPリクエスト          ──▶  認証 → fail-closed          ──▶  ハンドラ実行
                                 (web_portal.cpp, CWE-287)
  出力(HTML/JSON/ログ)  ──▶  出口ごとにエンコード        ──▶  画面・ログ・API
                                 (sanitize.cpp, STR02-C)
```

「入力を信用しない」「出力は出口で無害化する」「設定が欠けたら閉じる」——この3つが
本教材を貫く原則です。

## ルール → コード → テスト 対応表

| 規格ルール | 内容 | 対策 | 実装 | テスト |
|---|---|---|---|---|
| CERT C **EXP45-C** / MISRA C 13.4 | 選択文の条件式で代入しない | `-Wall -Werror` を CI で強制 | `CMakeLists.txt`, `.github/workflows/ci.yml` | CI(警告ゼロ) |
| CERT C **MSC41-C** / CWE-798 | 機密情報をハードコードしない | 認証情報を NVS に分離、別スケッチで投入 | `credential_store.cpp`, `provision.cpp` | — (レビュー観点) |
| CERT C **STR02-C** / CWE-79・117 | 出力先に応じてデータを無害化 | HTML / JSON / ログで出力エンコード | `sanitize.cpp`, `web_portal.cpp` | `html_escape_*`, `log_sanitize_*` |
| CERT C **ARR30-C** / CWE-125 | 配列境界外を参照しない | 要素長を毎回バッファ長と照合 | `dot11.cpp` の IE ループ | `parse_truncated_ie_is_safe` ほか |
| CERT C **STR31-C** / CWE-120 | 終端込みで十分な領域に収める | 上限付きコピー + 常に NUL 終端 | `ble_scanner.cpp` `safe_copy()` | (ホスト版 `sanitize` で等価検証) |
| CERT C **INT30-C** | 符号なし演算の折り返しを正しく扱う | 時間窓は符号なし減算で wrap-safe | `detectors.cpp` のスライディング窓 | `deauth_spread_over_time_quiet` |
| CWE-287 / 設計原則 fail-safe defaults | 認証を全入口に、未設定なら閉じる | `require_auth()` が未設定時 503 | `web_portal.cpp` | — (レビュー観点) |
| 設計原則 attack surface 最小化 | 不要な送信経路を持たない | 送信APIを一切呼ばない(受信専用) | 全ファーム | `scripts/check_receive_only.sh`(CI) |

## 非準拠 → 準拠の例(ARR30-C)

CERT/MISRA は「非準拠例」と「準拠例」の対で学ぶのが近道です。Beacon の情報要素を
読むループを例に:

```c
/* ✗ 非準拠:長さフィールドを信用し、バッファ長を超えて読む(越境) */
while (off + 2 <= len) {
    uint8_t elen = data[off + 1];
    parse(data + off + 2, elen);   /* elen が len を超えても読む */
    off += 2 + elen;
}

/* ✓ 準拠:要素の実体が残りバッファに収まることを毎回確認 */
while (off + 2 <= len) {
    uint8_t elen = data[off + 1];
    size_t  body = off + 2;
    if (body + elen > len) break;  /* ← dot11.cpp の実装そのもの */
    parse(data + body, elen);
    off = body + elen;
}
```

この 1 行 `if (body + elen > len) break;` が `lib/sentry_core/src/dot11.cpp` にあり、
`parse_truncated_ie_is_safe` テストと ASan で守られています。

## 「人が気をつける」から「仕組みで検出する」へ

本教材のセキュアコーディングは、規約を覚えることだけが目的ではありません。
**違反を機械が見つける**仕組みに落とすところまでを含みます。

- **コンパイラ警告**(`-Wall -Werror`):EXP45-C のような初歩的誤りを即検出。
- **ユニットテスト**(41 ケース):サニタイズ・境界・検知ロジックの振る舞いを固定。
- **サニタイザ**(ASan/UBSan):越境読みや未定義動作を実行時に検出
  (`docs/EXERCISES.md` 実験2 で、境界チェックを外すと ASan が報告することを体験)。
- **受信専用ガード**(`check_receive_only.sh`):送信APIの混入を CI が拒否。

- **静的解析**(cppcheck):ビルド前にソースを検査し、未初期化変数やバッファ
  オーバーフローなどを機械的に指摘。無料・全OS。`./scripts/analyze.sh` で製品コードを
  検査(指摘ゼロで通る)、`--demo` で演習用の脆弱なコードにかける。CI でも毎回実行。
  手順と「指摘 → 意味 → 修正」の流れは [examples/analyze_demo/README.md](../examples/analyze_demo/README.md)。

静的解析ツール(cppcheck, clang-tidy, Coverity, MISRA チェッカ等)を使うと、上表の
多くのルールは自動で検査できます。CERT C / MISRA C は「人のレビュー頼みにせず機械で
検査する」ことを前提にした標準です。本ワークショップでは導入が最も簡単な cppcheck を
入り口に採用し、コンパイラ警告・テスト・サニタイザと組み合わせています。

| cppcheck の指摘(例) | 対応する CERT ルール | CWE |
|------------------------|----------------------|-----|
| `legacyUninitvar`(未初期化変数) | EXP33-C | CWE-457 |
| `bufferAccessOutOfBounds`(領域外アクセス) | ARR30-C / STR31-C | CWE-787 |
| `nullPointer`(NULL参照) | EXP34-C | CWE-476 |
| `integerOverflow`(整数オーバーフロー) | INT30-C/INT32-C | CWE-190 |

関連:[docs/WORKSHOP.md](WORKSHOP.md)(STEP4 に同じ対応表)、
[docs/EXERCISES.md](EXERCISES.md)(ルールを破って検出させる実験)。
