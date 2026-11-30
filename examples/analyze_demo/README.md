# ハンズオン: 静的解析をかけて、指摘を読み、直す

無料の静的解析ツール **cppcheck** を自分のPCで動かし、「実行 → 指摘の意味を理解 →
修正 → 再実行してクリーンになる」の流れを体験します。ビルドは不要、全OSで同じ手順です。

対象は受信データのパースを模した `ie_parse.c`。わざと3つのバグを入れてあります。

---

## 1. cppcheck を入れる

| OS | コマンド |
|----|----------|
| Windows | `winget install Cppcheck.Cppcheck`(または cppcheck.sourceforge.io のインストーラ。GUIも付属) |
| macOS | `brew install cppcheck` |
| Linux (Debian/Ubuntu) | `sudo apt install cppcheck` |

入ったか確認: `cppcheck --version`(2.x 以降)。

## 2. 実行する(指摘が出る)

リポジトリのルートで:

```bash
./scripts/analyze.sh --demo          # Windows: .\scripts\analyze.ps1 -Demo
```

または直接:

```bash
cppcheck --enable=warning,style,performance,portability --language=c --std=c11 \
  examples/analyze_demo/ie_parse.c
```

次のような指摘が出ます(抜粋):

```
ie_parse.c:13: error: Uninitialized variable: total          [legacyUninitvar]
ie_parse.c:21: error: Buffer is accessed out of bounds: label [bufferAccessOutOfBounds]
```

## 3. 指摘の意味を理解する

| cppcheck の指摘 | 何が問題か | 対応する標準 |
|-----------------|-----------|--------------|
| `Uninitialized variable: total` | `int total;` を初期化せずに加算に使っている。初期値は不定で、結果が毎回変わりうる(未定義動作)。 | CERT **EXP33-C** / CWE-457 |
| `Buffer is accessed out of bounds: label` | 8バイトの `label` に `memcpy` で32バイト書いている。スタックを破壊する典型的なバッファオーバーフロー。 | CERT **ARR30-C / STR31-C** / CWE-787 |

3つ目のバグ(`count_ies` が `len` を超えて進む境界ミス)は、cppcheck が入力長を
決められないため**自動では指摘されません**。「静的解析は万能ではない」ことも含めて
学びです。だからテスト(STEP4)やレビューと組み合わせます。修正版では境界チェックも
入れてあります。

## 4. 直して、再実行する

直し方の要点:
- `total` を `0` で初期化する。
- 固定長バッファには**収まる分だけ**書き、サイズを引数で受け取る(`memcpy` の長さを
  `label` のサイズに収める)。
- 情報要素を読む前に「残りバイト数で収まるか」を確認する(CERT ARR30-C)。

直したら、もう一度:

```bash
cppcheck --enable=warning,style,performance,portability --language=c --std=c11 \
  examples/analyze_demo/ie_parse.c
```

指摘が消えればゴールです。答え合わせは `solution/ie_parse.c`(境界チェック・NUL終端・
初期化を入れた修正版)を参照してください。

---

## 本番コードにかけてみる

同じツールを、この教材の製品コードにかけると**指摘ゼロ**で通ります:

```bash
./scripts/analyze.sh                 # lib/sentry_core を検査(クリーン)
```

「脆弱なコードでは指摘が出て、直すと消え、きちんと書かれたコードは最初から通る」——
この感覚をつかむのが狙いです。CI(`.github/workflows/ci.yml`)でも毎回この検査が走り、
指摘が出たらビルドを失敗させています(`--error-exitcode=1`)。

> なぜ静的解析か:CERT C/MISRA C のルールの多くは「人のレビュー頼みにせず機械で
> 検査する」ことを前提にしています(スライド8)。cppcheck はその入り口です。

## 仮想マシンで実行する(インストール不要)

CTF 用の仮想マシン(`ctf/` で `vagrant up`)には cppcheck が入っています。
`vagrant ssh` で入り、`cd /repo && bash scripts/analyze.sh --demo` を実行してください。
詳しくは `ctf/README.md`。

## 5. 見逃された3つ目を、テストで見つける

cppcheck の指摘が0件になっても、3つ目のバグは残っています。小さなテストで確かめます。

```bash
cd examples/analyze_demo
gcc -Wall -Wextra ie_parse.c test_count.c -o test_count && ./test_count
```

直す前は `cut : 1 (expect 0)` と出て `FAIL`、`count_ies()` に「読む前に残りを確かめる」
1行を入れると `PASS` になります。`test_count.c` は、長さを200と名乗りながら値が2バイトしか
届いていない要素を渡しています。プログラムは落ちず、**間違った個数を返すだけ**なので、
静的解析にも実行時チェックにも見つかりません。

模範解答は `solution/ie_parse.c`(元のファイルと同じ3つの関数を直したもの)です。

## 6. いろいろな種類の指摘を出してみる(many_findings.c)

`many_findings.c` は、監視デバイスにありがちな13個の小さな関数に、それぞれ違う種類の
弱点を残した題材です。cppcheck 2.13 で16件(13種類)、`gcc -Wall -Wextra` で10件の指摘が出ます。

```bash
bash scripts/analyze.sh --more        # Windows: .\scripts\analyze.ps1 -More
gcc -Wall -Wextra -c examples/analyze_demo/many_findings.c -o /dev/null
```

| 行 | cppcheck の指摘 | 何が起きるか | 対応する標準 |
|----|-----------------|--------------|--------------|
| 24 | `arrayIndexOutOfBounds` | 表の外(9個目)に書く | CERT ARR30-C |
| 34 | `zerodivcond` | 0で割る可能性 | CERT INT33-C |
| 45 | `memleak` | 確保したメモリを返さずに戻る | CERT MEM31-C |
| 53 | `nullPointerRedundantCheck` | 検査より先にポインタを使っている | CERT EXP34-C |
| 66 | `doubleFree` | 同じメモリを2回解放する | CERT MEM30-C |
| 76 | `resourceLeak` | ファイルを閉じずに戻る | CERT FIO42-C |
| 88 | `returnDanglingLifetime` | 関数を出ると消える入れ物を返す | CERT DCL30-C |
| 93 | `wrongPrintfScanfArgNum` / `invalidPrintfArgType_sint` | 書式と引数が合わない | CERT FIO47-C |
| 98 | `unsignedLessThanZero` | 符号なしの値を「0未満か」と調べている | CERT INT02-C |
| 106 | `shiftTooManyBits` | 32ビットの値を40ビットずらす | CERT INT34-C |
| 112 | `knownConditionTrueFalse` / `unreadVariable` | 条件の中で `=`(代入)を使っている | CERT EXP45-C |
| 122 | `pointerSize` | `sizeof(ポインタ)` で大きさを測っている | CERT ARR01-C |
| 127 | `duplicateExpression` / `knownConditionTrueFalse` | 同じ比較を2回書いている | CERT MSC12-C |

道具によって見つけるものが違います。`drop_frame()` の「解放した後に読む」は、cppcheck は
2回解放だけを指摘し、gcc が `-Wuse-after-free` で指摘します。

模範解答は `solution/many_findings.c`(cppcheck・`gcc -Wall -Wextra -Werror -fanalyzer` とも0件)。
このファイルは解析の題材で、ファームウェアには組み込みません。
