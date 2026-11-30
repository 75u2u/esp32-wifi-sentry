# はじめての静的解析 (secure-coding・初級, 50pt)

配布: `dist/rssi.c`

`int rssi_sum;` が初期化されないまま `+=` で使われている(CERT EXP33-C / CWE-457)。
`cppcheck --enable=warning rssi.c` が `Uninitialized variable: rssi_sum` と指摘する。
フラグ `FLAG{rssi_sum}`。
