# TLVパーサの落とし穴 (secure-coding・中級, 100pt)

配布: `dist/parse.c`(バグ入り), `dist/records.bin`

- 形式: `[u8 type][u16 BE length][value]`。type==0x2A の value 連結がフラグ内部。
- バグ: length を LE + 符号付きで読む / 境界チェック無し(ARR30-C, INT30-C)。
- 正解: `FLAG{trust_the_length}`。
- `solution/parse.c` が修正版(CI用、配布しない)。
