# 安全な文字列コピーに直せ (secure-coding・中級, 100pt)

配布: `dist/{vuln.c,harness.c,Makefile,README.txt}`

`sanitize_label()` を STR31-C に沿って安全に直す。harness が境界テスト(カナリアで
オーバーフロー検出)に全部通ったときだけ、難読化して埋め込んだフラグを復号表示する。
正解実装は `solution/sanitize.c`(CI用、配布しない)。Flag `FLAG{bounded_copy_stays_safe}`。
`harness.c` は編集不可の前提。
