# 警告を読め: 開きっぱなしの電子錠 (secure-coding・初級, 50pt)

配布: `dist/door.c`

16行目の `if (unlocked = 1)` が比較(==)ではなく代入になっている(CERT EXP45-C)。
`cc -Wall` が `suggest parentheses around assignment used as truth value` と警告する。
フラグ `FLAG{16}`。
